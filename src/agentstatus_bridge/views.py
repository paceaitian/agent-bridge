"""协作桥命令的展示层：把账本里的任务与尝试投影成 `--json` 文档或终端文字（DESIGN §48 R6，审计 H1）。

只读 Store、只写 stdout，不做发现、不拉起 worker、不改账本；命令编排留在 `cli`。
投递明细的诊断视图规则（DESIGN §45.43 2.3/2.4）也在这里，summary 与 worker 不经过本模块。
"""

from __future__ import annotations

from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
import re
import time  # 时刻实现已收拢到 labels；测试仍经 views.time 打补丁（同一模块对象）
from typing import Any

from .closure import ACCEPT_NOTE_LABEL, ClosureOutcome
from .native_names import NO_NAMES, NameBook
from .ids import short
from .labels import (
    CONSUMPTION_LABELS,
    DELIVERY_LABELS,
    EVENT_LABELS,
    FYI_STATUS_LABEL,
    WORK_LABELS,
    next_step,
    reason_text,
    shown_reason,
    role_label,
    review_capacity_hint,
    review_reroute_action,
    notification_capacity_hint,
    clock_text,
    clock_time,
    deferred_due,
    adopted_note,
    reminded_label,
    silent_minutes,
    utc_offset,
)
from .model import (
    ADOPTED_AT_OPTION,
    CLOSURE_KIND,
    CLOSURE_STATE_OPTION,
    FOR_SEQ_OPTION,
    FYI_KIND,
    NOTE_KIND,
    NOTICE_KIND_OPTION,
    PHASE_LABELS,
    Attempt,
    Consumption,
    Delivery,
    EndpointRef,
    Flow,
    Provider,
    Role,
    Task,
    adopted_by,
    describe,
    effective_target,
)
from .naming import command_name
from .store import CAPACITY_CODES, Store
from .platforms.factory import get_platform


def _no_pane_warning(attempts: list[Attempt]) -> str | None:
    if get_platform().name == 'windows' and any(
            a.target.provider is Provider.CODEX and a.target.pane is None for a in attempts):
        from .platforms.windows.codex_discovery import NO_PANE_WARNING  # layout: allow Windows展示独立告警，无发现IO
        return NO_PANE_WARNING
    return None


def _age(timestamp: float | None, now: float) -> str:
    if timestamp is None:
        return ""
    seconds = max(0, int(now - timestamp))
    if seconds < 60:
        return f"{seconds} 秒前"
    if seconds < 3600:
        return f"{seconds // 60} 分钟前"
    if seconds < 86400:
        return f"{seconds // 3600} 小时前"
    return f"{seconds // 86400} 天前"


def _clock(timestamp: float) -> str:
    """本机时区下的时刻，不带偏移；实现在 labels.clock_time（时刻格式只留一份）。"""
    return clock_time(timestamp)


def _utc_offset(timestamp: float) -> str:
    """该时刻自身的 UTC 偏移（§100.2）；实现在 labels.utc_offset。"""
    return utc_offset(timestamp)


def _clock_with_offset(timestamp: float) -> str:
    """单独出现的时刻：本机时区时刻加该时刻自身的 UTC 偏移；实现在 labels.clock_text。"""
    return clock_text(timestamp)


def _ref_document(ref: EndpointRef | None, names: NameBook = NO_NAMES) -> dict[str, object] | None:
    if ref is None:
        return None
    return {
        "provider": ref.provider.value,
        # 本机可复制标识（§91.4.2）：同绑定已核实的原生主名，否则完整 ID；不回退 ref.label/pane
        "name": names.local_wire(ref),
        "pane": ref.pane,
        "nativeId": ref.native_id,
    }


# 投递明细的诊断视图（DESIGN §45.43 2.3/2.4）。键集随 provider 变化、不承诺稳定，不能拿来做调度、
# 终态或身份判定——判断请用 delivery/deliveryReason 这些合同字段。不合规的键值整体省略并打标记，
# 不截断、不放占位串：截断后的值与真实值、占位串与真实字符串都无从分辨（Codex 复核 R02）。
# 这道规则只约束形状与体积，不保证无正文；写入方不放正文、路径、凭据仍是硬要求。
_DETAIL_KEY = re.compile(r"[A-Za-z][A-Za-z0-9_]{0,31}")


_DETAIL_STRING_LIMIT = 64


def project_delivery_detail(detail: Mapping[str, object]) -> tuple[dict[str, object], bool]:
    """按诊断视图规则投影账本里的 `delivery_detail`，返回（可展示的键值, 是否省略过）。"""
    shown: dict[str, object] = {}
    redacted = False
    for key, value in detail.items():
        if isinstance(key, str) and _DETAIL_KEY.fullmatch(key) and _is_short_scalar(value):
            shown[key] = value
        else:
            redacted = True
    return shown, redacted


def _is_short_scalar(value: object) -> bool:
    if value is None or isinstance(value, bool | int):
        return True
    return isinstance(value, str) and len(value) <= _DETAIL_STRING_LIMIT


def _attempt_document(attempt: Attempt, *, include_body: bool, names: NameBook = NO_NAMES) -> dict[str, object]:
    detail, redacted = project_delivery_detail(attempt.delivery_detail)
    document: dict[str, object] = {
        "seq": attempt.seq,
        "role": attempt.role.value,
        "target": _ref_document(attempt.target, names),
        "sender": _ref_document(attempt.sender, names),
        "senderClass": attempt.sender_class,
        "messageId": attempt.message_id,
        "createdAt": attempt.created_at,
        "delivery": attempt.delivery.value,
        "deliveryReason": attempt.delivery_reason,
        "deliveryAt": attempt.delivery_at,
        "deliveryDetail": detail,
        # 为 true 时展示的不是账本原值的全集，不得与账本做字节级比对
        "deliveryDetailRedacted": redacted,
        "providerRef": attempt.provider_ref,
        "consumption": attempt.consumption.value,
        "work": attempt.work.value,
        "workAt": attempt.work_at,
        "result": attempt.result,
        "refs": attempt.refs,
        "bodyBytes": len(attempt.body.encode("utf-8")),
    }
    if attempt.is_closure:
        # 结束回执（DESIGN §45.31）：role 仍是 notice，另标类别与终态
        document["kind"] = CLOSURE_KIND
        document["closure"] = attempt.options.get(CLOSURE_STATE_OPTION)
    elif attempt.is_note:
        # 任务内补充消息（DESIGN §95.5.6）：类别与所补的工作尝试序号
        document[NOTICE_KIND_OPTION] = NOTE_KIND
        document[FOR_SEQ_OPTION] = attempt.note_for_seq
    elif attempt.is_fyi:
        document[NOTICE_KIND_OPTION] = FYI_KIND  # 一句话告知（DESIGN §95.5.7）
    adopter = adopted_by(attempt)
    if adopter is not None:
        # 接手执行方（DESIGN §105.3）：target 仍是原投递目标，另给接手会话；没被接手的尝试不出现这两个键
        document["adoptedBy"] = _ref_document(adopter, names)
        document["adoptedAt"] = attempt.options.get(ADOPTED_AT_OPTION)
    if include_body:
        document["body"] = attempt.body
    return document


@dataclass(frozen=True)
class _TargetHint:
    """查询时派生的对方提示：停下未汇报的轮次结束时刻（§45.9），或当前未发现对方会话（§45.32）；两者互斥。"""

    stopped_at: float | None = None
    missing: bool = False


_NO_HINT = _TargetHint()


def _withdrawal_document(store: Store, task: Task) -> dict[str, Any]:
    readable = store.withdrawals_readable
    return {"version": 1, "readable": readable,
            "reason": None if readable else "withdraw_store_unreadable",
            "operations": store.withdrawals(task.id) if readable else []}


def _withdrawn(attempt: Attempt | None, operations: list[dict[str, Any]]) -> bool:
    return attempt is not None and attempt.delivery is Delivery.QUEUED and any(
        item["attemptSeq"] == attempt.seq and item["state"] == "deleted" for item in operations)


def _task_document(
    store: Store,
    task: Task,
    *,
    include_body: bool = False,
    events: bool = False,
    hint: _TargetHint = _NO_HINT,
    names: NameBook = NO_NAMES,
) -> dict[str, object]:
    attempts = store.attempts(task.id)
    view = describe(task, attempts)
    withdrawals = _withdrawal_document(store, task)
    if _withdrawn(view.current, withdrawals["operations"]):
        hint = _NO_HINT
    document: dict[str, object] = {
        "id": task.id,
        "title": task.title,
        "flow": task.flow.value,
        "phase": view.phase.value,
        "phaseLabel": PHASE_LABELS[view.phase],
        "reason": view.reason,
        "reasonText": reason_text(shown_reason(view)),
        "origin": _ref_document(task.origin, names),
        "reviewer": _ref_document(task.reviewer, names),
        "control": task.control,
        "verdict": task.verdict.value if task.verdict else None,
        "createdAt": task.created_at,
        "updatedAt": task.updated_at,
        "acceptedAt": task.accepted_at,
        "closedAt": task.closed_at,
        "targetStoppedWithoutReport": hint.stopped_at is not None,
        "targetTurnEndedAt": hint.stopped_at,
        "targetSessionMissing": hint.missing,
        "attempts": [_attempt_document(item, include_body=include_body, names=names) for item in attempts],
        "nativeWithdrawals": withdrawals,
    }
    if events:
        document["events"] = store.events(task.id)
    warning = _no_pane_warning(attempts)
    if warning is not None:
        document['targetWindowWarning'] = warning
    if get_platform().name == 'windows' and task.options.get('receiptMode') == 'poll_only':
        document['receiptMode'] = 'poll_only'
    follows = task.options.get("follows")
    if isinstance(follows, str):
        document["follows"] = follows  # send --follows 记下的旧任务（§93.3）；无关联时不出现该键
    if task.is_fyi:
        document["fyi"] = True  # 一句话告知（§95.5.7）；普通任务不出现该键
    accept_note = store.accepted_note(task.id) if task.accepted_at is not None else None
    if accept_note is not None:
        document["acceptNote"] = accept_note  # 验收结论（§106.1）；没写结论时不出现该键
    return document


def _next_step(task: Task, attempts: list[Attempt]) -> str | None:
    step = next_step(task, attempts, ref=short(task.id), reserved=0)
    return step.text if step is not None else None


def _describe_result(result: dict[str, Any] | None) -> list[str]:
    if not result:
        return []
    lines: list[str] = []
    note = result.get("note")
    if isinstance(note, str) and note:
        lines.append(f"说明：{note}")
    files = result.get("files")
    if isinstance(files, list):
        for item in files:
            if isinstance(item, dict):
                lines.append(f"文件：{item.get('path')}（sha256 {str(item.get('sha256', ''))[:12]}）")
    commit = result.get("commit")
    if isinstance(commit, dict):
        mark = "" if commit.get("verified") else "（本机未找到该提交）"
        lines.append(f"提交：{commit.get('commit')}{mark}")
    return lines


def _print_task(
    store: Store, task: Task, *, now: float, show_body: bool, hint: _TargetHint = _NO_HINT, names: NameBook = NO_NAMES,
    relations: Sequence[str] = (),
) -> None:
    attempts = store.attempts(task.id)
    view = describe(task, attempts)
    withdrawals = _withdrawal_document(store, task)
    if _withdrawn(view.current, withdrawals["operations"]):
        hint = _NO_HINT
    cmd = command_name()
    title = f"「{task.title}」" if task.title else ""
    if task.is_fyi:
        # 一句话告知（DESIGN §95.5.7）：状态行写「已告知（关闭）」加那条告知的投递状态
        state = DELIVERY_LABELS[attempts[0].delivery] if attempts else "-"
        print(f"任务 {short(task.id)} {title} {FYI_STATUS_LABEL}：{state}")
        flow = "告知（只需读到，不汇报、不验收）"
    else:
        print(f"任务 {short(task.id)} {title} {PHASE_LABELS[view.phase]}：{reason_text(shown_reason(view, now))}")
        accept_note = store.accepted_note(task.id) if task.accepted_at is not None else None
        if accept_note is not None:
            print(f"{ACCEPT_NOTE_LABEL}{accept_note}")  # 验收结论（§106.1）紧跟「已验收」那一行
        flow = "交接" if task.flow is Flow.HANDOFF else f"实现 → 复核（{names.text(task.reviewer) if task.reviewer else '?'}）"
    origin = names.text(task.origin) if task.origin else "用户"
    print(f"流程：{flow}；发起：{origin}；创建于 {_age(task.created_at, now)}")
    for line in relations:  # 承接/后续任务（§93.3），由 cli 跨本机账本与联邦库查好
        print(line)
    if get_platform().name == 'windows' and task.options.get('receiptMode') == 'poll_only':
        print('回执方式：poll_only；用 status / wait 读取，不推送通知。')
    warning = _no_pane_warning(attempts)
    if warning is not None:
        print(warning)
    for attempt in attempts:
        delivery = DELIVERY_LABELS[attempt.delivery]
        if attempt.delivery_reason and attempt.delivery is not Delivery.PENDING:
            text = reason_text(attempt.delivery_reason)
            if text and text != delivery:
                delivery = f"{delivery}（{text}）"
        consumption = CONSUMPTION_LABELS[attempt.consumption]
        if _withdrawn(attempt, withdrawals["operations"]):
            consumption = "本桥已移除该队列项；不证明未执行，不能停止已开始的工作"
        if consumption:
            delivery = f"{delivery}，{consumption}"
        if attempt.is_note or attempt.is_fyi:
            # 补充消息与告知不跟踪工作，单列一种写法（DESIGN §95.5.6、§95.5.7）
            print(f"  {role_label(attempt)} #{attempt.seq} → {names.text(attempt.target)}（{delivery}）")
        else:
            work = "" if attempt.role is Role.NOTICE else f"；工作：{WORK_LABELS[attempt.work]}"
            adopter = adopted_by(attempt)
            # 投递历史仍写原目标；被接手过（§105.3）另注接手会话
            adopted = f"（已由 {names.text(adopter)} 接手）" if adopter is not None else ""
            print(f"  #{attempt.seq} {role_label(attempt)} → {names.text(attempt.target)}{adopted}：{delivery}{work}")
        for line in _describe_result(attempt.result):
            print(f"      {line}")
        deferred = defer_line(attempt, now)
        if deferred is not None:
            print(f"      {deferred}")
        if show_body:
            for line in attempt.body.splitlines():
                print(f"      | {line}")
    if hint.stopped_at is not None and view.current is not None:
        print(
            f"提示：{names.text(effective_target(view.current))} 这一轮已在 {_clock_with_offset(hint.stopped_at)} 结束，但还没有汇报"
            f"（可能忘了运行 {cmd} report，或在等人回复）；可去对方会话查看或请它补报；确需重发用 "
            f"{cmd} retry {short(task.id)} --force（对方可能已在执行），不再需要可 {cmd} close {short(task.id)}"
        )
    if hint.missing and view.current is not None:
        current = view.current
        ref = short(task.id)
        # 未确证离开 Codex 队列时消息可能还在原生队列里，恢复同一 thread 后会继续执行（docs/ab-reference.md §7）
        maybe_queued = (
            current.target.provider is Provider.CODEX
            and current.delivery is Delivery.QUEUED
            and current.consumption is not Consumption.LEFT_QUEUE
        )
        from .adopt import adoptable_work  # layout: allow 只读判定，避免 adopt→closure→views 的导入环
        review = current.role is Role.REVIEW
        if maybe_queued:
            action = (
                f"消息尚未确认离开 Codex 队列，若仍在，恢复同一 thread 后可能继续执行，勿直接重发；"
                f"确需 {cmd} retry {ref} --force 重发或加 --to 改派，都可能重复执行"
            )
        elif review:
            # 复核方换了会话不能接手（§105.2）：由发起方确认重复复核的风险后改派（§105.11 F3）；这一行只在复核已送达、
            # 还没汇报时出现，与接手拒绝说明的「复核已送达未交结论」同一态，写法共用（§105.11 第二轮）
            action = review_reroute_action(cmd, ref)
        else:
            action = f"确已退出可恢复该会话后 {cmd} retry {ref} --force 重发（对方可能已处理过），或加 --to 改派"
        # §105.4、§105.11 F3：只有可接手的交接才提示 adopt，写明 --as executor（照抄不会接成发起方）；复核方不接手
        adoptable = adoptable_work(task, attempts)
        if adoptable is not None and adoptable.id == current.id:
            tail = f"；若它已换成新会话（/clear、/new），新会话可 {cmd} adopt {ref} --as executor 接手"
        elif review:
            tail = "；复核方换成新会话时不能接手"
        else:
            tail = ""
        print(
            f"提示：当前未发现 {names.text(effective_target(current))} 的会话（可能已退出，也可能暂时无法识别），还没有汇报，"
            f"先去确认；{action}；不再需要可 {cmd} close {ref}{tail}"
        )
    step = _next_step(task, attempts)
    if not withdrawals["readable"]:
        print(f"  原生撤回：{reason_text('withdraw_store_unreadable')}")
    for operation in withdrawals["operations"]:
        print(f"  原生撤回 #{operation['attemptSeq']}：{operation['state']}（{operation['reason']}），"
              f"{_clock_with_offset(operation['finishedAt'] or operation['createdAt'])}；不证明未执行")
        if operation["ownerStatus"] == "gone":
            print("    执行者已不在，下次 withdraw 恢复；当前仅显示，不改账本")
        elif operation["ownerStatus"] == "namespace_unverified":
            print("    执行者 PID 命名空间不可核对，不判死、不恢复")
    if step:
        print(f"下一步：{step}")
    for line in _timeline_lines(store.events(task.id, limit=20)):
        print(line)


def _local_event_text(event: Mapping[str, Any]) -> tuple[str, object]:
    """本机时间线一行的标签与附注；本机事件都由本机代码写入，没有登记的 kind 按原样显示。"""
    kind = str(event["kind"])
    detail = event["detail"] if isinstance(event["detail"], dict) else {}
    label = EVENT_LABELS.get(kind)
    if kind == "origin_reminded":
        label = reminded_label(detail) or label
    if label is None and kind.startswith("delivery_"):
        label = reason_text(kind)
    if label is None and kind.startswith("consumption_"):
        try:
            label = CONSUMPTION_LABELS[Consumption(kind.removeprefix("consumption_"))] or kind
        except ValueError:
            label = kind
    extra = detail.get("note") or detail.get("text") or reason_text(detail.get("reason"))
    if kind == "origin_reminded" and silent_minutes(detail) is not None:
        extra = ""  # 沉默提醒的分钟数已写进标签，原因不再重复（缺分钟数时照常写原因）
    if kind == "accepted":
        extra = ""  # 验收结论（§106.1）已在 status 的「已验收」行后显示，时间线只写「验收」，不再重复
    adopted = adopted_note(kind, detail)
    if adopted is not None:
        extra = adopted  # 接手事件（§105.3）：只标强接，完整 ID 留在 --json
    if kind == 'notification_skipped' and detail.get('reason') in CAPACITY_CODES:
        extra = notification_capacity_hint(detail['reason'])
    elif kind == 'review_skipped_capacity' and detail.get('reason') in CAPACITY_CODES:
        extra = review_capacity_hint(detail['reason'])
    return label or kind, extra


def timeline_lines(events: Sequence[Mapping[str, Any]], *,
                   describe: Callable[[Mapping[str, Any]], tuple[str, object]] = _local_event_text,
                   note: str = "") -> list[str]:
    """`ab status` 时间线的文字行（含标题）；没有事件时为空。events 的 at 是 epoch 秒。

    时刻按本机时区（含 TZ）显示：整条时间线偏移相同时只在标题标一次，跨夏令时等偏移不同时逐行标（§100.2）。
    describe 给出每行的标签与附注（联邦时间线另给一份，远端取值在那里转义，§104.9 七）；note 附在标题括号里。
    """
    if not events:
        return []
    offsets = [_utc_offset(float(event["at"])) for event in events]
    uniform = len(set(offsets)) == 1
    inner = "，".join(part for part in (offsets[0] if uniform else "", note) if part)
    rows = [f"时间线（{inner}）：" if inner else "时间线："]
    for event, offset in zip(events, offsets):
        label, extra = describe(event)
        suffix = f"：{str(extra)[:160]}" if extra else ""
        seq = f" #{event['attemptSeq']}" if event["attemptSeq"] else ""
        stamp = _clock(float(event["at"])) if uniform else f"{_clock(float(event['at']))} {offset}"
        rows.append(f"  {stamp}{seq} {label}{suffix}")
    return rows


def _timeline_lines(events: Sequence[Mapping[str, Any]]) -> list[str]:
    """本机任务的时间线（保留原名：测试与旧调用点按这个名字用）。"""
    return timeline_lines(events)


def defer_line(attempt: Attempt, now: float | None = None) -> str | None:
    """还没发出、还没到点的延迟投递尝试写一行「定时发出：<时刻>」（§104.9 二）；到点后或在等自动重试时不写
    （§104.11 P3，判据见 labels.deferred_due，与联邦 status 同一份）。"""
    due = deferred_due(attempt.options, pending=attempt.delivery is Delivery.PENDING,
                       now=time.time() if now is None else now)
    return None if due is None else deferred_text(due)


def deferred_text(due: float) -> str:
    """「定时发出：<本机时刻> <UTC 偏移>」：本机与跨设备 status 共用同一写法。"""
    return f"定时发出：{clock_text(due)}"


def _closure_document(outcome: ClosureOutcome, names: NameBook = NO_NAMES) -> dict[str, object]:
    return {
        "queued": [
            {"seq": item.seq, "target": names.local_wire(item.target)} for item in outcome.queued
        ],
        "skipped": [
            {"role": recipient.source.role.value, "target": names.local_wire(recipient.target), "capacity": capacity}
            for recipient, capacity in outcome.skipped
        ],
    }


def _print_closure(outcome: ClosureOutcome, names: NameBook = NO_NAMES) -> None:
    if outcome.queued:
        queued = "、".join(names.text(item.target) for item in outcome.queued)
        print(f"已排队结束回执 → {queued}（进对方原生队列，不需要汇报）")
    for recipient, _capacity in outcome.skipped:
        print(f"排队容量已满，未给 {names.text(recipient.target)} 排结束回执")
