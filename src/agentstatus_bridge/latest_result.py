"""`ab status <ID> --result`（DESIGN §106.2）：只看最新一份结果、受阻、失败或复核汇报（说明可以为空）。

本机账本与联邦库各自取数（本模块的 `local_latest` 与 `federation.commands.latest_result`），共用这里的结果形状、
文字与 `--json` 写法。只认结果类汇报（result、blocked、failed、approve、changes），不含 ack、progress。
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import PurePath
import re
from typing import Any

from .labels import clock_text
from .model import Attempt, ReportKind, Role, Task, Verdict, Work, work_attempts
from .reports import REPORT_LABELS
from .store import Store

# 结果类汇报（§106.2）：ack 与 progress 不算结果
RESULT_KINDS: tuple[str, ...] = (ReportKind.RESULT.value, ReportKind.BLOCKED.value, ReportKind.FAILED.value,
                                 ReportKind.APPROVE.value, ReportKind.CHANGES.value)
NO_RESULT_TEXT = "还没有结果"
EXPIRED_TEXT = "结论已过保留期"
# 本版之前写的复核结论、判定不了是通过还是要求修改时的类别（§106 复核后小修 P2-01）：不猜，JSON 的 kind 写 review
UNKNOWN_REVIEW_KIND = "review"
UNKNOWN_REVIEW_LABEL = "复核（结论未知）"
# 提交号的显示判据：与汇报端 reports._COMMIT 同形；跨设备的提交号来自远端，不合形状的不当提交号显示
_COMMIT_SHAPE = re.compile(r"[0-9a-fA-F]{7,64}")


@dataclass(frozen=True)
class ResultFile:
    """结果里的一个附件：名字、本机可读路径（没有就是 None）、大小与 sha256。

    status 说明 path 为空的原因：not_landed（发起设备上 relay 还没落地）、reference（超限只传了引用，没有字节）、
    mirror（镜像设备只给名字与 sha256，staging 里的副本不是给人看的路径）；local_reference 是发起设备本机汇报方超限只记
    引用的文件：给原始路径，但没有计算 sha256。
    """

    name: str
    path: str | None
    size: int | None
    sha256: str | None
    status: str | None = None

    def to_json(self) -> dict[str, Any]:
        """`--json` 的文件对象：{name, path, size, sha256}。"""
        return {"name": self.name, "path": self.path, "size": self.size, "sha256": self.sha256}


@dataclass(frozen=True)
class LatestResult:
    """最新一份结果类汇报：第几次尝试（序号，与 `report --attempt` 同一个数）、类别、时刻、说明、附件与提交。

    reported_at 是 epoch 秒：本机是汇报写入账本的时刻；跨设备在发起设备上是采纳时刻（发起设备的钟），在镜像上是
    本设备交出汇报的时刻。expired 为真时说明、附件与提交都已按保留期清掉。
    """

    attempt: int
    kind: str
    reported_at: float | None
    note: str | None
    files: list[ResultFile] = field(default_factory=lambda: [])
    commit: str | None = None
    commit_verified: bool = True
    expired: bool = False


def document(task_id: str, result: LatestResult | None) -> dict[str, Any]:
    """`status --result --json`：{task, attempt, kind, reportedAt, note, files, commit}；没有结果时除 task 外为空，
    已过保留期另带 contentExpired=true。"""
    if result is None:
        return {"task": task_id, "attempt": None, "kind": None, "reportedAt": None, "note": None, "files": [],
                "commit": None}
    data: dict[str, Any] = {
        "task": task_id, "attempt": result.attempt, "kind": result.kind, "reportedAt": result.reported_at,
        "note": result.note, "files": [item.to_json() for item in result.files], "commit": result.commit,
    }
    if result.expired:
        data["contentExpired"] = True
    return data


def _kind_label(kind: str) -> str:
    if kind == UNKNOWN_REVIEW_KIND:
        return UNKNOWN_REVIEW_LABEL
    try:
        return REPORT_LABELS[ReportKind(kind)]
    except ValueError:
        return kind


def _file_line(item: ResultFile, *, display: Any, display_path: Any) -> str:
    digest = (item.sha256 or "")[:12]
    if item.path is not None:
        shown = display_path(item.path)
        if item.status == "local_reference":
            return f"文件：{shown}（只有引用，未计算 sha256）"
        return f"文件：{shown}（sha256 {digest}）" if digest else f"文件：{shown}"
    name = display(item.name)
    if item.status == "reference" or not digest:
        return f"文件：{name}（未传输，只有引用）"
    if item.status == "not_landed":
        return f"文件：{name}（sha256 {digest}，未落地）"
    return f"文件：{name}（sha256 {digest}）"


def lines(heading: str, result: LatestResult | None, *, display: Any = str, display_path: Any = str) -> list[str]:
    """文字输出：首行「<heading> 最新结果：#序号 类别（时刻）」，接着说明全文、附件与提交；没有结果只打一行。

    heading 由调用方给（本机「任务 <短号> 「标题」」，跨设备「跨设备任务 <短号>  标题」）；display 处理来自远端的
    文件名、display_path 处理落地路径（跨设备按远端字符串转义，本机原样）。说明照原样输出（与结果回执里的「结论」
    同一口径）。
    """
    if result is None:
        return [f"{heading} {NO_RESULT_TEXT}"]
    when = f"（{clock_text(result.reported_at)}）" if result.reported_at is not None else ""
    rows = [f"{heading} 最新结果：#{result.attempt} {_kind_label(result.kind)}{when}"]
    if result.expired:
        rows.append(EXPIRED_TEXT)
        return rows
    rows.append(f"说明：{result.note}" if result.note else "说明：（未附说明）")
    rows.extend(_file_line(item, display=display, display_path=display_path) for item in result.files)
    if result.commit is not None:
        if _COMMIT_SHAPE.fullmatch(result.commit):
            mark = "" if result.commit_verified else "（本机未找到该提交）"
            rows.append(f"提交：{result.commit}{mark}")
        else:
            rows.append(f"提交：未知取值（{display(result.commit)}）")
    return rows


def _stored_kind(task: Task, attempts: list[Attempt], attempt: Attempt, stored: dict[str, Any],
                 events: Store) -> str:
    """持久结果的类别：本版写入时记在 result.kind；旧行按工作状态推：failed、交接的 result；复核要分通过/要求修改——
    先看那次尝试的结论事件（还在时间线窗口里时），再看任务当前 verdict（它是最近一次复核），再看紧随其后的那次工作尝试：
    retry 在复核要求修改后交回实现方（handoff，返工），其余沿用复核角色（review，通过后 retry --force 重新复核），
    所以下一次是 handoff 记 changes、是 review 记 approve；仍判定不了的旧行记 UNKNOWN_REVIEW_KIND，不猜（§106 复核后小修 P2-01）。"""
    recorded = stored.get("kind")
    if isinstance(recorded, str) and recorded in RESULT_KINDS and recorded != ReportKind.BLOCKED.value:
        return recorded
    if attempt.work is Work.FAILED:
        return ReportKind.FAILED.value
    if attempt.role is not Role.REVIEW:
        return ReportKind.RESULT.value
    event = events.latest_event_for(task.id, (ReportKind.APPROVE.value, ReportKind.CHANGES.value), attempt.seq)
    if event is not None:
        return str(event["kind"])
    reviews = [item for item in work_attempts(attempts) if item.role is Role.REVIEW]
    if reviews and reviews[-1].seq == attempt.seq and task.verdict is not None:
        return ReportKind.APPROVE.value if task.verdict is Verdict.APPROVED else ReportKind.CHANGES.value
    following = next((item for item in work_attempts(attempts) if item.seq > attempt.seq), None)
    if following is not None and following.role is Role.HANDOFF:
        return ReportKind.CHANGES.value
    if following is not None and following.role is Role.REVIEW:
        return ReportKind.APPROVE.value
    return UNKNOWN_REVIEW_KIND


def local_latest(store: Store, task: Task) -> LatestResult | None:
    """本机任务的最新结果（§106 审计 A4）：候选以持久的 `attempts.result` 为准（result、failed、approve、changes 都写在
    那里，不受事件时间线 256 条上限影响）；blocked 不写 result，说明只在汇报事件的 detail.note 里，事件还在窗口内时才参与比较
    （事件被裁掉后就拿不到，已知限制）。按汇报时刻取最新，同一时刻序号大的优先、持久结果优先。"""
    attempts = store.attempts(task.id)
    candidates: list[tuple[float, int, int, LatestResult]] = []
    for attempt in work_attempts(attempts):
        stored = attempt.result
        if not isinstance(stored, dict):
            continue
        reported = stored.get("reportedAt")
        at = float(reported) if isinstance(reported, int | float) and not isinstance(reported, bool) else (
            attempt.work_at or attempt.created_at)
        candidates.append((at, attempt.seq, 1, _from_stored(attempt.seq, _stored_kind(task, attempts, attempt, stored, store),
                                                            stored, at)))
    event = store.latest_event(task.id, (ReportKind.BLOCKED.value,))
    if event is not None and isinstance(event.get("attemptSeq"), int):
        detail = event["detail"] if isinstance(event.get("detail"), dict) else {}
        note = detail.get("note")
        at = float(event["at"]) if isinstance(event.get("at"), int | float) else 0.0
        candidates.append((at, int(event["attemptSeq"]), 0, LatestResult(
            attempt=int(event["attemptSeq"]), kind=ReportKind.BLOCKED.value, reported_at=at,
            note=note if isinstance(note, str) else None)))
    if not candidates:
        return None
    return max(candidates, key=lambda item: item[:3])[3]


def _from_stored(seq: int, kind: str, stored: dict[str, Any], at: float) -> LatestResult:
    """持久结果 → LatestResult：说明、附件（汇报方就在本机，给原始路径）与提交。"""
    note = stored.get("note")
    files: list[ResultFile] = []
    raw_files = stored.get("files")
    for item in raw_files if isinstance(raw_files, list) else []:  # pyright: ignore[reportUnknownVariableType]
        if not isinstance(item, dict):
            continue
        path = item.get("path")  # pyright: ignore[reportUnknownMemberType,reportUnknownVariableType]
        size = item.get("size")  # pyright: ignore[reportUnknownMemberType,reportUnknownVariableType]
        digest = item.get("sha256")  # pyright: ignore[reportUnknownMemberType,reportUnknownVariableType]
        text = str(path) if path is not None else ""  # pyright: ignore[reportUnknownArgumentType]
        files.append(ResultFile(name=PurePath(text).name or text, path=text or None,
                                size=size if isinstance(size, int) else None,
                                sha256=digest if isinstance(digest, str) else None, status="local"))
    commit = stored.get("commit")
    return LatestResult(
        attempt=seq, kind=kind, reported_at=at, note=note if isinstance(note, str) else None, files=files,
        commit=str(commit["commit"]) if isinstance(commit, dict) and isinstance(commit.get("commit"), str) else None,  # pyright: ignore[reportUnknownMemberType,reportUnknownArgumentType]
        commit_verified=not isinstance(commit, dict) or commit.get("verified") is not False,  # pyright: ignore[reportUnknownMemberType]
    )
