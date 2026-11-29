"""`ab adopt` 会话接管（DESIGN §105）：角色判定与拒绝码、接手后的回执/补充/汇报归属、todo「可接手」、
tasks --orphaned、status 提示与联邦权威端/镜像端（§105.7 离线各项）。

本模块在 `bridge-windows` CI 选择集里：纯函数用例与 Windows 假内核 CLI 用例两种系统都跑；替身 Linux 发现与
本机账本、联邦库的夹具类在 Windows 上按选择器放行的 `POSIX-only:` 前缀跳过（与 test_bridge_note 同一做法）。
"""

from __future__ import annotations

from dataclasses import replace
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import bridge_support  # noqa: F401  导入即隔离宿主会话环境
import test_bridge_federation_cli as federation_cli  # 联邦夹具类自带 POSIX-only 跳过（已在选择集里导入）

from agentstatus_bridge import adopt, envelope, summary, views
from agentstatus_bridge.closure import delivered_endpoint
from agentstatus_bridge.endpoints import Caller
from agentstatus_bridge.labels import EVENT_LABELS, FEDERATION_EVENT_LABELS, REASON_TEXTS, reason_text
from agentstatus_bridge.naming import command_name
from agentstatus_bridge.model import (
    ADOPTED_AT_OPTION,
    ADOPTED_BY_OPTION,
    Attempt,
    Delivery,
    Endpoint,
    Flow,
    Provider,
    ReportKind,
    Role,
    Task,
    Work,
    adopted_by,
    effective_target,
    origin_is_receiver,
    work_attempts,
)
from agentstatus_bridge.platforms.linux.process import ProcessInfo
from agentstatus_bridge.reports import ReportError, ReportInput, apply_report
from agentstatus_bridge.store import Store
from bridge_support import FakeProc, endpoint, ref

# Windows CI 上的跳过原因：必须以选择器放行的 POSIX-only: 开头
LINUX_FIXTURE_REASON = "POSIX-only: 替身 Linux 发现与调用方、Linux 私有状态目录（Windows 缺省平台是真实 Win32）"
linux_fixture = unittest.skipUnless(os.name == "posix", LINUX_FIXTURE_REASON)

TASK_ID = "a" * 32
LEAD = ref(Provider.CODEX, "lead-thread", pid=3000, pane="%3", label="lead")
LEAD2 = ref(Provider.CODEX, "lead-thread-2", pid=3000, pane="%3", label="lead2")  # 同进程 /new 后的新 thread
IMPL = ref(Provider.CODEX, "impl-thread", pid=1000, pane="%1", label="impl")
IMPL2 = ref(Provider.CODEX, "impl-thread-2", pid=1000, pane="%1", label="impl2")  # 同进程换了 ID
OTHER = ref(Provider.CLAUDE, "other-session", pid=5000, pane="%5", label="other")


def make_task(**changes: object) -> Task:
    fields: dict[str, object] = dict(id=TASK_ID, created_at=10.0, updated_at=10.0, title="实现 X", flow=Flow.HANDOFF,
                                     origin=LEAD, reviewer=None)
    fields.update(changes)
    return Task(**fields)  # type: ignore[arg-type]


def make_attempt(seq: int = 1, role: Role = Role.HANDOFF, **changes: object) -> Attempt:
    fields: dict[str, object] = dict(
        id=f"{seq:032x}", task_id=TASK_ID, seq=seq, role=role, target=IMPL, message_id=f"{seq + 100:032x}",
        created_at=float(seq), body="正文", delivery=Delivery.QUEUED,
        work=Work.NONE if role is Role.NOTICE else Work.AWAITING_ACK)
    fields.update(changes)
    return Attempt(**fields)  # type: ignore[arg-type]


def adopted(attempt: Attempt, by=IMPL2, at: float = 50.0) -> Attempt:  # noqa: ANN001
    return replace(attempt, options={**attempt.options, ADOPTED_BY_OPTION: by.to_dict(), ADOPTED_AT_OPTION: at})


def presence(*present: object):  # noqa: ANN201
    """按会话 ID 给出在不在：列出的会话在，其余不在。"""
    alive = {getattr(item, "native_id", item) for item in present}
    return lambda reference: reference.native_id in alive


def agent(reference) -> Caller:  # noqa: ANN001
    return Caller(endpoint(reference), ProcessInfo(reference.pid, 1, reference.provider.value, reference.start_ticks))


class EffectiveTargetTests(unittest.TestCase):
    """有效目标与它的读方：closure、发起方是否接收方、摘要绑定（两种系统都跑）。"""

    def test_effective_target_prefers_a_wellformed_adopter_on_work_attempts_only(self) -> None:
        work = make_attempt()
        self.assertEqual(effective_target(work), IMPL)
        self.assertIsNone(adopted_by(work))
        self.assertEqual(effective_target(adopted(work)), IMPL2)
        # notice 上即使带了同名键也不算接手；形状坏的 adoptedBy 按没有处理（读方不猜）
        notice = adopted(make_attempt(2, Role.NOTICE))
        self.assertEqual(effective_target(notice), IMPL)
        for bad in ({}, {"provider": "codex"}, "x", {"provider": "nope", "nativeId": "a", "pid": 1, "startTicks": "1"}):
            with self.subTest(bad=bad):
                self.assertEqual(effective_target(replace(work, options={ADOPTED_BY_OPTION: bad})), IMPL)

    def test_delivered_endpoint_takes_the_adopter_as_a_whole(self) -> None:
        work = make_attempt(delivery_detail={"deliveredPid": 4321, "deliveredStart": "999", "deliveredPane": "%7"})
        self.assertEqual((delivered_endpoint(work).pid, delivered_endpoint(work).native_id), (4321, "impl-thread"))
        # 被接手后不把原会话的投递 PID 拼到接手方的会话 ID 上
        self.assertEqual(delivered_endpoint(adopted(work)), IMPL2)

    def test_origin_is_receiver_follows_the_adopter(self) -> None:
        work = adopted(make_attempt(), by=LEAD)
        self.assertTrue(origin_is_receiver(make_task(), work))
        self.assertFalse(origin_is_receiver(make_task(), make_attempt()))

    @linux_fixture  # Windows 的摘要绑定恒为空观察键（_observer_binding），两组相等，比不出差别
    def test_summary_binding_follows_the_adopter(self) -> None:
        # 接手方换了进程（不同 pid/pane）：绑定整组取接手方，不再是原目标那一组
        self.assertEqual(summary.binding(adopted(make_attempt(), by=OTHER)), summary.endpoint_binding(OTHER))
        self.assertNotEqual(summary.binding(adopted(make_attempt(), by=OTHER)), summary.binding(make_attempt()))

    def test_summary_entry_names_the_adopter_even_across_providers(self) -> None:
        # Codex 执行方被 Claude 会话接手：面板行的 provider 与显示名要与绑定同取接手方，不能一半一半
        shown = summary._task_entry(make_task(), [adopted(make_attempt(), by=OTHER)], now=100.0)["target"]
        self.assertEqual((shown["provider"], shown["label"]), ("claude", "claude@other"))
        self.assertEqual(shown["binding"], summary.endpoint_binding(OTHER))
        plain = summary._task_entry(make_task(), [make_attempt()], now=100.0)["target"]
        self.assertEqual((plain["provider"], plain["label"]), ("codex", "codex@impl"))

    def test_hints_and_silence_anchor_follow_the_adopter(self) -> None:
        from agentstatus_bridge.hints import PaneState, stopped_without_report
        from agentstatus_bridge.model import Runtime
        from agentstatus_bridge.reminders import silence_anchor
        work = make_attempt(delivery_at=10.0)  # Codex 已入队、未确证离队
        live = endpoint(IMPL2)
        pane = PaneState(Runtime.IDLE, 200.0, True)
        # 没被接手：原队列项未离队，停下提示压住；被接手后不再看原会话的队列
        self.assertIsNone(stopped_without_report(work, live, pane, now=1000.0))
        self.assertEqual(stopped_without_report(adopted(work, at=50.0), live, pane, now=1000.0), 200.0)
        # 接手时刻晚于那一轮结束：那一轮不能替接手方作证
        self.assertIsNone(stopped_without_report(adopted(work, at=300.0), live, pane, now=1000.0))
        self.assertEqual(silence_anchor([work], work), 10.0)
        self.assertEqual(silence_anchor([adopted(work, at=50.0)], adopted(work, at=50.0)), 50.0)

    def test_report_footer_is_the_handoff_footer(self) -> None:
        for role in (Role.HANDOFF, Role.REVIEW):
            with self.subTest(role=role):
                work = make_attempt(role=role)
                rendered = envelope.render(make_task(), work, sender="user", device="vm", command="ab")
                footer = envelope.report_footer(TASK_ID, work, command="ab")
                self.assertEqual(footer[0], "---")
                self.assertTrue(rendered.endswith("\n".join(footer)))
                self.assertIn(f"ab report {TASK_ID} --attempt 1", footer[2])


class ChooseTests(unittest.TestCase):
    """角色判定与拒绝码（§105.3）：两种角色 ×（原会话不在 / 在 + --force / 在且被拒）。"""

    def choose(self, task: Task, attempts: list[Attempt], me, present, *, wanted=None, force=False):  # noqa: ANN001,ANN201
        return adopt.choose(adopt.candidates(task, attempts, me, present=present), wanted=wanted, force=force)

    def code(self, *args: object, **kwargs: object) -> str:
        with self.assertRaises(adopt.AdoptError) as caught:
            self.choose(*args, **kwargs)  # type: ignore[arg-type]
        return caught.exception.code

    def test_each_role_absent_present_forced_and_refused(self) -> None:
        task, work = make_task(), make_attempt()
        # 发起方不在、执行方在：接发起方（不必 --as）
        chosen = self.choose(task, [work], OTHER, presence(IMPL))
        self.assertEqual((chosen.role, chosen.original, chosen.present), (adopt.ORIGIN, LEAD, False))
        # 执行方不在、发起方在：接执行方
        chosen = self.choose(task, [work], OTHER, presence(LEAD))
        self.assertEqual((chosen.role, chosen.original, chosen.attempt), (adopt.EXECUTOR, IMPL, work))
        # 两边都在：拒绝；--as 指定也拒绝；加 --force 才接，且记为强接
        self.assertEqual(self.code(task, [work], OTHER, presence(LEAD, IMPL)), "adopt_original_present")
        self.assertEqual(self.code(task, [work], OTHER, presence(LEAD, IMPL), wanted=adopt.ORIGIN),
                         "adopt_original_present")
        chosen = self.choose(task, [work], OTHER, presence(LEAD, IMPL), wanted=adopt.EXECUTOR, force=True)
        self.assertEqual((chosen.role, chosen.present), (adopt.EXECUTOR, True))
        # --force 不带 --as：两种都可接即歧义
        self.assertEqual(self.code(task, [work], OTHER, presence(LEAD, IMPL), force=True), "adopt_role_ambiguous")
        # 两边都不在：歧义，--as 选定
        self.assertEqual(self.code(task, [work], OTHER, presence()), "adopt_role_ambiguous")
        self.assertEqual(self.choose(task, [work], OTHER, presence(), wanted=adopt.ORIGIN).role, adopt.ORIGIN)

    def test_caller_is_never_a_candidate_for_its_own_role(self) -> None:
        task, work = make_task(), make_attempt()
        # 发起方自己：只剩执行方；执行方仍在 → 原会话在；执行方不在 → 接执行方
        self.assertEqual(self.code(task, [work], LEAD, presence(IMPL)), "adopt_original_present")
        self.assertEqual(self.choose(task, [work], LEAD, presence()).role, adopt.EXECUTOR)
        self.assertEqual(self.code(task, [work], LEAD, presence(), wanted=adopt.ORIGIN), "adopt_nothing")
        # 执行方自己：只剩发起方
        self.assertEqual(self.choose(task, [work], IMPL, presence()).role, adopt.ORIGIN)
        # 用户本人发起的任务没有可接的发起方
        self.assertEqual(self.code(make_task(origin=None), [work], OTHER, presence(IMPL), wanted=adopt.ORIGIN),
                         "adopt_nothing")

    def test_only_open_handed_over_handoffs_have_an_executor(self) -> None:
        task = make_task()
        cases = {
            "复核尝试": make_attempt(role=Role.REVIEW),
            "还在桥内排队": make_attempt(delivery=Delivery.PENDING),
            "确定未送达": make_attempt(delivery=Delivery.FAILED),
            "已取消": make_attempt(delivery=Delivery.CANCELLED),
            "已交结果": make_attempt(work=Work.RESULT),
            "受阻": make_attempt(work=Work.BLOCKED),
            "无法完成": make_attempt(work=Work.FAILED),
        }
        for name, work in cases.items():
            with self.subTest(name=name):
                self.assertEqual(self.code(task, [work], OTHER, presence(LEAD), wanted=adopt.EXECUTOR), "adopt_nothing")
                # 执行方交完结果退出、发起方 /clear：只有发起方可接，不要求写 --as
                self.assertEqual(self.choose(task, [work], OTHER, presence()).role, adopt.ORIGIN)
        for delivery in (Delivery.WRITTEN, Delivery.QUEUED, Delivery.DELIVERED, Delivery.HELD, Delivery.UNKNOWN):
            for work in (Work.AWAITING_ACK, Work.ACKNOWLEDGED, Work.IN_PROGRESS):
                with self.subTest(delivery=delivery, work=work):
                    attempt = make_attempt(delivery=delivery, work=work)
                    self.assertEqual(self.choose(task, [attempt], OTHER, presence(LEAD)).attempt, attempt)
        self.assertEqual(adopt.candidates(make_task(closed_at=20.0), [make_attempt()], OTHER, present=presence()), [])

    def test_adopt_nothing_names_the_unmet_condition(self) -> None:
        from agentstatus_bridge.labels import adopt_nothing_text
        task = make_task()
        cases = {
            "复核已送达未交结论": (make_attempt(role=Role.REVIEW), "review_open", "尚未交结论"),
            "复核还在排队": (make_attempt(role=Role.REVIEW, delivery=Delivery.PENDING), "not_handoff", "复核"),
            "还在桥内排队": (make_attempt(delivery=Delivery.PENDING), "not_delivered", "桥内排队"),
            "确定未送达": (make_attempt(delivery=Delivery.FAILED), "not_delivered", "未送达"),
            "已交结果": (make_attempt(work=Work.RESULT), "work_closed", "已交结果"),
            "受阻": (make_attempt(work=Work.BLOCKED), "work_closed", "受阻"),
            "无法完成": (make_attempt(work=Work.FAILED), "work_closed", "无法完成"),
            "就是执行方": (make_attempt(), "executor_is_me", "已是当前执行方"),
        }
        for name, (work, why, phrase) in cases.items():
            with self.subTest(name=name):
                code, attempt = adopt.why_not(task, [work], adopt.EXECUTOR)
                self.assertEqual(code, why)
                text = adopt_nothing_text([(adopt.EXECUTOR, code, attempt)], command="ab")
                self.assertTrue(text.startswith("没有可接手的执行方："), text)
                self.assertIn(phrase, text)
        self.assertEqual(adopt.why_not(task, [], adopt.EXECUTOR), ("no_work", None))
        self.assertEqual(adopt.why_not(task, [], adopt.ORIGIN), ("origin_is_me", None))
        self.assertEqual(adopt.why_not(make_task(origin=None), [], adopt.ORIGIN), ("no_origin", None))
        both = adopt_nothing_text([(adopt.ORIGIN, "origin_is_me", None),
                                   (adopt.EXECUTOR, "work_closed", make_attempt(work=Work.RESULT))], command="ab")
        self.assertEqual(both, "没有可接手的角色：发起方——本会话已是发起方；执行方——当前工作尝试已不在进行中（已交结果），没有可接的活")
        self.assertNotIn("{", adopt_nothing_text([(adopt.EXECUTOR, "not_handoff", make_attempt(role=Role.REVIEW))]))
        # §105.11 第二轮 R2：复核已要求修改时说下一次 retry 是返工，不给任何命令；已送达未交结论且给了任务引用时
        # 才接上带 --force 的改派写法
        from agentstatus_bridge.model import Verdict
        changes = make_task(verdict=Verdict.CHANGES)
        review = make_attempt(role=Role.REVIEW, work=Work.RESULT)
        self.assertEqual(adopt.why_not(changes, [review], adopt.EXECUTOR), ("review_changes", review))
        cmd = command_name()
        text = adopt_nothing_text([(adopt.EXECUTOR, "review_changes", review)], command=cmd, ref="aaaaaaaa",
                                  reviewer="claude@review")
        self.assertIn("复核方 claude@review 已要求修改：发起方下一次 retry 是把返工交给实现方，retry 不能更换复核方", text)
        self.assertEqual(copyable_commands(text), [])
        opened = adopt_nothing_text([(adopt.EXECUTOR, "review_open", make_attempt(role=Role.REVIEW))],
                                    command=cmd, ref="aaaaaaaa", reviewer="claude@review")
        self.assertEqual([command_shape(item) for item in copyable_commands(opened)], ["retry --force --to"])
        self.assertEqual(copyable_commands(adopt_nothing_text([(adopt.EXECUTOR, "review_open",
                                                                make_attempt(role=Role.REVIEW))], command=cmd)), [])

    def test_an_adopted_executor_is_judged_by_the_adopter(self) -> None:
        work = adopted(make_attempt())
        # 接手方本人不是候选；接手方在 → 原会话（= 接手方）在
        self.assertEqual(self.code(make_task(), [work], IMPL2, presence(LEAD), wanted=adopt.EXECUTOR), "adopt_nothing")
        self.assertEqual(self.code(make_task(), [work], OTHER, presence(LEAD, IMPL2), wanted=adopt.EXECUTOR),
                         "adopt_original_present")
        # 接手方也不在了：第三个会话可以再接，原会话写接手方
        chosen = self.choose(make_task(), [work], OTHER, presence(LEAD), wanted=adopt.EXECUTOR)
        self.assertEqual(chosen.original, IMPL2)

    def test_session_present_needs_complete_discovery_to_say_absent(self) -> None:
        live = [endpoint(IMPL), endpoint(LEAD2)]
        complete = lambda _provider: True  # noqa: E731
        self.assertTrue(adopt.session_present(IMPL, live, complete=complete))
        self.assertFalse(adopt.session_present(LEAD, live, complete=complete))
        # 发现为空、该 provider 没看全：都按在处理
        self.assertTrue(adopt.session_present(LEAD, [], complete=complete))
        self.assertTrue(adopt.session_present(LEAD, live, complete=lambda _provider: False))
        # 代际歧义也算在（与 target_gone 同一标准）
        twins = [endpoint(replace(LEAD, pid=3001)), endpoint(replace(LEAD, pid=3002))]
        self.assertTrue(adopt.session_present(LEAD, twins, complete=complete))
        # Codex 认不出 thread 的根进程仍持有它：在
        holder = replace(endpoint(replace(IMPL, native_id="-")), threads=("impl-thread",))
        self.assertTrue(adopt.session_present(IMPL, [holder], complete=complete))


class TodoAndOrphanTests(unittest.TestCase):
    """todo「可接手」（同 provider、同 (pid, start) 的合成端点）与 tasks --orphaned 的资格（§105.4、§105.3）。"""

    def test_same_process_new_id_sees_an_adoptable_line_with_explicit_role(self) -> None:
        task, work = make_task(), make_attempt()
        item = adopt.todo_item(task, [work], IMPL2, present=presence(LEAD), command="ab")
        assert item is not None
        self.assertEqual((item.category, item.attempt, item.commands),
                         ("adopt", 1, (f"ab adopt {TASK_ID} --as executor",)))
        item = adopt.todo_item(task, [work], LEAD2, present=presence(IMPL), command="ab")
        assert item is not None
        self.assertEqual(item.commands, (f"ab adopt {TASK_ID} --as origin",))
        # 联邦权威任务：命令用调用方给的引用；roles 只留发起方
        item = adopt.todo_item(task, [work], IMPL2, present=presence(), command="ab", scope="federation",
                               command_ref=f"{TASK_ID} --origin-device vm", roles=(adopt.ORIGIN,))
        self.assertIsNone(item)

    def test_no_line_when_the_caller_generation_comes_from_a_daemon(self) -> None:
        # §105.11 F4：调用方 (pid, start) 来自 daemon 时同 daemon 的会话都对得上，不做同进程判定
        task, work = make_task(), make_attempt()
        self.assertIsNotNone(adopt.todo_item(task, [work], IMPL2, present=presence(LEAD), command="ab"))
        self.assertIsNone(adopt.todo_item(task, [work], IMPL2, present=presence(LEAD), command="ab", me_source="daemon"))

    def test_no_line_when_present_other_process_other_provider_or_not_adoptable(self) -> None:
        task, work = make_task(), make_attempt()
        self.assertIsNone(adopt.todo_item(task, [work], IMPL2, present=presence(LEAD, IMPL), command="ab"))
        self.assertIsNone(adopt.todo_item(task, [work], replace(IMPL2, pid=1001), present=presence(LEAD), command="ab"))
        self.assertIsNone(adopt.todo_item(task, [work], replace(IMPL2, start_ticks="101"), present=presence(LEAD),
                                          command="ab"))
        self.assertIsNone(adopt.todo_item(task, [work], replace(IMPL2, provider=Provider.CLAUDE),
                                          present=presence(LEAD), command="ab"))
        self.assertIsNone(adopt.todo_item(task, [make_attempt(work=Work.RESULT)], IMPL2, present=presence(LEAD),
                                          command="ab"))
        # 实际收到消息的那一代也算「以前承载过」
        delivered = make_attempt(delivery_detail={"deliveredPid": 1700, "deliveredStart": "70"})
        item = adopt.todo_item(task, [delivered], replace(IMPL2, pid=1700, start_ticks="70"), present=presence(LEAD),
                               command="ab")
        self.assertIsNotNone(item)

    def test_both_roles_in_one_process_get_two_commands(self) -> None:
        same = replace(LEAD, native_id="lead-impl", pid=7000)
        task = make_task(origin=same)
        work = make_attempt(target=replace(IMPL, pid=7000))
        item = adopt.todo_item(task, [work], replace(same, native_id="new"), present=presence(), command="ab")
        assert item is not None
        self.assertEqual(item.commands, (f"ab adopt {TASK_ID} --as origin", f"ab adopt {TASK_ID} --as executor"))

    def test_orphaned(self) -> None:
        work = make_attempt()
        self.assertTrue(adopt.orphaned(make_task(), [work], present=presence(IMPL)))
        self.assertTrue(adopt.orphaned(make_task(), [work], present=presence(LEAD)))
        self.assertFalse(adopt.orphaned(make_task(), [work], present=presence(LEAD, IMPL)))
        # 执行方交完结果后退出不算孤儿；用户发起的任务没有发起会话
        self.assertFalse(adopt.orphaned(make_task(), [make_attempt(work=Work.RESULT)], present=presence(LEAD)))
        self.assertFalse(adopt.orphaned(make_task(origin=None), [make_attempt(work=Work.RESULT)], present=presence()))
        self.assertFalse(adopt.orphaned(make_task(accepted_at=20.0), [work], present=presence()))
        self.assertFalse(adopt.orphaned(make_task(options={"fyi": True}), [work], present=presence()))


class WindowsDuplicatePresenceTests(unittest.TestCase):
    """§105.11 可选项（Codex P3-01）：Windows Claude 同一 UUID 重复注册时，接手判在线要把重复记录算进去。"""

    def test_duplicate_registrations_count_as_present(self) -> None:
        from agentstatus_bridge.platforms.windows import claude_discovery, codex_discovery, commands
        old = endpoint(ref(Provider.CLAUDE, "claude-old-session", pid=7000, label="old"))
        twin = endpoint(replace(old.ref, pid=7001, start_ticks="1001"))
        unrelated = endpoint(ref(Provider.CLAUDE, "claude-other-session", pid=7100, label="other"))
        both = claude_discovery.Discovery(endpoints=(unrelated,), complete=True, duplicates=(old, twin))
        with (patch.object(commands, "claude_evidence", return_value=both),
              patch.object(commands, "evidence", return_value=codex_discovery.Discovery())):
            self.assertFalse(adopt.session_present(old.ref, commands.endpoints(), complete=commands.provider_complete))
            self.assertTrue(adopt.session_present(old.ref, commands.presence_endpoints(),
                                                  complete=commands.provider_complete))


class LabelTests(unittest.TestCase):
    """新原因码、事件标签与 Windows 命令集合（两种系统都跑）。"""

    def test_reason_codes_and_event_labels(self) -> None:
        for code in ("adopt_requires_session", "adopt_role_ambiguous", "adopt_nothing", "adopt_original_present",
                     "adopt_remote_executor_unsupported"):
            with self.subTest(code=code):
                self.assertIn(code, REASON_TEXTS)
                self.assertNotIn("{command}", reason_text(code, command="ab"))
        self.assertIn("--force", reason_text("adopt_original_present"))
        # 静态文案不带可照抄的动作命令（§105.11 第二轮）：跨设备执行方的通用说明只请发起方 status 查看
        self.assertIn("ab status", reason_text("adopt_remote_executor_unsupported", command="ab"))
        self.assertEqual(EVENT_LABELS["origin_adopted"], "新会话接手发起方")
        self.assertEqual(EVENT_LABELS["executor_adopted"], "新会话接手执行方")

    def test_native_send_boundary_is_labelled_on_the_local_timeline(self) -> None:
        # §105.6：Windows 本机账本也写这个事件（dispatch._windows_boundary），本机与联邦时间线同一标签
        from agentstatus_bridge.federation.commands import fed_event_text
        row = {"attemptSeq": 1, "at": 1.0, "kind": "native_send_boundary", "detail": {"provider": "codex"}}
        self.assertEqual(views._local_event_text(row), ("外调走到发送边界", ""))  # pyright: ignore[reportPrivateUsage]
        self.assertEqual(fed_event_text(row), ("外调走到发送边界", ""))
        self.assertNotIn("native_send_boundary", FEDERATION_EVENT_LABELS)

    def test_adopted_events_note_only_forced_takeovers(self) -> None:
        for kind in ("origin_adopted", "executor_adopted"):
            row = {"attemptSeq": None, "at": 1.0, "kind": kind, "detail": {"from": "codex@id:a", "to": "codex@id:b",
                                                                            "forced": True}}
            label, extra = views._local_event_text(row)  # pyright: ignore[reportPrivateUsage]
            self.assertEqual((label, extra), (EVENT_LABELS[kind], "原会话仍在线，按 --force 强接"))
            self.assertNotIn("codex@id", str(extra))
            row["detail"] = {"forced": False}
            self.assertEqual(views._local_event_text(row)[1], "")  # pyright: ignore[reportPrivateUsage]

    def test_nudge_footer_counts_per_executor(self) -> None:
        # §105.11 第二轮 P3-R1：接手后另催一次（F7），页脚不再说「每次尝试只发一次」，与 docs/ab-reference.md 统一
        from agentstatus_bridge.nudges import nudge_body
        for work in (make_attempt(), make_attempt(role=Role.REVIEW)):
            text = nudge_body(make_task(), work, command="ab")
            self.assertTrue(text.endswith("（这条由协作桥在你停下 5 分钟仍未汇报时发出，同一执行方任内最多一次，换人后重新计。）"),
                            text)
            self.assertNotIn("每次尝试", text)

    def test_windows_command_sets(self) -> None:
        from agentstatus_bridge.platforms.windows import commands
        self.assertIn("adopt", commands.WRITES)
        self.assertIn("adopt", commands.ALLOWED)
        # LIGHT 不做整体发现，原 Codex 会话会被误判成不在
        self.assertNotIn("adopt", commands.LIGHT)


@linux_fixture
class AttributionTests(unittest.TestCase):
    """汇报归属（Linux 分支）：接手后只认接手方；接手方那一代仍在时同会话别的进程不能代报；回滚限制。"""

    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.store = Store.open(self.root / "bridge")
        self.addCleanup(self.store.close)
        self.proc = FakeProc(self.root / "proc")

    def task(self, target=IMPL):  # noqa: ANN001,ANN201
        task, attempt = self.store.create_task(title="实现 X", flow=Flow.HANDOFF, origin=LEAD, origin_class="bypass",
                                               reviewer=None, target=target, body="原始要求", refs=[], now=10.0)
        self.assertTrue(self.store.begin_send(attempt.id, now=11.0, pid=1, start_ticks="1"))
        self.store.finish_send(attempt.id, delivery=Delivery.DELIVERED, reason="test", provider_ref=None,
                               detail={"deliveredPid": 1000, "deliveredStart": "100"}, now=12.0)
        return task, attempt

    def report(self, task_id: str, caller: Caller, kind: ReportKind = ReportKind.ACK) -> str:
        try:
            apply_report(self.store, ReportInput(task_ref=task_id, kind=kind), caller=caller, caller_class="bypass",
                         now=20.0, cwd=self.root, proc_root=self.proc.root, codex_home=self.root / "codex")
        except ReportError as error:
            return error.code
        return "ok"

    def test_only_the_adopter_reports_and_its_generation_is_checked(self) -> None:
        adopter = ref(Provider.CLAUDE, "adopter-session", pid=1700, start="77", pane="%7")
        task, attempt = self.task()
        self.store.adopt_executor(attempt.id, adopter, now=15.0, forced=False)
        # 原执行方（哪怕还活着）不再是接收方
        self.proc.add(1000, comm="codex", start="100")
        self.assertEqual(self.report(task.id, agent(IMPL)), "reporter_mismatch")
        # 接手方那一代仍在：同会话的另一个进程不能替它汇报；原会话的投递证据（1000/100）不参与核对
        self.proc.add(1700, comm="claude", start="77")
        self.assertEqual(self.report(task.id, agent(replace(adopter, pid=1800, start_ticks="88"))),
                         "reporter_generation_mismatch")
        self.assertEqual(self.report(task.id, agent(adopter)), "ok")

    def test_result_receipt_goes_to_origin_and_names_the_adopter(self) -> None:
        task, attempt = self.task()
        self.store.adopt_executor(attempt.id, IMPL2, now=15.0, forced=False)
        outcome = apply_report(self.store, ReportInput(task_ref=task.id, kind=ReportKind.RESULT, note="完成"),
                               caller=agent(IMPL2), caller_class="bypass", now=20.0, cwd=self.root,
                               proc_root=self.proc.root)
        [receipt] = outcome.followups
        self.assertEqual(receipt.target, LEAD)
        self.assertIn("codex@id:impl-thread-2", receipt.body)
        # 发起方自己接手了执行方：交结果不给自己发回执
        task2, attempt2 = self.task()
        self.store.adopt_executor(attempt2.id, LEAD, now=15.0, forced=False)
        outcome = apply_report(self.store, ReportInput(task_ref=task2.id, kind=ReportKind.RESULT), caller=agent(LEAD),
                               caller_class="bypass", now=20.0, cwd=self.root, proc_root=self.proc.root)
        self.assertEqual(outcome.followups, [])

    def test_rollback_to_a_reader_without_adopted_by_rejects_the_adopter(self) -> None:
        # 已知限制（§105.5）：旧版不认 adoptedBy，接手方的汇报按原目标核对、被判 reporter_mismatch
        from agentstatus_bridge.reports import _attribute  # pyright: ignore[reportPrivateUsage]
        task, attempt = self.task()
        self.store.adopt_executor(attempt.id, IMPL2, now=15.0, forced=False)
        stored = self.store.get_attempt(attempt.id)
        assert stored is not None
        old_view = replace(stored, options={key: value for key, value in stored.options.items()
                                            if key not in (ADOPTED_BY_OPTION, ADOPTED_AT_OPTION)})
        with self.assertRaises(ReportError) as caught:
            _attribute(old_view, ReportInput(task_ref=task.id, kind=ReportKind.ACK), agent(IMPL2), self.proc.root)
        self.assertEqual(caught.exception.code, "reporter_mismatch")
        self.assertEqual(_attribute(stored, ReportInput(task_ref=task.id, kind=ReportKind.ACK), agent(IMPL2),
                                    self.proc.root), "agent")


@linux_fixture
class StoreTests(unittest.TestCase):
    """store 的接管方法：同一事务、只改投 PENDING、事件 detail 不带名字与 pane（临时账本用 Linux 私有目录规则）。"""

    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.store = Store.open(Path(self._tmp.name) / "bridge")
        self.addCleanup(self.store.close)
        self.task, self.work = self.store.create_task(
            title="实现 X", flow=Flow.HANDOFF, origin=LEAD, origin_class="bypass", reviewer=None, target=IMPL,
            body="原始要求", refs=[], now=10.0)

    def notice(self, target=LEAD, **options: object) -> Attempt:  # noqa: ANN001
        return self.store.add_attempt(self.task.id, role=Role.NOTICE, target=target, body="通知", refs=[], now=11.0,
                                      sender=None, sender_class=None, options=dict(options))

    def test_adopt_origin_retargets_only_pending_notices_to_the_origin(self) -> None:
        pending = self.notice(receiptOf="result")
        sent = self.notice()
        self.assertTrue(self.store.begin_send(sent.id, now=12.0, pid=1, start_ticks="1"))
        self.store.finish_send(sent.id, delivery=Delivery.FAILED, reason="target_gone", provider_ref=None, detail={},
                               now=12.0)
        closure = self.notice(noticeKind="closure", closure="closed")
        note = self.notice(target=IMPL, noticeKind="note", forSeq=1)
        elsewhere = self.notice(target=OTHER)  # 排队中、但不是发给原发起方的普通通知：不动（§105.11 F13 钉 O2）
        moved = self.store.adopt_origin(self.task.id, LEAD2, now=20.0, forced=False)
        self.assertEqual(moved, 1)
        targets = {item.id: item.target for item in self.store.attempts(self.task.id)}
        self.assertEqual(targets[pending.id], LEAD2)
        self.assertEqual((targets[sent.id], targets[closure.id], targets[note.id], targets[elsewhere.id]),
                         (LEAD, LEAD, IMPL, OTHER))
        task = self.store.get_task(self.task.id)
        assert task is not None
        self.assertEqual((task.origin, task.updated_at), (LEAD2, 20.0))
        [event] = [item for item in self.store.events(self.task.id) if item["kind"] == "origin_adopted"]
        self.assertEqual(event["detail"], {"from": "codex@id:lead-thread", "to": "codex@id:lead-thread-2",
                                           "forced": False, "retargeted": 1})

    def test_adopt_executor_retargets_pending_notes_and_cancels_the_pending_nudge(self) -> None:
        pending_note = self.notice(target=IMPL, noticeKind="note", forSeq=1)
        nudge = self.notice(target=IMPL, noticeKind="nudge", reminderToken=f"{self.work.id}:nudge")
        sent_note = self.notice(target=IMPL, noticeKind="note", forSeq=1)
        self.assertTrue(self.store.begin_send(sent_note.id, now=12.0, pid=1, start_ticks="1"))
        other_seq = self.notice(target=IMPL, noticeKind="note", forSeq=9)
        receipt = self.notice()  # 发给发起方的：不动
        # 改投条数只算实际改投的补充；排队中的催促作废、不改投（§105.11 F7：接手时刻进了沉默锚点，它投出前也会过时）
        self.assertEqual(self.store.adopt_executor(self.work.id, IMPL2, now=20.0, forced=False), 1)
        saved = {item.id: item for item in self.store.attempts(self.task.id)}
        self.assertEqual(saved[pending_note.id].target, IMPL2)
        self.assertEqual((saved[nudge.id].target, saved[nudge.id].delivery, saved[nudge.id].delivery_reason),
                         (IMPL, Delivery.CANCELLED, "reminder_outdated"))
        self.assertEqual((saved[sent_note.id].target, saved[other_seq.id].target, saved[receipt.id].target),
                         (IMPL, IMPL, LEAD))

    def test_retarget_pending_refuses_claimed_attempts(self) -> None:
        pending = self.notice()
        self.assertTrue(self.store.begin_send(pending.id, now=12.0, pid=1, start_ticks="1"))
        self.assertFalse(self.store.retarget_pending(pending.id, target=LEAD2))
        self.assertEqual(self.store.get_attempt(pending.id).target, LEAD)  # type: ignore[union-attr]

    def test_adopt_executor_records_the_adopter_without_touching_the_target(self) -> None:
        self.store.adopt_executor(self.work.id, IMPL2, now=20.0, forced=True)
        stored = self.store.get_attempt(self.work.id)
        assert stored is not None
        self.assertEqual((stored.target, adopted_by(stored), stored.options[ADOPTED_AT_OPTION]), (IMPL, IMPL2, 20.0))
        self.store.adopt_executor(self.work.id, OTHER, now=30.0, forced=False)
        events = [item for item in self.store.events(self.task.id) if item["kind"] == "executor_adopted"]
        self.assertEqual([item["detail"] for item in events], [
            {"from": "codex@id:impl-thread", "to": "codex@id:impl-thread-2", "forced": True, "retargeted": 0},
            {"from": "codex@id:impl-thread-2", "to": "claude@id:other-session", "forced": False, "retargeted": 0}])
        self.assertEqual(events[0]["attemptSeq"], 1)
        notice = self.notice()
        with self.assertRaises(Exception) as caught:
            self.store.adopt_executor(notice.id, IMPL2, now=31.0, forced=False)
        self.assertEqual(getattr(caught.exception, "code", None), "attempt_not_reportable")


@linux_fixture
class AdoptCliTests(unittest.TestCase):
    """本机 CLI：接手两种角色、回执与补充的投递目标、_may_decide、todo、--orphaned、status 提示与退出码。"""

    def setUp(self) -> None:
        import test_bridge_cli as cli_tests
        self.cli_tests = cli_tests
        cli_tests.CliTests.setUp(self)  # type: ignore[arg-type]
        from agentstatus_bridge import cli
        self.cli = cli
        self.IMPL = endpoint(ref(Provider.CODEX, "impl-thread", pid=1000, pane="%1", label="impl", server=100))
        self.IMPL2 = endpoint(ref(Provider.CODEX, "impl-thread-2", pid=1000, pane="%1", label="impl2", server=100))
        self.LEAD = endpoint(ref(Provider.CODEX, "lead-thread", pid=3000, pane="%3", label="lead", server=100))
        self.LEAD2 = endpoint(ref(Provider.CODEX, "lead-thread-2", pid=3000, pane="%3", label="lead2", server=100))
        self.OTHER = endpoint(ref(Provider.CLAUDE, "other-session", pid=5000, pane="%5", label="other"))
        self.REVIEW = cli_tests.REVIEW
        self.endpoints = [self.IMPL, self.REVIEW, self.LEAD]

    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        return self.cli_tests.CliTests.run_cli(self, *argv)  # type: ignore[arg-type]

    def store(self) -> Store:
        return Store.open(self.state)  # type: ignore[attr-defined]

    def as_agent(self, item) -> Caller:  # noqa: ANN001
        return self.cli_tests.as_agent(item)

    def started(self, delivery: Delivery = Delivery.QUEUED) -> str:
        self.caller = self.as_agent(self.LEAD)
        code, out, err = self.run_cli("send", "--to", "codex@impl", "-m", "实现 X\n细节", "--no-wait", "--json")
        self.assertEqual(code, 0, err)
        task_id = json.loads(out)["id"]
        with self.store() as store:
            attempt = store.attempts(task_id)[-1]
            store.begin_send(attempt.id, now=1.0, pid=1, start_ticks="1")
            store.finish_send(attempt.id, delivery=delivery, reason="test", provider_ref=None, detail={}, now=2.0)
        return task_id

    def work(self, task_id: str) -> Attempt:
        with self.store() as store:
            return [item for item in store.attempts(task_id) if item.role is not Role.NOTICE][-1]

    def events(self, task_id: str, kind: str) -> list[dict[str, object]]:
        with self.store() as store:
            return [item for item in store.events(task_id) if item["kind"] == kind]

    def test_worker_snapshot_from_before_the_retarget_neither_claims_nor_fails(self) -> None:
        # §105.11 F1：worker 一轮先读出全部 PENDING，再逐条发现与领取；前面那条投递期间有人接手并改投了这条补充。
        # 拿着旧快照走生产领取路径，必须不领取、不判失败，留给下一轮按新目标处理
        from agentstatus_bridge.dispatch import Dispatcher
        from bridge_support import RecordingTransport
        task_id = self.started()
        self.caller = self.as_agent(self.LEAD)
        self.assertEqual(self.run_cli("note", task_id, "-m", "补一句")[0], 0)
        with self.store() as store:
            [snapshot] = [item for item in store.attempts_in((Delivery.PENDING,)) if item.is_note]
        self.assertEqual(snapshot.target, self.IMPL.ref)
        self.endpoints = [self.IMPL, self.IMPL2, self.LEAD]
        self.caller = self.as_agent(self.IMPL2)
        self.assertEqual(self.run_cli("adopt", task_id, "--as", "executor", "--force")[0], 0)
        transport = RecordingTransport(Provider.CODEX)
        with self.store() as store:
            worker = Dispatcher(store, lambda: [], {Provider.CODEX: transport})
            self.assertFalse(worker._claim(snapshot, now=50.0, pid=123, start_ticks="1", provider_ref=None))  # pyright: ignore[reportPrivateUsage]
            self.assertEqual(worker.dispatch(snapshot, [self.IMPL]), "skipped")
            # 迁移没发生就不算 failed（§105.11 第二轮顺带项）：worker 的 summary.failed 计数与账本一致
            self.assertEqual(worker._fail(snapshot, "target_gone", 51.0), "skipped")  # pyright: ignore[reportPrivateUsage]
            saved = store.get_attempt(snapshot.id)
        assert saved is not None
        self.assertEqual((saved.delivery, saved.target), (Delivery.PENDING, self.IMPL2.ref))
        self.assertEqual(transport.calls, [])
        # 下一轮按新目标领取并送到接手方
        with self.store() as store:
            worker = Dispatcher(store, lambda: [self.IMPL2], {Provider.CODEX: transport})
            [fresh] = [item for item in store.attempts_in((Delivery.PENDING,)) if item.is_note]
            self.assertEqual(worker.dispatch(fresh, [self.IMPL2]), "sent")
        self.assertTrue(transport.calls[0][0].ref.same_session(self.IMPL2.ref))
        # 对照（§105.11 第二轮顺带项）：目标没变、迁移真的发生时照旧返回 failed，worker 才会计入 summary.failed
        self.caller = self.as_agent(self.LEAD)
        self.assertEqual(self.run_cli("note", task_id, "-m", "再补一句")[0], 0)
        with self.store() as store:
            [pending] = [item for item in store.attempts_in((Delivery.PENDING,)) if item.is_note]
            worker = Dispatcher(store, lambda: [], {Provider.CODEX: transport})
            self.assertEqual(worker._fail(pending, "target_gone", 60.0), "failed")  # pyright: ignore[reportPrivateUsage]
            failed = store.get_attempt(pending.id)
        assert failed is not None
        self.assertIs(failed.delivery, Delivery.FAILED)

    def test_executor_adopt_after_clear_then_report_and_accept(self) -> None:
        task_id = self.started()
        self.endpoints = [self.IMPL2, self.REVIEW, self.LEAD]  # 执行方同进程换了 ID（/clear、/new）
        self.caller = self.as_agent(self.IMPL2)
        code, out, err = self.run_cli("adopt", task_id)
        self.assertEqual(code, 0, err)
        self.assertIn(f"已接手执行方：任务 {task_id[:8]}「实现 X」第 1 次尝试（原执行方 codex@id:impl-thread 已不在）", out)
        self.assertIn("实现 X\n细节", out)  # 正文：新会话可能从没收到交接
        self.assertIn(f'{command_name()} report {task_id} --attempt 1 --result --note "一句话结论"', out)
        self.assertIn("现状：进行中（", out)  # §105.11 F9：接手执行方也说明此刻的工作状态
        work = self.work(task_id)
        self.assertEqual((work.target, adopted_by(work)), (self.IMPL.ref, self.IMPL2.ref))
        [event] = self.events(task_id, "executor_adopted")
        self.assertEqual(event["detail"], {"from": "codex@id:impl-thread", "to": "codex@id:impl-thread-2",
                                           "forced": False, "retargeted": 0})
        # 补充发给接手方
        self.caller = self.as_agent(self.LEAD)
        self.assertEqual(self.run_cli("note", task_id, "-m", "顺便测 Y")[0], 0)
        with self.store() as store:
            [note] = [item for item in store.attempts(task_id) if item.is_note]
        self.assertEqual(note.target, self.IMPL2.ref)
        # 原执行方回来了也不能再汇报；接手方汇报后回执发给发起方
        self.caller = self.as_agent(self.IMPL)
        code, _out, err = self.run_cli("report", task_id, "--ack")
        self.assertEqual(code, 3)
        self.assertIn("reporter_mismatch", err)
        self.caller = self.as_agent(self.IMPL2)
        code, out, err = self.run_cli("report", task_id, "--result", "--note", "完成")
        self.assertEqual(code, 0, err)
        self.assertIn("已排队通知发起方", out)
        # 验收：结束回执发给接手方
        self.caller = self.as_agent(self.LEAD)
        code, out, err = self.run_cli("accept", task_id, "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual([item["target"] for item in json.loads(out)["closure"]["queued"]], ["codex@id:impl-thread-2"])

    def test_executor_adopt_prints_sent_notes_and_retargets_queued_ones(self) -> None:
        task_id = self.started()
        self.caller = self.as_agent(self.LEAD)
        # 补充带 --ref 附件（§105.11 F8）：接手输出照工作尝试的附件格式打出路径与哈希
        attached = Path(self.state).parent / "adopt-note-fixture.txt"  # type: ignore[attr-defined]
        attached.write_text("fixture", encoding="utf-8")
        self.assertEqual(self.run_cli("note", task_id, "-m", "已发出的补充", "--ref", str(attached))[0], 0)
        with self.store() as store:
            [sent] = [item for item in store.attempts(task_id) if item.is_note]
            store.begin_send(sent.id, now=3.0, pid=1, start_ticks="1")
            store.finish_send(sent.id, delivery=Delivery.DELIVERED, reason="t", provider_ref=None, detail={}, now=4.0)
        self.assertEqual(self.run_cli("note", task_id, "-m", "还在排队的补充")[0], 0)
        self.endpoints = [self.IMPL2, self.REVIEW, self.LEAD]
        self.caller = self.as_agent(self.IMPL2)
        code, out, err = self.run_cli("adopt", task_id)
        self.assertEqual(code, 0, err)
        self.assertIn("补充 #2：已发出的补充", out)
        after = out.split("补充 #2：已发出的补充", 1)[1]
        self.assertIn(f"引用文件：\n- {attached.resolve()}（sha256 ", after)
        self.assertNotIn("还在排队的补充", out)
        self.assertIn("还有 1 条排队中的补充已改投本会话", out)
        with self.store() as store:
            queued = [item for item in store.attempts(task_id) if item.is_note and item.delivery is Delivery.PENDING]
        self.assertEqual([item.target for item in queued], [self.IMPL2.ref])

    def test_adopter_sees_report_todo_and_mine(self) -> None:
        task_id = self.started()
        self.endpoints = [self.IMPL2, self.REVIEW, self.LEAD]
        self.caller = self.as_agent(self.IMPL2)
        self.assertEqual(self.run_cli("adopt", task_id)[0], 0)
        items = json.loads(self.run_cli("todo", "--json")[1])
        self.assertEqual([(item["category"], item["attempt"]) for item in items], [("report", 1)])
        self.assertEqual([item["id"] for item in json.loads(self.run_cli("tasks", "--mine", "--json")[1])["tasks"]],
                         [task_id])
        # 原会话回来了：待办里不再列给它；--to 按原目标照样匹配（改派过的同理）
        self.endpoints = [self.IMPL, self.IMPL2, self.REVIEW, self.LEAD]
        self.caller = self.as_agent(self.IMPL)
        self.assertEqual(json.loads(self.run_cli("todo", "--json")[1]), [])
        code, out, err = self.run_cli("tasks", "--to", "codex@impl", "--json")
        self.assertEqual((code, [item["id"] for item in json.loads(out)["tasks"]]), (0, [task_id]), err)

    def test_origin_adopt_retargets_pending_receipt_and_moves_decision_rights(self) -> None:
        task_id = self.started()
        # 执行方交结果时发起方还在：回执在桥内排队，发给原发起方
        self.caller = self.as_agent(self.IMPL)
        self.assertEqual(self.run_cli("report", task_id, "--result", "--note", "完成")[0], 0)
        self.endpoints = [self.IMPL, self.REVIEW, self.LEAD2]  # 发起方 /clear
        self.caller = self.as_agent(self.LEAD2)
        code, out, err = self.run_cli("adopt", task_id, "--json")
        self.assertEqual(code, 0, err)
        document = json.loads(out)
        self.assertEqual(document["adopted"], {"role": "origin", "from": "codex@id:lead-thread", "forced": False})
        self.assertEqual((document["ok"], document["command"], document["retargeted"]), (True, "adopt", 1))
        self.assertEqual(document["origin"]["nativeId"], "lead-thread-2")
        with self.store() as store:
            [receipt] = [item for item in store.attempts(task_id) if item.role is Role.NOTICE]
        self.assertEqual(receipt.target, self.LEAD2.ref)
        # 验收权跟着走：原发起方不再能决定，新发起方可以
        self.caller = self.as_agent(self.LEAD)
        code, _out, err = self.run_cli("accept", task_id)
        self.assertEqual(code, 3)
        self.assertIn("accept_not_allowed", err)
        self.caller = self.as_agent(self.LEAD2)
        self.assertEqual(self.run_cli("accept", task_id)[0], 0)

    def test_origin_text_output_shows_state_and_next_step(self) -> None:
        task_id = self.started()
        self.caller = self.as_agent(self.IMPL)
        self.assertEqual(self.run_cli("report", task_id, "--result", "--note", "完成")[0], 0)
        self.endpoints = [self.IMPL, self.REVIEW, self.LEAD2]
        self.caller = self.as_agent(self.LEAD2)
        code, out, err = self.run_cli("adopt", task_id)
        self.assertEqual(code, 0, err)
        self.assertIn(f"已接手发起方：任务 {task_id[:8]}「实现 X」（原发起方 codex@id:lead-thread 已不在）", out)
        self.assertIn("已把 1 条还没发出的通知改投本会话", out)
        self.assertIn("待验收", out)
        self.assertIn("下一步：", out)

    def test_present_original_needs_force_and_is_recorded(self) -> None:
        task_id = self.started()
        self.endpoints = [self.IMPL, self.REVIEW, self.LEAD, self.OTHER]
        self.caller = self.as_agent(self.OTHER)
        code, out, err = self.run_cli("adopt", task_id, "--as", "executor", "--json")
        self.assertEqual(code, 3, err)
        self.assertEqual(json.loads(out).get("code"), "adopt_original_present")
        self.assertIsNone(adopted_by(self.work(task_id)))
        code, out, err = self.run_cli("adopt", task_id, "--as", "executor", "--force", "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["adopted"]["forced"], True)
        # §105.11 F14：接执行方的 --json 带汇报命令，与文字页脚同源
        self.assertIn("reportCommands", json.loads(out))
        commands = json.loads(out)["reportCommands"]
        self.assertEqual(commands, envelope.report_commands(task_id, self.work(task_id), command=command_name()))
        self.assertEqual([item["label"] for item in commands],
                         ["开始处理", "完成", "还在做（长任务保活）", "需要发起方回答", "受阻或无法完成"])
        self.assertEqual(commands[0]["command"], f"{command_name()} report {task_id} --attempt 1 --ack")
        self.assertEqual(adopted_by(self.work(task_id)), self.OTHER.ref)
        [event] = self.events(task_id, "executor_adopted")
        self.assertIs(event["detail"]["forced"], True)  # type: ignore[index]
        # 发起方同样
        code, _out, err = self.run_cli("adopt", task_id, "--as", "origin")
        self.assertEqual(code, 3)
        self.assertIn("adopt_original_present", err)
        code, out, err = self.run_cli("adopt", task_id, "--as", "origin", "--force", "--json")
        self.assertEqual(code, 0, err)
        self.assertNotIn("reportCommands", json.loads(out))  # 接发起方不带
        self.assertIs(self.events(task_id, "origin_adopted")[0]["detail"]["forced"], True)  # type: ignore[index]

    def test_incomplete_discovery_counts_as_present(self) -> None:
        task_id = self.started()
        # 本轮 Codex 发现没看全：找不到原执行方也不能断言它不在，要 --force
        self.endpoints = [replace(item, round_incomplete=frozenset({"codex"})) for item in (self.IMPL2, self.REVIEW, self.LEAD)]
        self.caller = self.as_agent(self.endpoints[0])
        code, out, err = self.run_cli("adopt", task_id, "--json")
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_original_present"), err)
        self.assertEqual(json.loads(self.run_cli("tasks", "--orphaned", "--json")[1])["tasks"], [])
        self.assertEqual(self.run_cli("adopt", task_id, "--as", "executor", "--force")[0], 0)

    def test_exit_codes_for_refusals(self) -> None:
        task_id = self.started()
        self.endpoints = [self.REVIEW, self.OTHER]  # 发起方与执行方都不在
        self.caller = self.as_agent(self.OTHER)
        code, out, err = self.run_cli("adopt", task_id, "--json")
        self.assertEqual((code, json.loads(out).get("code")), (2, "adopt_role_ambiguous"), err)
        self.caller = self.cli_tests.USER
        code, out, _err = self.run_cli("adopt", task_id, "--json")
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_requires_session"))
        self.caller = self.as_agent(self.OTHER)
        self.assertEqual(self.run_cli("adopt", task_id, "--as", "origin")[0], 0)
        # 本会话已是发起方，执行方的工作也已交完：没有可接的角色
        self.caller = self.as_agent(self.IMPL)
        self.endpoints = [self.IMPL, self.REVIEW, self.OTHER]
        self.assertEqual(self.run_cli("report", task_id, "--result")[0], 0)
        self.caller = self.as_agent(self.OTHER)
        code, out, _err = self.run_cli("adopt", task_id, "--json")
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_nothing"))
        self.assertEqual(json.loads(out).get("reasonText"),
                         "没有可接手的角色：发起方——本会话已是发起方；执行方——当前工作尝试已不在进行中（已交结果），没有可接的活")
        # 写了 --as executor：只说执行方哪一条不满足，文字与 JSON 同一句
        code, out, err = self.run_cli("adopt", task_id, "--as", "executor")
        self.assertEqual(code, 3)
        self.assertIn("没有可接手的执行方：当前工作尝试已不在进行中（已交结果），没有可接的活 [adopt_nothing]", err)
        self.assertEqual(self.run_cli("accept", task_id)[0], 0)
        code, out, _err = self.run_cli("adopt", task_id, "--json")
        self.assertEqual((code, json.loads(out).get("code")), (3, "task_finished"))
        code, _out, err = self.run_cli("adopt", "f" * 32)
        self.assertEqual(code, 2, err)

    def test_retry_without_to_goes_to_the_adopter(self) -> None:
        task_id = self.started()
        self.endpoints = [self.IMPL2, self.REVIEW, self.LEAD]
        self.caller = self.as_agent(self.IMPL2)
        self.assertEqual(self.run_cli("adopt", task_id)[0], 0)
        self.assertEqual(self.run_cli("report", task_id, "--blocked", "--note", "缺权限")[0], 0)
        self.caller = self.as_agent(self.LEAD)
        code, out, err = self.run_cli("retry", task_id, "-m", "已开权限")
        self.assertEqual(code, 0, err)
        self.assertIn("codex@id:impl-thread-2", out)
        self.assertEqual(self.work(task_id).target, self.IMPL2.ref)

    def test_todo_lists_adoptable_last_and_tasks_orphaned(self) -> None:
        task_id = self.started()
        # 接手方另发起一个任务，交了结果，待它验收：用来核对「可接手」排在最后
        self.caller = self.as_agent(self.IMPL2)
        self.endpoints = [self.IMPL2, self.REVIEW, self.LEAD]
        code, out, err = self.run_cli("send", "--to", "claude@review", "-m", "复查", "--no-wait", "--json")
        self.assertEqual(code, 0, err)
        second = json.loads(out)["id"]
        with self.store() as store:
            attempt = store.attempts(second)[0]
            store.begin_send(attempt.id, now=1.0, pid=1, start_ticks="1")
            store.finish_send(attempt.id, delivery=Delivery.DELIVERED, reason="t", provider_ref=None, detail={}, now=2.0)
        self.caller = self.as_agent(self.REVIEW)
        self.assertEqual(self.run_cli("report", second, "--result")[0], 0)
        self.caller = self.as_agent(self.IMPL2)
        code, out, err = self.run_cli("todo", "--json")
        self.assertEqual(code, 0, err)
        items = json.loads(out)
        self.assertEqual([(item["category"], item["taskId"]) for item in items], [("accept", second), ("adopt", task_id)])
        cmd = command_name()
        self.assertEqual(items[-1]["commands"], [f"{cmd} adopt {task_id} --as executor"])
        code, out, _err = self.run_cli("todo")
        self.assertEqual(out.splitlines()[-1], f"可接手  {task_id[:8]}  实现 X  → {cmd} adopt {task_id} --as executor")
        # 别的进程里的会话看不到这一行
        self.caller = self.as_agent(self.OTHER)
        self.endpoints = [self.IMPL2, self.REVIEW, self.LEAD, self.OTHER]
        self.assertEqual(json.loads(self.run_cli("todo", "--json")[1]), [])
        # --orphaned：只列执行方已不在的那一项；可与其他筛选组合；发现为空时不列
        code, out, err = self.run_cli("tasks", "--orphaned", "--json")
        self.assertEqual(code, 0, err)
        self.assertEqual([item["id"] for item in json.loads(out)["tasks"]], [task_id])
        self.assertEqual(json.loads(self.run_cli("tasks", "--orphaned", "--grep", "复查", "--json")[1])["tasks"], [])
        self.endpoints = []
        self.assertEqual(json.loads(self.run_cli("tasks", "--orphaned", "--json")[1])["tasks"], [])

    def deliver_last(self, task_id: str, delivery: Delivery = Delivery.DELIVERED) -> None:
        with self.store() as store:
            attempt = [item for item in store.attempts(task_id) if item.role is not Role.NOTICE][-1]
            store.begin_send(attempt.id, now=5.0, pid=1, start_ticks="1")
            store.finish_send(attempt.id, delivery=delivery, reason="t", provider_ref=None, detail={}, now=6.0)

    def review_requested(self) -> str:
        """执行方已交结果、复核请求已送达复核方（当前工作尝试是复核）。"""
        self.endpoints = [self.IMPL, self.REVIEW, self.LEAD]
        self.caller = self.as_agent(self.LEAD)
        code, out, err = self.run_cli("send", "--to", "codex@impl", "--review-by", "claude@review", "-m", "实现 X",
                                      "--no-wait", "--json")
        self.assertEqual(code, 0, err)
        task_id = json.loads(out)["id"]
        self.deliver_last(task_id)
        self.caller = self.as_agent(self.IMPL)
        self.assertEqual(self.run_cli("report", task_id, "--result", "--note", "完成")[0], 0)
        self.deliver_last(task_id)
        return task_id

    def test_review_missing_is_not_an_adopt_hint_and_refusals_name_the_role(self) -> None:
        # §105.11 F3（Opus P2-1 / Codex P2-06）：复核方 /clear 后，status 不再叫新会话 adopt，改为提示发起方带 --force 改派；
        # 新复核会话照着拒绝说明做（写 --as），不会把发起方接走
        task_id = self.review_requested()
        review2 = endpoint(ref(Provider.CLAUDE, "review-session-2", pid=2000, pane="%2", label="review2"))
        self.endpoints = [self.IMPL, review2, self.LEAD]
        self.caller = self.as_agent(self.LEAD)
        code, out, err = self.run_cli("status", task_id)
        self.assertEqual(code, 0, err)
        [hint] = [line for line in out.splitlines() if line.startswith("提示：当前未发现")]
        self.assertNotIn(" adopt ", hint)
        self.assertIn(f'发起方确认重复复核的风险后可 {command_name()} retry {task_id[:8]} --force --to "新的复核会话" 改派', hint)
        self.assertTrue(hint.endswith("复核方换成新会话时不能接手"), hint)
        # 照提示由发起方改派（复核已送达、没有结论，要 --force）：抠出命令、占位换成新复核会话后照抄执行
        [argv] = copyable_commands(hint)
        self.assertEqual(argv[-1], REVIEWER_PLACEHOLDER)
        code, out, err = self.run_cli(*argv[:-1], "claude@review2")
        self.assertEqual(code, 0, (out, err))
        # 不照提示、直接 adopt：发起方仍在线，说明点名角色与原会话，强接写法带 --as origin，并说清复核方不接手
        task_id = self.review_requested()
        self.endpoints = [self.IMPL, review2, self.LEAD]
        self.caller = self.as_agent(review2)
        code, out, err = self.run_cli("adopt", task_id, "--json")
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_original_present"), err)
        cmd = command_name()
        self.assertEqual(json.loads(out).get("reasonText"),
                         f"发起方的原会话 codex@id:lead-thread 仍在线：确要接手发起方请执行 {cmd} adopt {task_id[:8]} --as origin"
                         " --force（会记一条事件）；也可以先去原会话处理（执行方不可接：当前工作尝试是复核，复核方 "
                         f"claude@id:review-session 尚未交结论，复核方不接手；发起方确认重复复核的风险后可 {cmd} retry "
                         f'{task_id[:8]} --force --to "新的复核会话" 改派（占位换成 {cmd} peers 里能收件的会话；原复核方可能仍在复核））')
        with self.store() as store:
            task = store.get_task(task_id)
        assert task is not None and task.origin is not None
        self.assertEqual(task.origin, self.LEAD.ref)

    def test_new_attempts_after_origin_adoption_are_sent_as_the_new_origin(self) -> None:
        # §105.11 F6（Codex P2-01）：接手发起方后，新发起方的返工与自动排的复核以当前发起方与接手时记下的类别发出；
        # 历史尝试保持原样
        with patch.object(self.cli, "permission_class", return_value="bypass"):
            task_id = self.started()
        self.caller = self.as_agent(self.IMPL)
        self.assertEqual(self.run_cli("report", task_id, "--blocked", "--note", "缺权限")[0], 0)
        self.endpoints = [self.IMPL, self.REVIEW, self.LEAD2]
        self.caller = self.as_agent(self.LEAD2)
        with patch.object(self.cli, "permission_class", return_value="prompting"):
            code, out, err = self.run_cli("adopt", task_id, "--as", "origin")
        self.assertEqual(code, 0, err)
        # §105.11 F12：结束回执从不发给发起方，接发起方的说明不提它
        self.assertIn("之后的结果回执与提醒发给本会话", out)
        self.assertNotIn("结束回执发给本会话", out)
        self.assertEqual(self.run_cli("retry", task_id, "-m", "已开权限")[0], 0)
        with self.store() as store:
            first, rework = [item for item in store.attempts(task_id) if item.role is not Role.NOTICE]
        self.assertEqual((first.sender, first.sender_class), (self.LEAD.ref, "bypass"))
        self.assertEqual((rework.sender, rework.sender_class), (self.LEAD2.ref, "prompting"))
        # 复核流程：接手发起方后执行方交结果，自动排的复核代表新发起方
        self.endpoints = [self.IMPL, self.REVIEW, self.LEAD]
        self.caller = self.as_agent(self.LEAD)
        with patch.object(self.cli, "permission_class", return_value="bypass"):
            code, out, err = self.run_cli("send", "--to", "codex@impl", "--review-by", "claude@review", "-m", "实现 Y",
                                          "--no-wait", "--json")
        self.assertEqual(code, 0, err)
        review_task = json.loads(out)["id"]
        self.deliver_last(review_task)
        self.endpoints = [self.IMPL, self.REVIEW, self.LEAD2]
        self.caller = self.as_agent(self.LEAD2)
        with patch.object(self.cli, "permission_class", return_value="prompting"):
            self.assertEqual(self.run_cli("adopt", review_task, "--as", "origin")[0], 0)
        self.caller = self.as_agent(self.IMPL)
        self.assertEqual(self.run_cli("report", review_task, "--result", "--note", "完成")[0], 0)
        with self.store() as store:
            [review] = [item for item in store.attempts(review_task) if item.role is Role.REVIEW]
        self.assertEqual((review.sender, review.sender_class), (self.LEAD2.ref, "prompting"))

    def test_a_session_without_an_inbox_cannot_adopt_the_executor(self) -> None:
        # §105.11 F5（Codex P2-04）：只读 provider 没有收件通道，接执行方会让补充、催促、结束回执都送不到；发起方照旧可接
        task_id = self.started()
        grok = endpoint(ref(Provider.GROK, "grok-2", pid=9301, label="grok"), issues=("no_inbox",))
        self.endpoints = [self.LEAD, grok]
        self.caller = self.as_agent(grok)
        code, out, err = self.run_cli("adopt", task_id, "--as", "executor", "--json")
        self.assertEqual(code, 3, (out, err))
        self.assertEqual(json.loads(out).get("code"), "adopt_requires_inbox", err)
        self.assertIsNone(adopted_by(self.work(task_id)))
        self.assertEqual(self.events(task_id, "executor_adopted"), [])
        # 发起方一侧照旧：原发起方不在时可接
        self.endpoints = [self.IMPL, grok]
        code, out, err = self.run_cli("adopt", task_id, "--as", "origin", "--json")
        self.assertEqual(code, 0, (out, err))

    def test_original_present_says_live_or_unsure_and_names_the_wanted_role(self) -> None:
        task_id = self.started()
        other_impl = endpoint(ref(Provider.CODEX, "impl-thread-9", pid=1900, pane="%9", label="impl9", server=100))
        # 原执行方确实在线
        self.endpoints = [self.IMPL, other_impl, self.LEAD]
        self.caller = self.as_agent(other_impl)
        code, out, _err = self.run_cli("adopt", task_id, "--as", "executor", "--json")
        self.assertEqual((code, json.loads(out).get("reasonText")),
                         (3, "执行方的原会话 codex@id:impl-thread 仍在线：确要接手执行方请执行 "
                             f"{command_name()} adopt {task_id[:8]} --as executor --force（会记一条事件）；也可以先去原会话处理"))
        # 发起方已退出、原执行方仍在：照 status 提示写 --as executor 不会把发起方接走（不写 --as 时只有发起方可接，会接它）
        self.endpoints = [self.IMPL, other_impl, self.REVIEW]
        code, out, _err = self.run_cli("adopt", task_id, "--as", "executor", "--json")
        self.assertEqual(json.loads(out).get("code"), "adopt_original_present")
        with self.store() as store:
            self.assertEqual(store.get_task(task_id).origin, self.LEAD.ref)  # type: ignore[union-attr]
        # 本轮 Codex 发现没看全：说「无法确认已退出」，不说在线
        self.endpoints = [replace(item, round_incomplete=frozenset({"codex"})) for item in (other_impl, self.LEAD)]
        self.caller = self.as_agent(self.endpoints[0])
        code, out, _err = self.run_cli("adopt", task_id, "--as", "executor", "--json")
        self.assertEqual(json.loads(out).get("code"), "adopt_original_present")
        self.assertIn("执行方的原会话 codex@id:impl-thread 本轮发现不全、无法确认已退出（按在线处理）", json.loads(out).get("reasonText"))

    def test_status_hint_suggests_adopt_when_the_receiver_is_missing(self) -> None:
        task_id = self.started()
        self.endpoints = [self.IMPL2, self.REVIEW, self.LEAD]
        self.caller = self.as_agent(self.LEAD)
        code, out, err = self.run_cli("status", task_id)
        self.assertEqual(code, 0, err)
        self.assertIn("当前未发现 codex@id:impl-thread 的会话", out)
        self.assertIn(f"若它已换成新会话（/clear、/new），新会话可 {command_name()} adopt {task_id[:8]} --as executor 接手",
                      out)
        # 接手后：尝试行注明接手方，提示改看接手方（接手方在，不再提示未发现）
        self.caller = self.as_agent(self.IMPL2)
        self.assertEqual(self.run_cli("adopt", task_id)[0], 0)
        code, out, err = self.run_cli("status", task_id, "--json")
        self.assertEqual(code, 0, err)
        document = json.loads(out)
        self.assertFalse(document["targetSessionMissing"])
        self.assertEqual(document["attempts"][0]["adoptedBy"]["nativeId"], "impl-thread-2")
        self.assertEqual(document["attempts"][0]["target"]["nativeId"], "impl-thread")
        code, out, err = self.run_cli("status", task_id)
        self.assertIn("（已由 codex@id:impl-thread-2 接手）", out)
        self.assertIn("新会话接手执行方", out)


@linux_fixture
class AdoptNudgeTests(unittest.TestCase):
    """worker 催促（§104.9 一）发给接手方：借 test_bridge_silence.NudgeTests 的 worker、发现与 observer 夹具。"""

    def setUp(self) -> None:
        import test_bridge_silence as silence
        self.silence = silence
        silence.NudgeTests.setUp(self)  # type: ignore[arg-type]

    def tearDown(self) -> None:
        self.silence.NudgeTests.tearDown(self)  # type: ignore[arg-type]

    def _run(self) -> None:
        self.silence.NudgeTests._run(self)  # type: ignore[arg-type]  # pyright: ignore[reportPrivateUsage]

    def _discover(self):  # noqa: ANN202
        return self.silence.NudgeTests._discover(self)  # type: ignore[arg-type]  # pyright: ignore[reportPrivateUsage]

    def _observe(self):  # noqa: ANN202
        return self.silence.NudgeTests._observe(self)  # type: ignore[arg-type]  # pyright: ignore[reportPrivateUsage]

    def test_nudge_goes_to_the_adopter(self) -> None:
        gone = ref(Provider.CLAUDE, "gone-session", pid=6000, pane="%6", label="gone")
        task_id, work_id = self.silence.NudgeTests._prepare(self, target=gone)  # type: ignore[arg-type]  # pyright: ignore[reportPrivateUsage]
        self.store.adopt_executor(work_id, self.silence.WORKER, now=self.now, forced=False)  # type: ignore[attr-defined]
        self.now = self.ended + 300  # type: ignore[attr-defined]
        self.dispatcher._nudge_next_check = 0.0  # type: ignore[attr-defined]  # pyright: ignore[reportPrivateUsage]
        self._run()
        [nudge] = [item for item in self.store.attempts(task_id) if item.is_nudge]  # type: ignore[attr-defined]
        self.assertEqual(nudge.target, self.silence.WORKER)

    def test_the_old_pending_nudge_is_cancelled_and_the_adopter_can_still_be_nudged(self) -> None:
        # §105.11 F7（Codex P2-05）：原执行方停下未汇报、worker 已排出催促，然后新会话接手。原来那条催促作废、不改投，
        # 改投条数不算它；它不占接手方的名额，接手方沉默时照样再催一次
        from agentstatus_bridge.model import NOTICE_KIND_OPTION, NUDGE_KIND, REMINDER_OPTION
        gone = ref(Provider.CLAUDE, "gone-session", pid=6000, pane="%6", label="gone")
        task_id, work_id = self.silence.NudgeTests._prepare(self, target=gone)  # type: ignore[arg-type]  # pyright: ignore[reportPrivateUsage]
        store = self.store  # type: ignore[attr-defined]
        old = store.add_attempt(task_id, role=Role.NOTICE, target=gone, body="催", refs=[], now=self.now,  # type: ignore[attr-defined]
                                sender=None, sender_class=None,
                                options={NOTICE_KIND_OPTION: NUDGE_KIND, REMINDER_OPTION: f"{work_id}:nudge"})
        self.assertEqual(store.adopt_executor(work_id, self.silence.WORKER, now=self.now, forced=False), 0)  # type: ignore[attr-defined]
        cancelled = store.get_attempt(old.id)
        assert cancelled is not None
        self.assertEqual((cancelled.delivery, cancelled.delivery_reason, cancelled.target),
                         (Delivery.CANCELLED, "reminder_outdated", gone))
        self.now = self.ended + 300  # type: ignore[attr-defined]
        self.dispatcher._nudge_next_check = 0.0  # type: ignore[attr-defined]  # pyright: ignore[reportPrivateUsage]
        self._run()
        fresh = [item for item in store.attempts(task_id) if item.is_nudge and item.id != old.id]
        self.assertEqual(len(fresh), 1, fresh)
        self.assertEqual(fresh[0].target, self.silence.WORKER)
        self.assertIn(fresh[0].delivery, (Delivery.PENDING, Delivery.WRITTEN))  # 同一轮 worker 可能已发出
        self.assertTrue(str(fresh[0].options[REMINDER_OPTION]).startswith(f"{work_id}:adopted-"))


class FedAdoptTests(federation_cli.FedCliCase):
    """联邦：权威端接发起方（改 origin/originActor、revision 加一、镜像收得下、回执与验收跟新发起方），镜像端被拒。"""

    def test_authority_origin_adopt_and_mirror_refusal(self) -> None:
        from agentstatus_bridge.federation.fedstore import FederatedStore
        task_id = self.delivered_task()
        origin = federation_cli.ORIGIN
        fresh = endpoint(replace(origin.ref, native_id="0000000a-1111-4222-8333-555555555555"), name="lead2")
        federation_cli.register_claude_session(fresh.ref)  # 同 pid 的注册记录换成新会话（/clear）
        self.endpoints["vm"] = [fresh, federation_cli.LOCAL_REVIEW]
        # todo 提示「可接手」，命令带 --origin-device 与 --as origin
        code, out, err = self.run_on("vm", "todo", "--json", caller=federation_cli.as_agent(fresh))
        self.assertEqual(code, 0, err)
        self.assertEqual([item["commands"] for item in json.loads(out) if item["category"] == "adopt"],
                         [[f"{command_name()} adopt {task_id} --origin-device vm --as origin"]])
        with FederatedStore.open(self.states["vm"]) as store:
            before = store.get_task(federation_cli.DEV_A, task_id).revision  # type: ignore[union-attr]
        # 权威端执行方不支持；镜像那边的执行方由下面单独核对
        code, out, _err = self.run_on("vm", "adopt", task_id, "--as", "executor", "--json")
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_remote_executor_unsupported"))
        code, out, err = self.run_on("vm", "adopt", task_id, "--json")
        self.assertEqual(code, 0, err)
        document = json.loads(out)
        self.assertEqual(document["adopted"], {"role": "origin", "from": f"claude@id:{federation_cli.CLAUDE_A}",
                                               "forced": False})
        with FederatedStore.open(self.states["vm"]) as store:
            task = store.get_task(federation_cli.DEV_A, task_id)
            assert task is not None
            events = [item for item in store.events(federation_cli.DEV_A, task_id) if item["kind"] == "origin_adopted"]
        self.assertEqual(task.revision, before + 1)
        self.assertTrue(task.origin().local.same_session(fresh.ref))  # type: ignore[union-attr]
        self.assertEqual(task.state["originActor"]["nativeId"], fresh.ref.native_id)
        self.assertEqual(events[0]["detail"]["to"], f"claude@id:{fresh.ref.native_id}")
        # 镜像收得下更高 revision 的 checkpoint（同 revision 内容不同才会拒）：origin 不在镜像的不可变判定里，
        # 照收新的 originActor。镜像端 apply_checkpoint 与 checkpoint 解析自现役 2c797e7（W3.20 同源）起未改，
        # 这里跑的就是旧镜像的判定
        self.assertGreaterEqual(self.pump("vm", "win"), 1)
        with FederatedStore.open(self.states["win"]) as store:
            mirrored = store.get_task(federation_cli.DEV_A, task_id)
            assert mirrored is not None
        self.assertFalse(mirrored.is_authority)
        self.assertEqual(mirrored.revision, task.revision)
        self.assertEqual(mirrored.state["originActor"]["nativeId"], fresh.ref.native_id)
        # 镜像端：执行方本轮不支持、发起方接不了
        worker2 = endpoint(replace(federation_cli.WORKER.ref, native_id="019a0000-1111-7222-8333-44445555cccc"))
        self.endpoints["win"] = [worker2]
        code, out, _err = self.run_on("win", "adopt", task_id, "--origin-device", "vm", "--json",
                                      caller=federation_cli.as_agent(worker2))
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_remote_executor_unsupported"))
        code, out, _err = self.run_on("win", "adopt", task_id, "--origin-device", "vm", "--as", "origin", "--json")
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_nothing"))
        self.assertEqual(json.loads(out).get("reasonText"), "没有可接手的发起方：跨设备任务的发起方只能在发起设备上接手")
        # 执行方交结果：回执发给新发起方；验收权跟着走
        self.endpoints["win"] = [federation_cli.WORKER]
        code, _out, err = self.run_on("win", "report", task_id, "--origin-device", "vm", "--result",
                                      caller=federation_cli.as_agent(federation_cli.WORKER))
        self.assertEqual(code, 0, err)
        self.pump("win", "vm")
        with FederatedStore.open(self.states["vm"]) as store:
            receipts = [item for item in store.attempts(federation_cli.DEV_A, task_id) if item.role == "notice"]
        self.assertTrue(receipts and all(item.target.local is not None and item.target.local.same_session(fresh.ref)
                                         for item in receipts))
        code, _out, err = self.run_on("vm", "accept", task_id, caller=federation_cli.as_agent(origin))
        self.assertEqual(code, 3)
        self.assertIn("accept_not_allowed", err)
        self.assertEqual(self.run_on("vm", "accept", task_id, caller=federation_cli.as_agent(fresh))[0], 0)


class FedAfterEvidenceTests(federation_cli.FedCliCase):
    """§105.11 F13（Opus P3-5）：A 已收到 B 的投递证据之后（远端执行方成了结构上可接的候选）再接手。

    钉住三个防御条件：远端执行方按在线处理（接手与 --orphaned 两处）、选中远端执行方时报 unsupported（§106.4 起
    发起设备本机的执行方可以接，见 test_absent_authority_local_executor_is_adopted_with_a_new_attempt）。"""

    def evidenced_task(self) -> str:
        task_id = self.delivered_task()
        self.assertGreaterEqual(self.pump("win", "vm"), 1)  # A 有了 queued 证据：远端执行方可能已收到
        return task_id

    def test_remote_executor_counts_as_present_for_adopt_and_orphaned(self) -> None:
        task_id = self.evidenced_task()
        # 发起方在：远端执行方判不了，按在线，不算孤儿
        code, out, err = self.run_on("vm", "tasks", "--orphaned", "--json",
                                     caller=federation_cli.as_agent(federation_cli.ORIGIN))
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["federation"], [])
        # 发起方换了会话：不写 --as 只接发起方（远端执行方按在线，不会两个都可接而要求 --as）
        fresh = endpoint(replace(federation_cli.ORIGIN.ref, native_id="0000000a-1111-4222-8333-aaaaaaaaaaaa"),
                         name="lead7")
        federation_cli.register_claude_session(fresh.ref)
        self.endpoints["vm"] = [fresh, federation_cli.LOCAL_REVIEW]
        code, out, err = self.run_on("vm", "adopt", task_id, "--json", caller=federation_cli.as_agent(fresh))
        self.assertEqual(code, 0, (out, err))
        self.assertEqual(json.loads(out)["adopted"]["role"], "origin")

    def test_forced_executor_choice_is_still_unsupported(self) -> None:
        task_id = self.evidenced_task()
        # 调用方就是发起方：结构上只剩远端执行方，加 --force 时被选中，仍须报 unsupported
        code, out, err = self.run_on("vm", "adopt", task_id, "--force", "--json",
                                     caller=federation_cli.as_agent(federation_cli.ORIGIN))
        self.assertEqual(code, 3, (out, err))
        self.assertEqual(json.loads(out).get("code"), "adopt_remote_executor_unsupported")

    def test_absent_authority_local_executor_is_adopted_with_a_new_attempt(self) -> None:
        from agentstatus_bridge.federation.delivery import FederationDispatcher
        from agentstatus_bridge.federation.relay import RelayPaths
        from bridge_support import RecordingTransport
        task_id = self.evidenced_task()
        code, _out, err = self.run_on("win", "report", task_id, "--origin-device", "vm", "--blocked", "--note", "缺权限",
                                      caller=federation_cli.as_agent(federation_cli.WORKER))
        self.assertEqual(code, 0, err)
        self.pump("win", "vm")
        # 发起方把返工改派给权威设备本机的会话，并由 A 的 worker 投出
        code, out, err = self.run_on("vm", "retry", task_id, "--force", "--to", "codex@review", "-m", "换人",
                                     caller=federation_cli.as_agent(federation_cli.ORIGIN))
        self.assertIn(code, (0, 6), (out, err))
        transport = RecordingTransport(Provider.CODEX)
        with self.store("vm") as store:
            FederationDispatcher(store, self.ident("vm"), RelayPaths(self.states["vm"]),
                                 discover=lambda: [federation_cli.LOCAL_REVIEW], transports={Provider.CODEX: transport},
                                 reply_address=None, command="ab").run_once()
        self.assertEqual(len(transport.calls), 1)
        # 本机执行方退出了，换了个新会话；发起方仍在。不写 --as：结构上只有执行方可接（§106.4 第 3 条）：同一个权威端
        # 改派函数直接开第 4 次交接给新会话，原发起方不变、不通知发起方
        fresh = endpoint(replace(federation_cli.LOCAL_REVIEW.ref, native_id="review-thread-2"), name="review2")
        self.endpoints["vm"] = [federation_cli.ORIGIN, fresh]
        code, out, err = self.run_on("vm", "adopt", task_id, "--json", caller=federation_cli.as_agent(fresh))
        self.assertIn(code, (0, 6), (out, err))
        document = json.loads(out)
        self.assertEqual(document["adopted"], {"role": "executor", "from": "codex@id:019a0000-1111-7222-8333-44445555aaaa",
                                               "forced": False, "attempt": 4, "previousAttempt": 3})
        with self.store("vm") as store:
            task = store.get_task(federation_cli.DEV_A, task_id)
            attempts = store.attempts(federation_cli.DEV_A, task_id)
            events = [item for item in store.events(federation_cli.DEV_A, task_id)
                      if item["kind"] == "executor_adopted_remote"]
        assert task is not None
        new = attempts[-1]
        self.assertEqual((task.current_work_seq, new.seq, new.role), (4, 4, "handoff"))
        self.assertTrue(new.target.local is not None and new.target.local.same_session(fresh.ref))
        self.assertTrue(new.body.startswith("执行设备上的新会话接手（原执行方 codex@id:019a0000-1111-7222-8333-44445555aaaa 已不在）"))
        self.assertTrue(new.body.endswith(attempts[2].body))
        self.assertEqual(new.options["adoptedFrom"]["seq"], 3)
        self.assertTrue(task.origin().local.same_session(federation_cli.ORIGIN.ref))  # type: ignore[union-attr]
        self.assertEqual(events[0]["detail"], {"from": "codex@id:019a0000-1111-7222-8333-44445555aaaa",
                                               "to": "codex@id:review-thread-2", "forced": False})
        self.assertFalse([item for item in attempts if item.role == "notice" and item.seq > 3])  # 不通知发起方
        code, out, err = self.run_on("vm", "adopt", task_id, caller=federation_cli.as_agent(fresh))
        self.assertEqual(code, 3, (out, err))  # 新会话已是当前执行方：没有可接手的角色
        # A 的 worker 把第 4 次交接投给新会话：普通交接（第二行、页脚带 --attempt 4）
        transport = RecordingTransport(Provider.CODEX)
        with self.store("vm") as store:
            FederationDispatcher(store, self.ident("vm"), RelayPaths(self.states["vm"]),
                                 discover=lambda: [fresh], transports={Provider.CODEX: transport},
                                 reply_address=None, command="ab").run_once()
        [(_endpoint, text)] = [(call[0], call[1]) for call in transport.calls]
        self.assertEqual(text.splitlines()[1], "需要你做：完成任务后按末尾命令汇报")
        self.assertIn(f"ab report {task_id} --origin-device vm --attempt 4 --result", text)
        # 文字输出：已开第 N+1 次尝试给本会话
        other = endpoint(replace(federation_cli.LOCAL_REVIEW.ref, native_id="review-thread-3"), name="review3")
        self.endpoints["vm"] = [federation_cli.ORIGIN, other]
        code, out, err = self.run_on("vm", "adopt", task_id, "--as", "executor", caller=federation_cli.as_agent(other))
        self.assertIn(code, (0, 6), (out, err))
        self.assertIn("已接手执行方：已开第 5 次尝试给本会话", out)

    def test_claimed_receipt_is_not_retargeted(self) -> None:
        # O3：已领取（intent 之后）的回执不改投，投递设备可能正在外调
        task_id = self.evidenced_task()
        code, _out, err = self.run_on("win", "report", task_id, "--origin-device", "vm", "--blocked", "--note", "缺权限",
                                      caller=federation_cli.as_agent(federation_cli.WORKER))
        self.assertEqual(code, 0, err)
        self.pump("win", "vm")
        with self.store("vm") as store:
            [receipt] = [item for item in store.attempts(federation_cli.DEV_A, task_id) if item.role == "notice"]
            with store.transaction() as conn:
                conn.execute("UPDATE fed_native_sends SET state='intent', intent_at=1 WHERE msg_id=?", (receipt.msg_id,))
        fresh = endpoint(replace(federation_cli.ORIGIN.ref, native_id="0000000a-1111-4222-8333-bbbbbbbbbbbb"),
                         name="lead8")
        federation_cli.register_claude_session(fresh.ref)
        self.endpoints["vm"] = [fresh, federation_cli.LOCAL_REVIEW]
        code, out, err = self.run_on("vm", "adopt", task_id, "--as", "origin", "--json",
                                     caller=federation_cli.as_agent(fresh))
        self.assertEqual(code, 0, (out, err))
        self.assertEqual(json.loads(out)["retargeted"], 0)
        with self.store("vm") as store:
            current = store.attempt_by_msg(receipt.msg_id)
        assert current is not None
        self.assertEqual(current.target, receipt.target)


class FedOrphanListTests(federation_cli.FedCliCase):
    """§105.11 F10（Codex P2-09）：联邦 --orphaned 先筛再截取 200 条，之后积累的历史不会挤掉较早仍待接手的任务。"""

    def test_orphan_survives_two_hundred_later_finished_tasks(self) -> None:
        task_id = self.delivered_task()
        self.endpoints["vm"] = [federation_cli.LOCAL_REVIEW]  # 发起会话已不在

        def ids(*extra: str) -> list[str]:
            code, out, err = self.run_on("vm", "tasks", "--orphaned", "--json", *extra,
                                         caller=federation_cli.as_agent(federation_cli.LOCAL_REVIEW))
            self.assertEqual(code, 0, err)
            return [item["id"] for item in json.loads(out)["federation"]]

        self.assertEqual(ids(), [task_id])
        with self.store("vm") as store:
            seed = store.get_task(federation_cli.DEV_A, task_id)
            assert seed is not None
            with store.transaction():
                for index in range(200):
                    tick = seed.last_sync_at + 1 + index
                    store.insert_task(replace(seed, task_id=f"{10000 + index:032x}", last_sync_at=tick,
                                              state=dict(seed.state, closedAt=tick, updatedAt=tick)))
        self.assertIn(task_id, ids("--all"))
        self.assertIn(task_id, ids())


class FedAdoptEchoTests(federation_cli.FedCliCase):
    """§105.11 F9（Codex P2-08）：权威端接手发起方的回显给出现状与带 --origin-device 的下一步（旧回执已交出不重发）。"""

    def test_origin_adopt_echo_shows_awaiting_acceptance_and_routed_accept(self) -> None:
        task_id = self.delivered_task()
        code, _out, err = self.run_on("win", "report", task_id, "--origin-device", "vm", "--result",
                                      caller=federation_cli.as_agent(federation_cli.WORKER))
        self.assertEqual(code, 0, err)
        self.pump("win", "vm")
        fresh = endpoint(replace(federation_cli.ORIGIN.ref, native_id="0000000a-1111-4222-8333-999999999999"),
                         name="lead6")
        federation_cli.register_claude_session(fresh.ref)
        self.endpoints["vm"] = [fresh, federation_cli.LOCAL_REVIEW]
        code, out, err = self.run_on("vm", "adopt", task_id, "--as", "origin", caller=federation_cli.as_agent(fresh))
        self.assertEqual(code, 0, (out, err))
        # §105.11 F12：结束回执从不发给发起方，接发起方的说明不提它
        self.assertIn("之后的结果回执与提醒发给本会话", out)
        self.assertNotIn("结束回执", out)
        phases = [line for line in out.splitlines() if line.startswith("现状：")]
        self.assertEqual(len(phases), 1, out)
        self.assertTrue(phases[0].startswith("现状：待验收"), phases[0])
        steps = [line for line in out.splitlines() if line.startswith("下一步：")]
        self.assertEqual(len(steps), 1, out)
        step = steps[0]
        self.assertIn(f"{command_name()} accept {task_id} --origin-device vm", step)
        self.assertIn(f"{command_name()} retry {task_id} --origin-device vm", step)


class FedRefusalRouteTests(federation_cli.FedCliCase):
    """§105.11 F2：镜像上执行方不能接手时，说明里给发起方的改派命令带执行设备，两台设备都有同名会话也路由到对的那台。"""

    def test_refusal_command_routes_to_the_mirror_device(self) -> None:
        import re
        from agentstatus_bridge.federation import directory
        from agentstatus_bridge.federation.fedstore import now_ms
        from bridge_support import with_name_views
        task_id = self.delivered_task()
        self.pump("win", "vm")
        # win 上执行方换了会话（新会话也叫 impl）；vm 上恰好也有一个叫 impl 的本机会话
        worker2 = endpoint(replace(federation_cli.WORKER.ref, native_id="019a0000-1111-7222-8333-44445555dddd"),
                           name="impl")
        self.endpoints["win"] = [worker2]
        with self.store("win") as store:
            snapshot = directory.snapshot(store, federation_cli.DEV_B, with_name_views([worker2]),
                                          provider_complete={"codex": True})
        with self.store("vm") as store:
            store.put_device_state(device_id=federation_cli.DEV_B, name="win", revision=2, snapshot=snapshot,
                                   last_seen=now_ms(), state="online")
        local_twin = endpoint(replace(federation_cli.LOCAL_REVIEW.ref, label="impl"), name="impl")
        self.endpoints["vm"] = [federation_cli.ORIGIN, local_twin]
        code, out, err = self.run_on("win", "adopt", task_id, "--origin-device", "vm", "--json",
                                     caller=federation_cli.as_agent(worker2))
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_remote_executor_unsupported"), err)
        text = json.loads(out).get("reasonText")
        token = f"codex@id:{worker2.ref.native_id}"
        self.assertIn(f"{command_name()} retry {task_id} --force --device win --to {token}", text)
        [(device, target)] = re.findall(rf"retry {task_id} --force --device (\S+) --to (\S+)", text)
        code, out, err = self.run_on("vm", "retry", task_id, "--force", "--device", device, "--to", target, "--json",
                                     caller=federation_cli.as_agent(federation_cli.ORIGIN))
        self.assertIn(code, (0, 6), (out, err))
        last = json.loads(out)["attempts"][-1]
        self.assertEqual((last["targetDevice"], last["target"]), (federation_cli.DEV_B, token))

    def test_refusal_on_the_authority_gives_the_local_form(self) -> None:
        task_id = self.delivered_task()
        self.pump("win", "vm")
        fresh = endpoint(replace(federation_cli.LOCAL_REVIEW.ref, native_id="impl-on-vm"), name="implvm")
        self.endpoints["vm"] = [federation_cli.ORIGIN, fresh]
        code, out, err = self.run_on("vm", "adopt", task_id, "--as", "executor", "--json",
                                     caller=federation_cli.as_agent(fresh))
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_remote_executor_unsupported"), err)
        text = json.loads(out).get("reasonText")
        self.assertIn(f"retry {task_id} --force --to codex@id:impl-on-vm", text)
        self.assertNotIn("--device", text)


class FedOriginSenderTests(federation_cli.FedCliCase):
    """§105.11 F6：权威端接手发起方后，新发起方的返工以当前 originActor 与接手时记下的类别发出；历史尝试不变。"""

    def test_rework_after_origin_adoption_is_sent_as_the_new_origin(self) -> None:
        from agentstatus_bridge import cli
        from agentstatus_bridge.federation.fedstore import FederatedStore
        task_id = self.delivered_task()
        worker = federation_cli.as_agent(federation_cli.WORKER)
        code, _out, err = self.run_on("win", "report", task_id, "--origin-device", "vm", "--blocked", "--note", "缺权限",
                                      caller=worker)
        self.assertEqual(code, 0, err)
        self.pump("win", "vm")
        fresh = endpoint(replace(federation_cli.ORIGIN.ref, native_id="0000000a-1111-4222-8333-777777777777"),
                         name="lead4")
        federation_cli.register_claude_session(fresh.ref)
        self.endpoints["vm"] = [fresh, federation_cli.LOCAL_REVIEW]
        with patch.object(cli, "permission_class", return_value="prompting"):
            code, out, err = self.run_on("vm", "adopt", task_id, "--as", "origin", caller=federation_cli.as_agent(fresh))
            self.assertEqual(code, 0, (out, err))
            code, out, err = self.run_on("vm", "retry", task_id, "-m", "已开权限", caller=federation_cli.as_agent(fresh))
        self.assertIn(code, (0, 6), (out, err))
        with FederatedStore.open(self.states["vm"]) as store:
            work = [item for item in store.attempts(federation_cli.DEV_A, task_id) if item.role != "notice"]
        first, rework = work[0], work[-1]
        assert first.sender is not None and rework.sender is not None
        self.assertNotEqual(first.sender.native_id, fresh.ref.native_id)
        self.assertEqual((rework.sender.native_id, rework.sender_class), (fresh.ref.native_id, "prompting"))

    def test_auto_review_after_origin_adoption_is_sent_as_the_new_origin(self) -> None:
        from agentstatus_bridge import cli
        from agentstatus_bridge.federation.fedstore import FederatedStore
        code, out, err = self.run_on("vm", "send", "--device", "win", "--to", "codex@impl", "--review-by", "codex@review",
                                     "-m", "实现 Y", "--json", caller=federation_cli.as_agent(federation_cli.ORIGIN))
        self.assertEqual(code, 0, err)
        task_id = json.loads(out)["id"]
        self.pump("vm", "win")
        self.deliver_on_b()
        fresh = endpoint(replace(federation_cli.ORIGIN.ref, native_id="0000000a-1111-4222-8333-888888888888"),
                         name="lead5")
        federation_cli.register_claude_session(fresh.ref)
        self.endpoints["vm"] = [fresh, federation_cli.LOCAL_REVIEW]
        with patch.object(cli, "permission_class", return_value="prompting"):
            code, out, err = self.run_on("vm", "adopt", task_id, "--as", "origin", caller=federation_cli.as_agent(fresh))
        self.assertEqual(code, 0, (out, err))
        self.pump("vm", "win")
        code, _out, err = self.run_on("win", "report", task_id, "--result", caller=federation_cli.as_agent(federation_cli.WORKER))
        self.assertEqual(code, 0, err)
        self.pump("win", "vm")
        with FederatedStore.open(self.states["vm"]) as store:
            [review] = [item for item in store.attempts(federation_cli.DEV_A, task_id) if item.role == "review"]
        assert review.sender is not None
        self.assertEqual((review.sender.native_id, review.sender_class), (fresh.ref.native_id, "prompting"))


class FedRetargetTests(federation_cli.FedCliCase):
    """权威端接发起方时改投本机排队的回执：镜像照收新 checkpoint（只比 revision，不比已有尝试定义），回执投给新发起方。"""

    def test_queued_receipt_is_retargeted_and_mirror_keeps_accepting(self) -> None:
        from agentstatus_bridge.federation.delivery import FederationDispatcher
        from agentstatus_bridge.federation.fedstore import FederatedStore, now_ms
        from agentstatus_bridge.federation.relay import RelayPaths
        from agentstatus_bridge.transports import DeliveryOutcome
        from bridge_support import RecordingTransport
        task_id = self.delivered_task()
        worker = federation_cli.as_agent(federation_cli.WORKER)
        code, _out, err = self.run_on("win", "report", task_id, "--origin-device", "vm", "--progress", caller=worker)
        self.assertEqual(code, 0, err)
        code, _out, err = self.run_on("win", "report", task_id, "--origin-device", "vm", "--blocked", "--note", "缺权限",
                                      caller=worker)
        self.assertEqual(code, 0, err)
        self.pump("win", "vm")  # A 采纳：给原发起方的回执在本机排队（原生作业 prepared）
        with FederatedStore.open(self.states["vm"]) as store:
            [snapshot] = [item for item in store.attempts(federation_cli.DEV_A, task_id) if item.role == "notice"]
        fresh = endpoint(replace(federation_cli.ORIGIN.ref, native_id="0000000a-1111-4222-8333-666666666666"),
                         name="lead3")
        federation_cli.register_claude_session(fresh.ref)
        self.endpoints["vm"] = [fresh, federation_cli.LOCAL_REVIEW]
        code, out, err = self.run_on("vm", "adopt", task_id, "--json", caller=federation_cli.as_agent(fresh))
        self.assertEqual(code, 0, err)
        self.assertEqual(json.loads(out)["retargeted"], 1)
        with FederatedStore.open(self.states["vm"]) as store:
            [receipt] = [item for item in store.attempts(federation_cli.DEV_A, task_id) if item.role == "notice"]
        self.assertTrue(receipt.target.local is not None and receipt.target.local.same_session(fresh.ref))
        # §105.11 F1：改投之前取的快照（目标是原发起方）走领取或 intent 前失败，都不能落到改投后的作业上；
        # 两个绑定的整数 revision 可能恰好相等，所以要比目标本身
        with self.store("vm") as store:
            dispatcher = FederationDispatcher(store, self.ident("vm"), RelayPaths(self.states["vm"]), discover=lambda: [],
                                              transports={}, reply_address="uds:/x", command="ab")
            task = store.get_task(federation_cli.DEV_A, task_id)
            assert task is not None and snapshot.target.local is not None
            old_binding = store.binding(snapshot.target.remote.endpoint_id)
            new_binding = store.binding(receipt.target.remote.endpoint_id)
            assert old_binding is not None and new_binding is not None
            self.assertEqual(int(old_binding["revision"]), int(new_binding["revision"]))  # 正是会被认错的情形
            self.assertFalse(dispatcher._claim(snapshot, endpoint(snapshot.target.local), {}, {"pid": 1, "start": "1"},  # pyright: ignore[reportPrivateUsage]
                                               now_ms(), binding_revision=int(old_binding["revision"])))
            self.assertEqual(dispatcher._finish_pre_intent(snapshot, task, "target_gone"), "skipped")  # pyright: ignore[reportPrivateUsage]
            native = store.native(snapshot.msg_id)
            current = store.attempt_by_msg(snapshot.msg_id)
        assert native is not None and current is not None
        self.assertEqual((native["state"], current.delivery.get("state", "pending")), ("prepared", "pending"))
        # 镜像收得下改投后的 checkpoint，之后的汇报照常被采纳
        self.assertGreaterEqual(self.pump("vm", "win"), 1)
        code, _out, err = self.run_on("win", "report", task_id, "--origin-device", "vm", "--result", caller=worker)
        self.assertEqual(code, 0, err)
        self.pump("win", "vm")
        with FederatedStore.open(self.states["vm"]) as store:
            task = store.get_task(federation_cli.DEV_A, task_id)
            assert task is not None
            reports = store.reports(federation_cli.DEV_A, task_id)
        self.assertEqual([store_report["report"].get("kind") for store_report in reports][-1], "result")
        # A 的 worker 把回执投给新发起方
        claude = RecordingTransport(Provider.CLAUDE, DeliveryOutcome(Delivery.DELIVERED, "claude_delivered"))
        with self.store("vm") as store:
            FederationDispatcher(store, self.ident("vm"), RelayPaths(self.states["vm"]), discover=lambda: [fresh],
                                 transports={Provider.CLAUDE: claude}, reply_address="uds:/x", command="ab").run_once()
        self.assertTrue(claude.calls)
        self.assertTrue(all(call[0].ref.same_session(fresh.ref) for call in claude.calls))


class FedReadOnlyTests(federation_cli.FedCliCase):
    """小修（§105.6）：status、wait 读联邦任务时用只读连接打开联邦库，实例身份照样核对；archive 等写命令不受影响。"""

    def test_status_and_wait_open_the_federation_store_read_only(self) -> None:
        from agentstatus_bridge.federation.fedstore import FederatedStore
        task_id = self.delivered_task()
        self.pump("win", "vm")  # B 的投递证据回到 A：wait --until sent 才能到达
        real = FederatedStore.open_readonly
        opened: list[object] = []

        def readonly(directory):  # noqa: ANN001,ANN202
            opened.append(directory)
            return real(directory)

        with (patch.object(FederatedStore, "open", side_effect=AssertionError("status/wait 不应以可写方式打开联邦库")),
              patch.object(FederatedStore, "open_readonly", side_effect=readonly)):
            for argv in (("status", task_id), ("status", task_id, "--origin-device", "vm", "--json"),
                         ("wait", task_id, "--until", "sent", "--timeout", "1"),
                         ("wait", task_id, "--origin-device", "vm", "--until", "sent", "--timeout", "1", "--json")):
                with self.subTest(argv=argv):
                    code, out, err = self.run_on("vm", *argv)
                    self.assertEqual(code, 0, (out, err))
                    self.assertIn(task_id[:8], out)
        self.assertGreaterEqual(len(opened), 4)
        # 实例身份不配对：只读打开同样拒绝（显式 --origin-device 报错；不带时回退本机，本机没有这项）
        with FederatedStore.open(self.states["vm"]) as store:
            store.set_meta("deviceId", "e" * 32)
        code, _out, err = self.run_on("vm", "status", task_id, "--origin-device", "vm")
        self.assertEqual(code, 8, err)
        self.assertIn("ledger_instance_mismatch", err)
        code, _out, err = self.run_on("vm", "status", task_id)
        self.assertEqual(code, 2, err)

    def test_whole_status_and_wait_paths_never_open_the_federation_store_writable(self) -> None:
        # §105.11 F11（Codex P2-02）：同时有本机账本与联邦配置时，命令前后的摘要刷新与收尾补拉判断也只读；
        # 用累计计数观察（不抛异常：辅助路径会吞掉异常，抛了也看不出来）
        from agentstatus_bridge.federation.fedstore import FederatedStore
        task_id = self.delivered_task()
        self.pump("win", "vm")
        Store.open(self.states["vm"]).close()  # 本机账本存在：前后都会刷新摘要
        real_open, real_readonly = FederatedStore.open, FederatedStore.open_readonly
        writable: list[object] = []
        readonly: list[object] = []

        def counted_open(directory, *args, **kwargs):  # noqa: ANN001,ANN002,ANN003,ANN202
            writable.append(directory)
            return real_open(directory, *args, **kwargs)

        def counted_readonly(directory):  # noqa: ANN001,ANN202
            readonly.append(directory)
            return real_readonly(directory)

        summary_path = self.states["vm"] / summary.SUMMARY_NAME
        with (patch.object(FederatedStore, "open", side_effect=counted_open),
              patch.object(FederatedStore, "open_readonly", side_effect=counted_readonly)):
            for argv in (("status", task_id), ("wait", task_id, "--until", "sent", "--timeout", "0")):
                with self.subTest(argv=argv):
                    summary_path.unlink(missing_ok=True)
                    code, out, err = self.run_on("vm", *argv)
                    self.assertEqual(code, 0, (out, err))
                    # 只读路径上的摘要确实发布成功、读到了联邦库（刷新吞掉异常，只数打开次数证明不了）：
                    # 摘要文件先删掉，可写打开为零，所以这份摘要只能出自只读发布；进行中无关注的跨设备任务不进 tasks，
                    # 读到联邦库的标志是 federatedTasks 键
                    document = summary.load(self.states["vm"])
                    self.assertIsNotNone(document)
                    assert document is not None
                    self.assertEqual(document.get(summary.FEDERATED_TASKS_KEY), summary.FEDERATED_TASKS)
            self.assertEqual(writable, [])
            self.assertGreaterEqual(len(readonly), 4)  # 两条命令各自前后刷新摘要，加上查询本身
            # 写命令照旧用可写连接（对照：观察器确实看得到可写打开）
            code, out, err = self.run_on("vm", "tasks", caller=federation_cli.as_agent(federation_cli.ORIGIN))
            self.assertEqual(code, 0, (out, err))
            self.assertTrue(writable)


class WindowsAdoptCliTests(unittest.TestCase):
    """Windows 整条 CLI 路径（假 Win32 内核）：adopt 走写命令整体发现、原会话在时拒绝、接手后归属核对（两种系统都跑）。"""

    import test_bridge_windows_delivery as _wd  # 模块属性，不让加载器把对方的用例类重复收集
    setUp = _wd.DeliveryTests.setUp
    rebuild = _wd.DeliveryTests.rebuild
    scope = _wd.DeliveryTests.scope
    sql = _wd.DeliveryTests.sql
    run_cli = _wd.DeliveryTests.run_cli
    chain = _wd.DeliveryTests.chain
    del _wd

    def test_unrelated_codex_session_on_the_same_daemon_gets_no_adopt_hint(self) -> None:
        # §105.11 F4（Opus P2-2 / Codex P2-03）：Windows Codex 端点与调用方的 (pid, start) 都是 daemon 的，同 daemon 下
        # 早已打开的无关会话也对得上；这类调用方不给「可接手」，显式 adopt 与 --orphaned 照常
        from agentstatus_bridge import cli
        from test_bridge_windows_discovery import uuid
        env = self.chain()  # type: ignore[attr-defined]
        self.k.loaded = [uuid(1), uuid(2), uuid(3)]  # type: ignore[attr-defined]
        with (self.scope(), patch("agentstatus_bridge.platforms.windows.caller.os.getpid", return_value=100),  # type: ignore[attr-defined]
              patch.object(cli, "_start_worker", return_value=False), patch.object(cli, "_worker_up", return_value=False),
              patch.object(cli, "_revive_worker")):
            with patch.dict(os.environ, env):
                code, out, err = self.run_cli("send", "--to", uuid(2), "-m", "任务", "--no-wait", "--json")  # type: ignore[attr-defined]
                self.assertEqual(code, 6, (out, err))
                task_id = json.loads(out)["id"]
            # 发起会话的 thread 卸载了；同一 daemon 下另一个早已打开的会话查 todo
            self.k.loaded = [uuid(2), uuid(3)]  # type: ignore[attr-defined]
            with patch.dict(os.environ, {**env, "CODEX_THREAD_ID": uuid(3), "CODEX_SESSION_ID": uuid(3)}):
                code, out, err = self.run_cli("todo", "--json")  # type: ignore[attr-defined]
                self.assertEqual(code, 0, err)
                self.assertEqual([item for item in json.loads(out or "[]") if item["category"] == "adopt"], [])
                code, out, err = self.run_cli("tasks", "--orphaned", "--json")  # type: ignore[attr-defined]
                self.assertEqual(code, 0, err)
                self.assertEqual([item["id"] for item in json.loads(out)["tasks"]], [task_id])

    def test_adopt_executor_on_windows(self) -> None:
        from agentstatus_bridge import cli
        from agentstatus_bridge.dispatch import Dispatcher
        from agentstatus_bridge.platforms.windows import codex_consumption, codex_delivery, codex_discovery
        from test_bridge_windows_discovery import uuid
        env = self.chain()  # type: ignore[attr-defined]
        self.k.loaded = [uuid(1), uuid(2)]  # type: ignore[attr-defined]
        with (self.scope(), patch.dict(os.environ, env),  # type: ignore[attr-defined]
              patch("agentstatus_bridge.platforms.windows.caller.os.getpid", return_value=100),
              patch.object(cli, "_start_worker", return_value=False), patch.object(cli, "_worker_up", return_value=False),
              patch.object(cli, "_revive_worker")):
            code, out, err = self.run_cli("send", "--to", uuid(2), "-m", "任务", "--no-wait", "--json")  # type: ignore[attr-defined]
            self.assertEqual(code, 6, (out, err))
            with Store.open(self.state) as store:  # type: ignore[attr-defined]
                [task] = store.list_tasks()
                result = codex_discovery.discover(self.p.transport)  # type: ignore[attr-defined]
                target = result.endpoint(result.select(uuid(2)))
                Dispatcher(store, lambda: [target], {Provider.CODEX: codex_delivery.CodexTransport()},
                           attempt_queue_state=codex_consumption.state).run_once()
            # 原执行方仍在：拒绝
            code, out, err = self.run_cli("adopt", task.id, "--json")  # type: ignore[attr-defined]
            self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_original_present"), err)
            # 原执行方的 thread 卸载了：调用方（也是发起方）接手执行方
            self.k.loaded = [uuid(1)]  # type: ignore[attr-defined]
            code, out, err = self.run_cli("adopt", task.id, "--json")  # type: ignore[attr-defined]
            self.assertEqual(code, 0, (out, err))
            self.assertEqual(json.loads(out)["adopted"]["role"], "executor")
            with Store.open(self.state) as store:  # type: ignore[attr-defined]
                work = store.attempts(task.id)[0]
            self.assertEqual(adopted_by(work).native_id if adopted_by(work) else None, uuid(1))  # type: ignore[union-attr]
            self.assertEqual(work.target.native_id, uuid(2))
            code, out, err = self.run_cli("report", task.id, "--result", "--note", "完成", "--json")  # type: ignore[attr-defined]
            self.assertEqual(code, 0, (out, err))
            with Store.open(self.state) as store:  # type: ignore[attr-defined]
                attempts = store.attempts(task.id)
            self.assertIs(attempts[0].work, Work.RESULT)
            self.assertEqual(len(attempts), 1)  # 发起方就是接手方：不给自己发回执


# ---- §105.11 第二轮：可照抄命令矩阵（执行提示，不是比对文字） ----
# 「不出命令」与「抠命令」共用这一条正则：命令名 + 动作子命令 + 任务引用（十六进制或带引号的占位），后接 --选项 与
# ASCII 取值（中文不算取值，「--force 加 --to 改派」只抠到 --force）。close、cancel、wait、status、note 不在其列：
# close/cancel 对未结束的任务恒可执行，wait/status 只读，note 不改派
REVIEWER_PLACEHOLDER = "新的复核会话"


def copyable_commands(text: str) -> list[list[str]]:
    """输出里可照抄的动作命令，拆成 argv（不含命令名）。"""
    import re
    import shlex
    cmd = re.escape(command_name())
    value = r'(?:"[^"]*"|[A-Za-z0-9@:._/+-]+)'
    flag = rf'(?: --[a-z][a-z-]*(?: (?!--){value})?)'
    # 任务引用缺失、只有选项的半条命令（「ab retry --to 改派」）也算：照抄执行必然出错，矩阵与静态扫描都要抓到
    pattern = re.compile(rf'{cmd} (?:retry|adopt|accept|report)(?: (?:[0-9a-f]{{8,32}}|"[^"]*"){flag}*|{flag}+)')
    return [shlex.split(match.group(0))[1:] for match in pattern.finditer(text)]


def command_shape(argv: list[str]) -> str:
    """命令的形状：子命令加选项名（--as 连同取值），不含任务引用与其余取值，用来对照每一格应出的命令。"""
    out = [argv[0]]
    index = 2 if len(argv) > 1 and not argv[1].startswith("--") else 1  # 半条命令没有任务引用
    while index < len(argv):
        token = argv[index]
        if token.startswith("--") and index + 1 < len(argv) and not argv[index + 1].startswith("--"):
            out.append(f"{token} {argv[index + 1]}" if token == "--as" else token)
            index += 2
            continue
        out.append(token)
        index += 1
    return " ".join(out)


class CopyableCommandExtractionTests(unittest.TestCase):
    """正例先行：抠命令的正则对已知有命令的文字确实抠得出，矩阵里的「不出命令」才不是假绿。"""

    def test_extraction_on_known_texts(self) -> None:
        cmd = command_name()
        text = (f"确要接手发起方请执行 {cmd} adopt 0123abcd --as origin --force（会记一条事件）；"
                f"可 {cmd} retry 0123abcd --force 加 --to 改派；"
                f'执行 {cmd} retry {"a" * 32} --force --to "{REVIEWER_PLACEHOLDER}" 改派；'
                f"{cmd} retry {'b' * 32} --force --device win --to codex@id:019a-1 改派；"
                f'- 完成：{cmd} report {"c" * 32} --attempt 1 --result --note "一句话结论" [--file 结果文件]；'
                f"{cmd} accept 0123abcd --origin-device vm --force；{cmd} close 0123abcd；{cmd} status 0123abcd")
        self.assertEqual([command_shape(item) for item in copyable_commands(text)], [
            "adopt --as origin --force", "retry --force", "retry --force --to", "retry --force --device --to",
            "report --attempt --result --note", "accept --origin-device --force"])
        self.assertEqual(copyable_commands(text)[2][-1], REVIEWER_PLACEHOLDER)
        self.assertEqual(copyable_commands(f'{cmd} retry "任务" --force'), [["retry", "任务", "--force"]])
        self.assertEqual([command_shape(item) for item in copyable_commands(f"请发起方用 {cmd} retry --to 改派")],
                         ["retry --to"])
        self.assertEqual(copyable_commands(f"{cmd} adopt 只给认得出的 agent 会话用"), [])

    def test_static_adopt_texts_carry_no_commands(self) -> None:
        # 静态文案表里不留可照抄的动作命令：命令只出自接收已核实状态的生成函数（§105.11 第二轮原则）
        from agentstatus_bridge.labels import ADOPT_WHY_TEXTS
        cmd = command_name()
        texts = {code: reason_text(code) for code in REASON_TEXTS if code.startswith("adopt_")}
        texts.update({f"why:{code}": text.replace("{command}", cmd) for code, text in ADOPT_WHY_TEXTS.items()})
        for code, text in texts.items():
            with self.subTest(code=code):
                self.assertEqual(copyable_commands(text), [])


LOCAL_PHASES = ("handoff_pending", "handoff_delivered", "review_open", "review_changes", "awaiting_acceptance")
NEW_CODEX = endpoint(ref(Provider.CODEX, "succ-thread", pid=7000, pane="%7", label="succ", server=100))
NEW_GROK = endpoint(ref(Provider.GROK, "grok-new", pid=9301, label="grok"), issues=("no_inbox",))
FINISHED = "finished"  # 执行后任务已结束（accept）


@linux_fixture
class LocalCommandMatrixTests(unittest.TestCase):
    """本机出口：接手拒绝说明、status 的缺席提示、接手回显的下一步与汇报页脚。每格要么不出命令，要么把出的命令照抄
    执行，再回读账本：退出码、新尝试的角色与目标、保留的复核人、原发起方（或接手的角色）。

    期望里的目标写夹具属性名（"IMPL"、"REVIEW"、"OTHER"），在执行那一格的新夹具上取引用。
    """

    def fresh(self):  # noqa: ANN201
        from contextlib import contextmanager

        @contextmanager
        def scope():  # noqa: ANN202
            f = AdoptCliTests()
            f.setUp()
            try:
                yield f
            finally:
                f.doCleanups()
        return scope()

    def phase(self, f: AdoptCliTests, phase: str) -> str:
        if phase == "handoff_pending":
            f.caller = f.as_agent(f.LEAD)
            code, out, err = f.run_cli("send", "--to", "codex@impl", "-m", "实现 X", "--no-wait", "--json")
            self.assertEqual(code, 0, err)
            return json.loads(out)["id"]
        if phase.startswith("review"):
            task_id = f.review_requested()
            if phase == "review_changes":
                f.caller = f.as_agent(f.REVIEW)
                self.assertEqual(f.run_cli("report", task_id, "--changes", "--note", "要改")[0], 0)
            return task_id
        if phase == "handoff_delivered_confirmed":
            return f.started(Delivery.DELIVERED)  # 已确证送达（不在 Codex 队列分支）
        task_id = f.started()
        if phase == "awaiting_acceptance":
            f.caller = f.as_agent(f.IMPL)
            self.assertEqual(f.run_cli("report", task_id, "--result", "--note", "完成")[0], 0)
        return task_id

    def execute(self, f: AdoptCliTests, task_id: str, argv: list[str], actor: Endpoint, expect: object) -> None:
        """照抄执行（复核人占位换成能收件的 claude@other），按形状回读账本。"""
        argv = ["claude@other" if item == REVIEWER_PLACEHOLDER else item for item in argv]
        with f.store() as store:
            task = store.get_task(task_id)
            works = work_attempts(store.attempts(task_id))
        assert task is not None
        f.caller = f.as_agent(actor)
        code, out, err = f.run_cli(*argv)
        shape = command_shape(argv)
        with f.store() as store:
            after = store.get_task(task_id)
            now_works = work_attempts(store.attempts(task_id))
        assert after is not None
        if argv[0] == "retry":
            assert isinstance(expect, tuple)
            self.assertIn(code, (0, 6), (argv, out, err))
            self.assertEqual(len(now_works), len(works) + 1, argv)
            role, name = expect
            self.assertEqual((now_works[-1].role, now_works[-1].target), (role, getattr(f, name).ref), argv)
            self.assertEqual((after.reviewer, after.origin), (task.reviewer, task.origin), argv)
        elif shape == "adopt --as origin --force":
            self.assertEqual(code, 0, (argv, out, err))
            self.assertEqual(after.origin, actor.ref)
            self.assertEqual(len(now_works), len(works))
        elif shape.startswith("adopt --as executor"):
            self.assertEqual(code, 0, (argv, out, err))
            self.assertEqual(adopted_by(now_works[-1]), actor.ref)
            self.assertEqual(after.origin, task.origin)
        elif argv[0] == "accept":
            self.assertEqual(code, 0, (argv, out, err))
            self.assertEqual((after.finished, expect), (True, FINISHED))
        else:
            self.assertEqual(argv[0], "report")
            self.assertEqual(code, 0, (argv, out, err))
            assert isinstance(expect, dict)
            self.assertIs(now_works[-1].work, expect[shape])

    def check_cell(self, label: str, build, outputs, expected: dict[str, object], actor_for) -> None:  # noqa: ANN001
        """一格：build(夹具) 造状态返回任务 ID；outputs(夹具, 任务) 取出口文字；expected 是 形状 → 期望，空表即不出命令。
        每条命令在一份新夹具上重造同一状态、重新抠出后照抄执行。"""
        with self.fresh() as f:
            text = outputs(f, build(f))
        found = [command_shape(item) for item in copyable_commands(text)]
        self.assertEqual(sorted(found), sorted(expected), (label, text))
        for index, shape in enumerate(found):
            with self.subTest(cell=label, command=shape), self.fresh() as f:
                task_id = build(f)
                argv = copyable_commands(outputs(f, task_id))[index]
                self.assertEqual(command_shape(argv), shape)
                self.execute(f, task_id, argv, actor_for(f, shape), expected[shape])

    def test_adopt_refusal_matrix(self) -> None:
        # 原会话全在：不写 --as 与写 --as executor 两种，调用方能收件（Codex）与不能（Grok）各一
        for phase in LOCAL_PHASES:
            for caller in (NEW_CODEX, NEW_GROK):
                for argv in ((), ("--as", "executor")):
                    expected: dict[str, object] = {}
                    if not argv:
                        expected["adopt --as origin --force"] = None
                    if phase == "handoff_delivered" and caller is NEW_CODEX:
                        expected["adopt --as executor --force"] = None
                    if phase == "review_open":
                        expected["retry --force --to"] = (Role.REVIEW, "OTHER")

                    def build(f, phase=phase, caller=caller):  # noqa: ANN001,ANN202
                        task_id = self.phase(f, phase)
                        f.endpoints = [f.IMPL, f.REVIEW, f.LEAD, caller, f.OTHER]
                        return task_id

                    def outputs(f, task_id, caller=caller, argv=argv):  # noqa: ANN001,ANN202
                        f.caller = f.as_agent(caller)
                        code, out, err = f.run_cli("adopt", task_id, *argv, "--json")
                        self.assertIn(code, (2, 3), (out, err))
                        return json.loads(out).get("reasonText", "")

                    def actor_for(f, shape, caller=caller):  # noqa: ANN001,ANN202
                        return caller if shape.startswith("adopt") else f.LEAD

                    label = f"refusal/{phase}/{caller.ref.provider.value}/{' '.join(argv) or 'bare'}"
                    with self.subTest(cell=label):
                        self.check_cell(label, build, outputs, expected, actor_for)

    def test_status_missing_hint_matrix(self) -> None:
        # 发起方看 status、当前接收方未被发现：只断言缺席提示那一行（下一步行归下一步出口）；
        # 「复核已交 --changes」时这一行实际不出现（复核已汇报，不是「还没有汇报」）
        # 交接已送达分两格：Codex 仍是「已入队」时走「尚未确认离开队列」分支，已确证送达时走普通分支，两条都照抄执行
        for phase in LOCAL_PHASES + ("handoff_delivered_confirmed",):
            expected: dict[str, object] = {}
            if phase in ("handoff_delivered", "handoff_delivered_confirmed"):
                expected = {"retry --force": (Role.HANDOFF, "IMPL"), "adopt --as executor": None}
            elif phase == "review_open":
                # 与接手拒绝说明共用改派写法：占位换成能收件的会话后，新尝试仍是复核，复核人配置不变
                expected = {"retry --force --to": (Role.REVIEW, "OTHER")}

            def build(f, phase=phase):  # noqa: ANN001,ANN202
                task_id = self.phase(f, phase)
                review = phase.startswith("review")
                f.endpoints = [f.IMPL, f.LEAD, NEW_CODEX, f.OTHER] if review else [f.REVIEW, f.LEAD, NEW_CODEX]
                return task_id

            def outputs(f, task_id):  # noqa: ANN001,ANN202
                f.caller = f.as_agent(f.LEAD)
                code, out, err = f.run_cli("status", task_id)
                self.assertEqual(code, 0, err)
                return "\n".join(line for line in out.splitlines() if line.startswith("提示：当前未发现"))

            def actor_for(f, shape):  # noqa: ANN001,ANN202
                return NEW_CODEX if shape.startswith("adopt") else f.LEAD

            with self.subTest(cell=f"status/{phase}"):
                with self.fresh() as f:
                    shown = outputs(f, build(f))
                self.assertEqual(bool(shown), phase in ("handoff_delivered", "handoff_delivered_confirmed", "review_open"),
                                 (phase, shown))
                if phase == "handoff_delivered":
                    self.assertIn("尚未确认离开 Codex 队列", shown)
                elif phase == "handoff_delivered_confirmed":
                    self.assertIn("确已退出可恢复该会话后", shown)
                self.check_cell(f"status/{phase}", build, outputs, expected, actor_for)

    def test_adopt_echo_matrix(self) -> None:
        # 接发起方的回显（原发起方已不在）：下一步命令由新发起方照抄执行
        for phase in LOCAL_PHASES:
            for caller in (NEW_CODEX, NEW_GROK):
                expected: dict[str, object] = {}
                if phase == "review_changes":
                    expected = {"retry": (Role.HANDOFF, "IMPL"), "accept --force": FINISHED}
                elif phase == "awaiting_acceptance":
                    expected = {"accept": FINISHED, "retry": (Role.HANDOFF, "IMPL")}

                def build(f, phase=phase, caller=caller):  # noqa: ANN001,ANN202
                    task_id = self.phase(f, phase)
                    f.endpoints = [f.IMPL, f.REVIEW, caller]
                    return task_id

                def outputs(f, task_id, caller=caller):  # noqa: ANN001,ANN202
                    f.caller = f.as_agent(caller)
                    code, out, err = f.run_cli("adopt", task_id, "--as", "origin")
                    self.assertEqual(code, 0, err)
                    return out

                label = f"origin-echo/{phase}/{caller.ref.provider.value}"
                with self.subTest(cell=label):
                    self.check_cell(label, build, outputs, expected, lambda f, shape, caller=caller: caller)
        # 接执行方的回显：汇报页脚由接手方照抄执行
        works = {"report --attempt --ack": Work.ACKNOWLEDGED, "report --attempt --result --note": Work.RESULT,
                 "report --attempt --progress --note": Work.IN_PROGRESS,
                 "report --attempt --ask --note": Work.IN_PROGRESS,
                 "report --attempt --blocked --note": Work.BLOCKED, "report --attempt --failed --note": Work.FAILED}

        def build_executor(f):  # noqa: ANN001,ANN202
            task_id = self.phase(f, "handoff_delivered")
            f.endpoints = [f.REVIEW, f.LEAD, NEW_CODEX]
            return task_id

        def outputs_executor(f, task_id):  # noqa: ANN001,ANN202
            f.caller = f.as_agent(NEW_CODEX)
            code, out, err = f.run_cli("adopt", task_id, "--as", "executor")
            self.assertEqual(code, 0, err)
            return out

        with self.fresh() as f:
            shapes = {command_shape(item) for item in copyable_commands(outputs_executor(f, build_executor(f)))}
        self.assertIn("report --attempt --result --note", shapes)
        self.assertLessEqual(shapes, set(works))
        self.check_cell("executor-echo", build_executor, outputs_executor, {shape: works for shape in shapes},
                        lambda f, shape: NEW_CODEX)
        # 没有收件通道的会话接执行方被拒，拒绝说明不出命令
        with self.fresh() as f:
            task_id = self.phase(f, "handoff_delivered")
            f.endpoints = [f.REVIEW, f.LEAD, NEW_GROK]
            f.caller = f.as_agent(NEW_GROK)
            code, out, err = f.run_cli("adopt", task_id, "--as", "executor", "--json")
            self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_requires_inbox"), err)
            self.assertEqual(copyable_commands(json.loads(out).get("reasonText", "")), [])


FED_SUCC_B = endpoint(replace(federation_cli.WORKER.ref, native_id="019a0000-1111-7222-8333-44445555dddd"), name="impl2")
FED_GROK_B = endpoint(ref(Provider.GROK, "11110000-abcd-4000-abcd-222222222222", pid=9301, label="grok"),
                      issues=("no_inbox",))
FED_SUCC_A = endpoint(ref(Provider.CODEX, "019a0000-1111-7222-8333-44445555eeee", pid=31009, start="509", pane="%9",
                          label="impla"), name="impla")
FED_GROK_A = endpoint(ref(Provider.GROK, "11110000-abcd-4000-abcd-333333333333", pid=31010, label="groka"),
                      issues=("no_inbox",))
FED_NEW_ORIGIN = endpoint(replace(federation_cli.ORIGIN.ref, native_id="0000000a-1111-4222-8333-555555555555"),
                          name="neworigin")


# 手工实例化 FedCliCase 绕过了它类上的跳过：本类自己按选择器放行的 POSIX-only: 前缀跳过（Windows CI 不建联邦库）
@unittest.skipUnless(os.name == "posix", federation_cli.FED_FIXTURE_REASON)
class FedCommandMatrixTests(unittest.TestCase):
    """联邦出口：镜像与权威端的执行方拒绝说明（_remote_executor_refusal）、权威端不写 --as 的拒绝说明、
    接发起方回显的下一步（_fed_adopt_status）。每格不出命令，或照抄执行后回读权威端账本：退出码、新尝试的角色、
    目标设备与会话、保留的复核人、原发起方。镜像格执行前 A 有 B 的最新目录、B 有最新 checkpoint。"""

    def fresh(self):  # noqa: ANN201
        from contextlib import contextmanager

        @contextmanager
        def scope():  # noqa: ANN202
            f = federation_cli.FedCliCase()
            f.setUp()
            try:
                yield f
            finally:
                f.doCleanups()
        return scope()

    def phase(self, f: federation_cli.FedCliCase, phase: str) -> str:
        fc = federation_cli
        if phase.startswith("review"):
            task_id = f.local_review_requested()
            if phase == "review_changes":
                code, _out, err = f.run_on("vm", "report", task_id, "--changes", "--note", "要改",
                                           caller=fc.as_agent(fc.LOCAL_REVIEW))
                self.assertEqual(code, 0, err)
        elif phase == "handoff_pending":
            task_id = f.send()
            f.pump("vm", "win")
        else:
            task_id = f.delivered_task()
            if phase == "awaiting_acceptance":
                self.assertEqual(f.run_on("win", "report", task_id, "--result", caller=fc.as_agent(fc.WORKER))[0], 0)
        f.pump("win", "vm")
        f.pump("vm", "win")
        return task_id

    def publish_b(self, f: federation_cli.FedCliCase, endpoints: list[Endpoint]) -> None:
        """B 的会话换了：B 的发现与 A 缓存的 B 目录一起换成 endpoints（与 relay 同步目录后的状态相同）。"""
        from agentstatus_bridge.federation import directory
        from agentstatus_bridge.federation.fedstore import now_ms
        from bridge_support import with_name_views
        f.endpoints["win"] = list(endpoints)
        complete = {item.ref.provider.value: True for item in endpoints}
        with f.store("win") as store:
            snapshot = directory.snapshot(store, federation_cli.DEV_B, with_name_views(endpoints),
                                          provider_complete=complete)
        with f.store("vm") as store:
            store.put_device_state(device_id=federation_cli.DEV_B, name="win", revision=2, snapshot=snapshot,
                                   last_seen=now_ms(), state="online")

    def execute(self, f: federation_cli.FedCliCase, task_id: str, device: str, argv: list[str], actor: Endpoint,
                expect: object) -> None:
        """照抄执行（复核人占位换成 A 上能收件的 FED_SUCC_A），回读权威端（vm）账本。"""
        fc = federation_cli
        argv = [f"codex@id:{FED_SUCC_A.ref.native_id}" if item == REVIEWER_PLACEHOLDER else item for item in argv]
        with f.store("vm") as store:
            task = store.get_task(fc.DEV_A, task_id)
            works = [item for item in store.attempts(fc.DEV_A, task_id) if item.role != "notice"]
        assert task is not None
        code, out, err = f.run_on(device, *argv, caller=fc.as_agent(actor))
        with f.store("vm") as store:
            after = store.get_task(fc.DEV_A, task_id)
            now_works = [item for item in store.attempts(fc.DEV_A, task_id) if item.role != "notice"]
        assert after is not None
        shape = command_shape(argv)
        if argv[0] == "retry":
            assert isinstance(expect, tuple)
            self.assertIn(code, (0, 6), (argv, out, err))
            self.assertEqual(len(now_works), len(works) + 1, argv)
            last = now_works[-1]
            native = last.target.local.native_id if last.target.local is not None else last.target.remote.native_id
            self.assertEqual((last.role, last.target_device, native), expect, argv)
            self.assertEqual((after.reviewer(), after.origin()), (task.reviewer(), task.origin()), argv)
        elif "--as origin" in shape:
            self.assertEqual(code, 0, (argv, out, err))
            origin = after.origin()
            assert origin is not None and origin.local is not None
            self.assertEqual(origin.local.native_id, actor.ref.native_id)
            self.assertEqual(len(now_works), len(works))
        else:
            self.assertEqual(argv[0], "accept")
            self.assertEqual(code, 0, (argv, out, err))
            self.assertEqual((after.finished, expect), (True, FINISHED))

    def check_cell(self, label: str, build, outputs, expected: dict[str, object], device: str,  # noqa: ANN001
                   actor: Endpoint, patches=()) -> None:  # noqa: ANN001
        from contextlib import ExitStack
        with self.fresh() as f, ExitStack() as stack:
            for item in patches:
                stack.enter_context(item())
            text = outputs(f, build(f))
        found = [command_shape(item) for item in copyable_commands(text)]
        self.assertEqual(sorted(found), sorted(expected), (label, text))
        for index, shape in enumerate(found):
            with self.subTest(cell=label, command=shape), self.fresh() as f:
                task_id = build(f)
                argv = copyable_commands(outputs(f, task_id))[index]
                self.assertEqual(command_shape(argv), shape)
                self.execute(f, task_id, device, argv, actor, expected[shape])

    def refusal(self, f: federation_cli.FedCliCase, device: str, task_id: str, caller: Endpoint,
                *argv: str) -> str:
        code, out, err = f.run_on(device, "adopt", task_id, *argv, "--json", caller=federation_cli.as_agent(caller))
        self.assertEqual(code, 3, (out, err))
        return json.loads(out).get("reasonText", "")

    def test_mirror_executor_refusal_matrix(self) -> None:
        fc = federation_cli
        from agentstatus_bridge.federation import mirror
        cells = [(phase, None) for phase in LOCAL_PHASES] + [("handoff_delivered", "moved"),
                                                             ("handoff_delivered", "no_definition")]
        for phase, twist in cells:
            for caller in (FED_SUCC_B, FED_GROK_B):
                for argv in (("--as", "executor"), ()):
                    expected: dict[str, object] = {}
                    if phase == "handoff_delivered" and twist is None and caller is FED_SUCC_B:
                        expected = {"retry --force --device --to": ("handoff", fc.DEV_B, FED_SUCC_B.ref.native_id)}

                    def build(f, phase=phase, twist=twist, caller=caller):  # noqa: ANN001,ANN202
                        task_id = self.phase(f, phase)
                        if twist == "moved":
                            # A 已把这次交接改派给 A 本机的会话：B 本地那次交接仍开着，但 checkpoint 的当前尝试已不是它
                            code, _o, err = f.run_on("vm", "retry", task_id, "--force", "--to", "codex@review",
                                                     caller=fc.as_agent(fc.ORIGIN))
                            self.assertIn(code, (0, 6), err)
                            f.pump("vm", "win")
                        self.publish_b(f, [caller])
                        return task_id

                    def outputs(f, task_id, caller=caller, argv=argv):  # noqa: ANN001,ANN202
                        return self.refusal(f, "win", task_id, caller, *argv, "--origin-device", "vm")

                    patches = ()
                    if twist == "no_definition":
                        patches = (lambda: patch.object(mirror, "current_definition", return_value=None),)
                    label = f"mirror/{phase}/{twist}/{caller.ref.provider.value}/{' '.join(argv) or 'bare'}"
                    with self.subTest(cell=label):
                        self.check_cell(label, build, outputs, expected, "vm", fc.ORIGIN, patches)

    def test_mirror_refusal_states_the_situation_without_commands(self) -> None:
        # 不给命令的格只说现状：复核时写明谁在复核、是否已交结论；本会话没有收件通道时请发起方从 peers 选；
        # 发起设备上 status 用完整任务 ID（§105.11 第二轮 R1、P2-R1）
        # 镜像上的结论随 checkpoint 同步，A 本机复核方的结论不一定传到 B：镜像不断言「尚未交结论」，权威端照实写
        fc = federation_cli
        reviewer = fc.LOCAL_REVIEW.ref.native_id
        for device, phase, caller, phrase in (
                ("win", "review_open", FED_SUCC_B, f"正在复核：复核方 vm 上的 codex@id:{reviewer}，是否已交结论以发起设备为准"),
                ("win", "awaiting_acceptance", FED_SUCC_B, "现状：待验收"),
                ("win", "handoff_delivered", FED_GROK_B, "本会话没有收件通道，不能作为改派目标：要换执行方，请发起方从 "
                                                         f"{command_name()} peers --all-devices 选能收件的会话改派")):
            with self.subTest(device=device, phase=phase, caller=caller.ref.provider.value), self.fresh() as f:
                task_id = self.phase(f, phase)
                if device == "win":
                    self.publish_b(f, [caller])
                    text = self.refusal(f, "win", task_id, caller, "--as", "executor", "--origin-device", "vm")
                else:
                    f.endpoints["vm"] = [fc.ORIGIN, fc.LOCAL_REVIEW, caller]
                    text = self.refusal(f, "vm", task_id, caller, "--as", "executor")
                self.assertIn(phrase, text)
                self.assertEqual(copyable_commands(text), [])
                if caller is not FED_GROK_B:
                    self.assertIn(f"请发起方在发起设备上用 {command_name()} status {task_id} 查看后决定", text)

    def test_authority_local_review_refusal_uses_the_local_form(self) -> None:
        # §106.4 起发起设备本机的执行方可以接：当前工作是本机复核时与本机任务同一套 adopt_nothing 说明（复核方不接手）
        fc = federation_cli
        reviewer = fc.LOCAL_REVIEW.ref.native_id
        for phase, phrase, commands in (
                ("review_open", f"复核方 codex@id:{reviewer} 尚未交结论，复核方不接手", 1),
                ("review_changes", f"复核方 codex@id:{reviewer} 已要求修改：发起方下一次 retry 是把返工交给实现方", 0)):
            with self.subTest(phase=phase), self.fresh() as f:
                task_id = self.phase(f, phase)
                f.endpoints["vm"] = [fc.ORIGIN, fc.LOCAL_REVIEW, FED_SUCC_A]
                code, out, err = f.run_on("vm", "adopt", task_id, "--as", "executor", "--json",
                                          caller=fc.as_agent(FED_SUCC_A))
                self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_nothing"), err)
                text = json.loads(out).get("reasonText", "")
                self.assertIn(phrase, text)
                self.assertEqual(len(copyable_commands(text)), commands, text)

    def test_authority_executor_refusal_matrix(self) -> None:
        fc = federation_cli
        for phase in LOCAL_PHASES:
            for caller in (FED_SUCC_A, FED_GROK_A):
                expected: dict[str, object] = {}
                if phase == "handoff_delivered" and caller is FED_SUCC_A:
                    expected = {"retry --force --to": ("handoff", fc.DEV_A, FED_SUCC_A.ref.native_id)}
                if phase == "review_open":
                    # §106.4：当前工作在发起设备本机时与本机任务同一套拒绝说明，复核已送达未交结论给改派写法
                    expected = {"retry --origin-device --force --to": ("review", fc.DEV_A, FED_SUCC_A.ref.native_id)}

                def build(f, phase=phase, caller=caller):  # noqa: ANN001,ANN202
                    task_id = self.phase(f, phase)
                    f.endpoints["vm"] = [fc.ORIGIN, fc.LOCAL_REVIEW, caller] + ([] if caller is FED_SUCC_A else [FED_SUCC_A])
                    return task_id

                def outputs(f, task_id, caller=caller):  # noqa: ANN001,ANN202
                    return self.refusal(f, "vm", task_id, caller, "--as", "executor")

                label = f"authority-executor/{phase}/{caller.ref.provider.value}"
                with self.subTest(cell=label):
                    self.check_cell(label, build, outputs, expected, "vm", fc.ORIGIN)

    def test_authority_bare_refusal_matrix(self) -> None:
        # 发起方仍在线、不写 --as：远端执行方按在线算，但跨设备执行方接不了，说明里只给接发起方的强接命令
        fc = federation_cli
        for phase in LOCAL_PHASES:
            for caller in (FED_SUCC_A, FED_GROK_A):
                expected: dict[str, object] = {"adopt --origin-device --as origin --force": None}
                if phase == "review_open":
                    expected["retry --origin-device --force --to"] = ("review", fc.DEV_A, FED_SUCC_A.ref.native_id)

                def build(f, phase=phase, caller=caller):  # noqa: ANN001,ANN202
                    task_id = self.phase(f, phase)
                    # 改派复核的占位换成 FED_SUCC_A：它本身就是调用方时不再重复列入（同一会话两行会判目标不唯一）
                    f.endpoints["vm"] = [fc.ORIGIN, fc.LOCAL_REVIEW, caller] + ([] if caller is FED_SUCC_A else [FED_SUCC_A])
                    return task_id

                def outputs(f, task_id, caller=caller):  # noqa: ANN001,ANN202
                    return self.refusal(f, "vm", task_id, caller)

                label = f"authority-bare/{phase}/{caller.ref.provider.value}"
                with self.subTest(cell=label):
                    self._bare_cell(label, build, outputs, expected, caller)

    def _bare_cell(self, label: str, build, outputs, expected: dict[str, object], caller: Endpoint) -> None:  # noqa: ANN001
        """权威端不写 --as 一格：adopt 命令由调用方执行，retry 命令由原发起方执行。"""
        fc = federation_cli
        with self.fresh() as f:
            text = outputs(f, build(f))
        found = [command_shape(item) for item in copyable_commands(text)]
        self.assertEqual(sorted(found), sorted(expected), (label, text))
        for index, shape in enumerate(found):
            with self.subTest(cell=label, command=shape), self.fresh() as f:
                task_id = build(f)
                argv = copyable_commands(outputs(f, task_id))[index]
                actor = caller if argv[0] == "adopt" else fc.ORIGIN
                self.execute(f, task_id, "vm", argv, actor, expected[shape])

    def test_authority_origin_echo_matrix(self) -> None:
        fc = federation_cli
        worker = ("handoff", fc.DEV_B, fc.WORKER.ref.native_id)
        for phase in LOCAL_PHASES:
            expected: dict[str, object] = {}
            if phase == "review_changes":
                expected = {"retry --origin-device": worker, "accept --origin-device --force": FINISHED}
            elif phase == "awaiting_acceptance":
                expected = {"accept --origin-device": FINISHED, "retry --origin-device": worker}

            def build(f, phase=phase):  # noqa: ANN001,ANN202
                task_id = self.phase(f, phase)
                fc.register_claude_session(FED_NEW_ORIGIN.ref)
                f.endpoints["vm"] = [FED_NEW_ORIGIN, fc.LOCAL_REVIEW]
                return task_id

            def outputs(f, task_id):  # noqa: ANN001,ANN202
                code, out, err = f.run_on("vm", "adopt", task_id, "--as", "origin", caller=fc.as_agent(FED_NEW_ORIGIN))
                self.assertIn(code, (0, 6), (out, err))
                return out

            with self.subTest(cell=f"authority-echo/{phase}"):
                self.check_cell(f"authority-echo/{phase}", build, outputs, expected, "vm", FED_NEW_ORIGIN)


if __name__ == "__main__":
    unittest.main()
