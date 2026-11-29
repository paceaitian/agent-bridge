"""跨设备接手执行方（DESIGN §106.4）：执行设备上的新会话提交接手请求（report 信封、种类 adopt），发起设备重核后开
新的一次交接，或带闭集原因拒绝并给请求会话发一条告知叫醒它。

两层：权威端规则直接驱动两台设备的联邦库（pump 代替 hub/relay）；CLI 经真实 `cli.main` 跑两台设备，执行设备上的
投递用真实 FederationDispatcher + 记录型 transport，核对请求会话真的收到新交接或拒绝告知（第二行逐字）。
混合版本：发起设备目录没有 adoptExecutor（旧 A）时镜像退回原来的拒绝说明，outbox 里不出现接手请求。
"""

from __future__ import annotations

from dataclasses import replace
import json
import unittest
from typing import Any

import bridge_support  # noqa: F401  导入即隔离宿主会话环境

import test_bridge_federation_cli as federation_cli  # 联邦夹具类自带 POSIX-only 跳过
from test_bridge_federation_rules import DEV_A, DEV_B, DEV_C, T0, Device, FederationTestCase, deliver, pump

from agentstatus_bridge import envelope
from agentstatus_bridge.federation import authority, directory, mirror
from agentstatus_bridge.federation.delivery import FederationDispatcher
from agentstatus_bridge.federation.fedstore import FedAttempt, FedTask
from agentstatus_bridge.federation.mirror import LocalReport
from agentstatus_bridge.federation.refs import Checkpoint, RemoteEndpointRef, TargetRef
from agentstatus_bridge.federation.relay import RelayPaths
from agentstatus_bridge.federation.views import derive_work, model_attempt
from agentstatus_bridge.ids import new_id
from agentstatus_bridge.model import Provider
from agentstatus_bridge.native_names import text_id_token
from agentstatus_bridge.naming import command_name
from agentstatus_bridge.store import MAX_BODY_BYTES
from bridge_support import RecordingTransport, endpoint

NEW_B = "019a0000-0000-7000-8000-0000000000aa"
OTHER_B = "019a0000-0000-7000-8000-0000000000bb"


class AdoptRuleCase(FederationTestCase):
    """权威端规则：A 发任务给 B 的执行方，B 收到并投出；B 上换了新会话。"""

    def setUp(self) -> None:
        super().setUp()
        self.fresh = self.b.bind(Provider.CODEX, NEW_B, pid=4343)

    def delivered(self, *, body: str | None = None) -> FedTask:
        if body is None:
            task, attempt = self.create()
        else:
            task, attempt = authority.create_task(
                self.a.store, self.a.ident, title="跨设备任务", flow="handoff", body=body, refs=[], origin=self.origin,
                origin_actor=self.origin_actor(), origin_class="bypass", target=self.worker_remote, reviewer=None,
                now=T0)
        pump(self.a, self.b, now=T0 + 1)
        deliver(self.b, attempt.msg_id, "delivered", now=T0 + 2)
        pump(self.b, self.a, now=T0 + 3)
        return task

    def request(self, task_id: str, *, seq: int = 1, to: object = None, forced: bool = False, now: int = T0 + 10,
                adopt: dict[str, Any] | None = None) -> mirror.ReportResult:
        task = self.b.store.get_task(DEV_A, task_id)
        assert task is not None
        attempt = next(item for item in self.b.store.attempts(DEV_A, task_id) if item.seq == seq)
        body = adopt if adopt is not None else {"to": (to or self.fresh.remote.to_dict()), "forced": forced}
        return mirror.submit_report(self.b.store, self.b.ident, LocalReport(
            task=task, attempt=attempt, kind="adopt", note="", refs=[], commit=None, reporter=self.worker_actor(),
            reporter_class="bypass", source="agent", adopt=body), now=now)

    def a_attempts(self, task_id: str) -> list[FedAttempt]:
        return self.a.store.attempts(DEV_A, task_id)

    def a_task(self, task_id: str) -> FedTask:
        task = self.a.store.get_task(DEV_A, task_id)
        assert task is not None
        return task

    def decisions(self, task_id: str) -> list[tuple[str, str | None]]:
        rows = [row for row in self.a.store.reports(DEV_A, task_id) if row["report"].get("kind") == "adopt"]
        found = []
        for row in rows:
            decision = self.a.store.decision(DEV_B, row["operation_id"])
            assert decision is not None
            found.append((decision["decision"], decision["reason"]))
        return found

    def raw_adopt(self, task_id: str, *, seq: int, report_no: int, adopt: object) -> authority.Decision:
        """伪造一条已到发起设备的接手请求（B 端前置检查拦得住的情形，只验权威端自己的重核）。"""
        fact = {"kind": "adopt", "note": "", "refs": [], "reportNo": report_no, "source": "agent",
                "authorityDeviceId": DEV_A, "taskId": task_id, "attempt": seq, "operationId": new_id(),
                "reporter": self.worker_actor().to_dict(), "reporterClass": "bypass", "adopt": adopt}
        return authority.apply_report_safely(self.a.store, self.a.ident, fact, reporter_device=DEV_B, now=T0 + 50)


class AcceptedRequestTests(AdoptRuleCase):
    def test_accepted_request_opens_the_next_handoff_and_mirrors_cleanly(self) -> None:
        task = self.delivered()
        self.request(task.task_id)
        pump(self.b, self.a, now=T0 + 11)
        attempts = self.a_attempts(task.task_id)
        new = attempts[-1]
        previous = text_id_token(Provider.CODEX, self.worker.remote.native_id)
        self.assertEqual((self.a_task(task.task_id).current_work_seq, new.seq, new.role), (2, 2, "handoff"))
        self.assertTrue(new.target.remote.same_endpoint(self.fresh.remote))
        self.assertEqual(new.body, f"执行设备上的新会话接手（原执行方 {previous} 已不在）：以下是原任务正文，"
                                   "照常完成后按末尾命令汇报。\n\n请修复 X")
        self.assertEqual(new.options["adoptedFrom"], {"seq": 1, "from": previous, "forced": False, "prefixed": True})
        self.assertEqual(new.sender, attempts[0].sender)  # 以发起方的名义发出，与 retry 同口径
        self.assertEqual(attempts[0].authority_state["reportHigh"], 1)
        self.assertEqual(attempts[0].effective_work["work"], "awaiting_ack")  # 不改被接手那次的工作状态
        self.assertFalse([item for item in attempts if item.role == "notice"])  # 不通知发起方
        self.assertEqual(self.decisions(task.task_id), [("accepted", None)])
        [event] = [item for item in self.a.store.events(DEV_A, task.task_id) if item["kind"] == "executor_adopted_remote"]
        self.assertEqual(event["detail"], {"from": previous, "to": text_id_token(Provider.CODEX, NEW_B), "forced": False})
        # 新交接与裁决同一 revision、checkpoint 内容一致：镜像两封都照收（同 revision 内容不同会报冲突）
        results = pump(self.a, self.b, now=T0 + 12)
        self.assertEqual([item.status for item in results], ["applied"] * len(results))
        b_task = self.b.store.get_task(DEV_A, task.task_id)
        assert b_task is not None
        b_new = next(item for item in self.b.store.attempts(DEV_A, task.task_id) if item.seq == 2)
        self.assertEqual(b_task.current_work_seq, 2)
        self.assertTrue(b_new.target.local is not None and b_new.target.local.same_session(self.fresh.local))
        self.assertIsNone(mirror.suppress_reason(b_task, b_new))
        report = next(row for row in self.b.store.reports(DEV_A, task.task_id) if row["report"].get("kind") == "adopt")
        self.assertEqual(self.b.store.decision(DEV_B, report["operation_id"])["decision"], "accepted")  # type: ignore[index]
        [b_event] = [item for item in self.b.store.events(DEV_A, task.task_id) if item["kind"] == "report_accepted"]
        self.assertEqual(b_event["detail"], {"reason": None, "kind": "adopt"})

    def test_new_handoff_is_a_plain_reassignment_for_old_readers(self) -> None:
        # 旧镜像（含别的成员设备）照收：新交接信封的 data.options 只有 §106 之前就有的键，adoptedFrom 不上线，
        # checkpoint 照常可解析；复核方所在的第三台设备收到的 task_state 也照收
        c = Device(self.root, DEV_C, "mac")
        try:
            reviewer = c.bind(Provider.CODEX, "019a0000-0000-7000-8000-0000000000dd")
            task, attempt = authority.create_task(
                self.a.store, self.a.ident, title="跨设备任务", flow="review", body="请修复 X", refs=[],
                origin=self.origin, origin_actor=self.origin_actor(), origin_class="bypass", target=self.worker_remote,
                reviewer=TargetRef(remote=reviewer.remote), now=T0)
            pump(self.a, self.b, now=T0 + 1)
            deliver(self.b, attempt.msg_id, "delivered", now=T0 + 2)
            pump(self.b, self.a, now=T0 + 3)
            pump(self.a, c, now=T0 + 4)
            self.request(task.task_id)
            pump(self.b, self.a, now=T0 + 11)
            sent = [json.loads(item["envelope_json"]) for item in self.a.store.outbox()]
            [handoff] = [item for item in sent if item["kind"] == "handoff" and item["attempt"] == 2]
            old_keys = {"noticeKind", "closure", "allowShared", "reminderToken", "coversWorkMessageIds", "forSeq"}
            self.assertLessEqual(set(handoff["data"]["options"]), old_keys)
            self.assertNotIn("adoptedFrom", json.dumps(sent, ensure_ascii=False))
            checkpoint = Checkpoint.from_dict(handoff["data"]["checkpoint"])
            self.assertEqual([(item.seq, item.role) for item in checkpoint.attempts], [(1, "handoff"), (2, "handoff")])
            self.assertTrue(any(item["kind"] == "task_state" and item["targetDeviceId"] == DEV_C for item in sent))
            results = pump(self.a, c, now=T0 + 12)
            self.assertTrue(results and all(item.status == "applied" for item in results), results)
            mirrored = c.store.get_task(DEV_A, task.task_id)
            assert mirrored is not None
            self.assertEqual(mirrored.current_work_seq, 2)
        finally:
            c.store.close()

    def test_unsent_note_for_the_adopted_attempt_is_superseded(self) -> None:
        # §106 审计 B15/N13：被接手那次还没送出的补充标 superseded，镜像按 stale_attempt 抑制，不会再投给原执行方、
        # 也不会让发起方多收一条「补充没有送到」
        task = self.delivered()
        _, note = authority.add_note(self.a.store, self.a.ident, self.a_task(task.task_id), body="补一句",
                                     sender=self.origin_actor(), sender_class="bypass", now=T0 + 5)
        self.request(task.task_id)
        pump(self.b, self.a, now=T0 + 11)
        current = self.a.store.attempt_by_msg(note.msg_id)
        assert current is not None
        self.assertTrue(current.superseded)
        pump(self.a, self.b, now=T0 + 12)
        b_note = self.b.store.attempt_by_msg(note.msg_id)
        b_task = self.b.store.get_task(DEV_A, task.task_id)
        assert b_note is not None and b_task is not None
        self.assertEqual(mirror.suppress_reason(b_task, b_note), "stale_attempt")
        self.assertEqual((self.b.store.native(note.msg_id) or {}).get("state"), "suppressed")

    def test_duplicate_request_is_answered_without_a_second_attempt(self) -> None:
        task = self.delivered()
        self.request(task.task_id, now=T0 + 10)
        self.request(task.task_id, now=T0 + 11)  # 镜像还没收到新 checkpoint，又提交了一次
        pump(self.b, self.a, now=T0 + 12)
        attempts = self.a_attempts(task.task_id)
        self.assertEqual([item.seq for item in attempts if item.role == "handoff"], [1, 2])
        self.assertFalse([item for item in attempts if item.role == "notice"])
        self.assertEqual(self.decisions(task.task_id), [("accepted", None), ("accepted", None)])

    def test_replayed_operation_returns_the_original_decision(self) -> None:
        task = self.delivered()
        self.request(task.task_id)
        [(request, digest)] = [(json.loads(item["envelope_json"]), item["payload_hash"]) for item in self.b.store.outbox()
                               if json.loads(item["envelope_json"])["kind"] == "report"]
        pump(self.b, self.a, now=T0 + 11)
        result = mirror.receive(self.a.store, self.a.ident, request, source_device=DEV_B, payload_hash=digest,
                                now=T0 + 12)
        self.assertIn(result.status, ("applied", "duplicate"))
        self.assertEqual(len([item for item in self.a_attempts(task.task_id) if item.role == "handoff"]), 2)

    def test_body_at_the_limit_is_sent_without_the_head(self) -> None:
        body = "x" * MAX_BODY_BYTES
        task = self.delivered(body=body)
        self.request(task.task_id)
        pump(self.b, self.a, now=T0 + 11)
        new = self.a_attempts(task.task_id)[-1]
        self.assertEqual((new.seq, new.body, new.options["adoptedFrom"]["prefixed"]), (2, body, False))
        self.assertTrue(all(item.status == "applied" for item in pump(self.a, self.b, now=T0 + 12)))

    def test_adopting_again_keeps_a_single_head(self) -> None:
        task = self.delivered()
        self.request(task.task_id)
        pump(self.b, self.a, now=T0 + 11)
        pump(self.a, self.b, now=T0 + 12)
        second = next(item for item in self.b.store.attempts(DEV_A, task.task_id) if item.seq == 2)
        deliver(self.b, second.msg_id, "delivered", now=T0 + 13)
        pump(self.b, self.a, now=T0 + 14)
        other = self.b.bind(Provider.CODEX, OTHER_B, pid=4444)
        b_task = self.b.store.get_task(DEV_A, task.task_id)
        assert b_task is not None
        fresh_actor = authority.actor_for(self.fresh, wire_token="codex@win")
        mirror.submit_report(self.b.store, self.b.ident, LocalReport(
            task=b_task, attempt=second, kind="adopt", note="", refs=[], commit=None, reporter=fresh_actor,
            reporter_class="bypass", source="agent", adopt={"to": other.remote.to_dict(), "forced": True}), now=T0 + 15)
        pump(self.b, self.a, now=T0 + 16)
        third = self.a_attempts(task.task_id)[-1]
        self.assertEqual(third.seq, 3)
        self.assertEqual(third.body.count("执行设备上的新会话接手"), 1)
        self.assertIn(f"原执行方 {text_id_token(Provider.CODEX, NEW_B)} 仍在线，按 --force 强接", third.body)
        self.assertTrue(third.body.endswith("\n\n请修复 X"))


class RejectedRequestTests(AdoptRuleCase):
    def rejection_notice(self, task_id: str) -> FedAttempt:
        [notice] = [item for item in self.a_attempts(task_id) if item.role == "notice"]
        return notice

    def mirrored_notice(self, task_id: str) -> tuple[FedTask, FedAttempt]:
        results = pump(self.a, self.b, now=T0 + 40)
        self.assertTrue(all(item.status == "applied" for item in results), results)
        b_task = self.b.store.get_task(DEV_A, task_id)
        assert b_task is not None
        notice = next(item for item in self.b.store.attempts(DEV_A, task_id) if item.role == "notice")
        return b_task, notice

    def test_stale_request_wakes_the_requester(self) -> None:
        task = self.delivered()
        self.request(task.task_id)
        # 请求在路上时发起方已改派给 A 本机的会话
        local = self.a.bind(Provider.CODEX, "019a0000-0000-7000-8000-0000000000cc", pid=5151)
        authority.retry_task(self.a.store, self.a.ident, self.a_task(task.task_id), force=True, message=None,
                             new_target=local, rework_body=lambda *_a: "换人", now=T0 + 20)
        pump(self.b, self.a, now=T0 + 30)
        self.assertEqual(self.decisions(task.task_id), [("rejected", "stale_attempt")])
        notice = self.rejection_notice(task.task_id)
        self.assertTrue(notice.target.remote.same_endpoint(self.fresh.remote))
        self.assertEqual((notice.options, notice.sender, notice.sender_class),
                         ({"adoptRejected": "stale_attempt"}, None, "bypass"))
        lines = notice.body.splitlines()
        self.assertEqual(lines[0], "发起设备没有采纳你对第 1 次尝试的接手请求（这次尝试已不是当前工作）。")
        self.assertTrue(lines[1].startswith("现状："), lines)
        self.assertEqual(lines[2], f"下一步：当前工作已不是第 1 次尝试，不需要再接手；用 ab status {task.task_id}"
                                   " --origin-device vm 查看现状")
        kinds = [item["kind"] for item in self.a.store.events(DEV_A, task.task_id)]
        self.assertIn("adopt_rejection_created", kinds)
        [rejected] = [item for item in self.a.store.events(DEV_A, task.task_id) if item["kind"] == "report_rejected"]
        self.assertEqual(rejected["detail"], {"reason": "stale_attempt", "kind": "adopt"})
        b_task, b_notice = self.mirrored_notice(task.task_id)
        self.assertTrue(b_notice.target.local is not None and b_notice.target.local.same_session(self.fresh.local))
        self.assertIsNone(mirror.suppress_reason(b_task, b_notice))
        self.assertEqual(envelope.action_line(model_attempt(b_notice)),
                         "需要你做：接手请求被发起设备拒绝（这次尝试已不是当前工作）（见末尾下一步）")

    def test_finished_task_rejection_still_reaches_the_requester(self) -> None:
        task = self.delivered()
        self.request(task.task_id)
        authority.finish(self.a.store, self.a.ident, self.a_task(task.task_id), state="closed", reason=None,
                         decider="user", sender=None, sender_class="unknown", command="ab", now=T0 + 20)
        pump(self.b, self.a, now=T0 + 30)
        self.assertEqual(self.decisions(task.task_id), [("rejected", "task_finished")])
        b_task, _ = self.mirrored_notice(task.task_id)
        rejection = next(item for item in self.b.store.attempts(DEV_A, task.task_id)
                         if item.options.get("adoptRejected") == "task_finished")
        self.assertTrue(b_task.finished)
        self.assertTrue(rejection.delivers_after_finish)
        self.assertIsNone(mirror.suppress_reason(b_task, rejection))
        self.assertFalse(mirror.blocked(self.b.store, self.b.ident, b_task, rejection, now=T0 + 41))
        self.assertIn("任务已结束", envelope.action_line(model_attempt(rejection)))

    def test_paused_task_rejection_is_not_held(self) -> None:
        task = self.delivered()
        self.request(task.task_id)
        local = self.a.bind(Provider.CODEX, "019a0000-0000-7000-8000-0000000000cc", pid=5151)
        authority.retry_task(self.a.store, self.a.ident, self.a_task(task.task_id), force=True, message=None,
                             new_target=local, rework_body=lambda *_a: "换人", now=T0 + 20)
        authority.set_paused(self.a.store, self.a.ident, self.a_task(task.task_id), paused=True, now=T0 + 21)
        pump(self.b, self.a, now=T0 + 30)
        b_task, b_notice = self.mirrored_notice(task.task_id)
        self.assertTrue(b_task.paused)
        self.assertFalse(mirror.blocked(self.b.store, self.b.ident, b_task, b_notice, now=T0 + 41))

    def test_unreadable_or_foreign_target_is_rejected_without_a_notice(self) -> None:
        task = self.delivered()
        foreign = RemoteEndpointRef(device_id=DEV_C, provider=Provider.CODEX, native_id=NEW_B, endpoint_id="e" * 32,
                                    endpoint_revision=1, display_label=None)
        good = self.fresh.remote.to_dict()
        # 形状齐全但取值不合规的 to（被改过的对端才会发）：from_dict 一律 CodecError，落成同一个裁决
        odd = [{**good, "provider": "nope"}, {**good, "endpointRevision": "1"}, {**good, "displayLabel": "x" * 121},
               {**good, "nativeId": ""}, {**good, "endpointId": "z" * 32}]
        for seq_no, adopt in enumerate(({"to": {"bogus": 1}}, {"forced": True}, "x",
                                        {"to": foreign.to_dict(), "forced": False},
                                        *({"to": item} for item in odd)), start=1):
            with self.subTest(adopt=adopt):
                decision = self.raw_adopt(task.task_id, seq=1, report_no=seq_no, adopt=adopt)
                self.assertEqual((decision.decision, decision.reason), ("rejected", "adopt_not_reassignable"))
        self.assertFalse([item for item in self.a_attempts(task.task_id) if item.role == "notice"])
        self.assertEqual(self.a_task(task.task_id).current_work_seq, 1)

    def test_target_without_inbox_is_refused_without_a_notice(self) -> None:
        task = self.delivered()
        grok = self.b.bind(Provider.GROK, "11110000-abcd-4000-abcd-222222222222", pid=4545)
        decision = self.raw_adopt(task.task_id, seq=1, report_no=1, adopt={"to": grok.remote.to_dict()})
        self.assertEqual((decision.decision, decision.reason), ("rejected", "target_no_inbox"))
        self.assertFalse([item for item in self.a_attempts(task.task_id) if item.role == "notice"])

    def test_closed_work_is_not_reassignable_and_the_requester_is_told(self) -> None:
        task = self.delivered()
        self.b_report(task.task_id, 1, "result", note="完成", now=T0 + 5)
        pump(self.b, self.a, now=T0 + 6)
        decision = self.raw_adopt(task.task_id, seq=1, report_no=2, adopt={"to": self.fresh.remote.to_dict()})
        self.assertEqual((decision.decision, decision.reason), ("rejected", "adopt_not_reassignable"))
        notices = [item for item in self.a_attempts(task.task_id) if item.options.get("adoptRejected")]
        self.assertEqual(len(notices), 1)
        self.assertIn("下一步：用 ab status", notices[0].body)

    def test_same_session_and_review_are_not_reassignable(self) -> None:
        task = self.delivered()
        decision = self.raw_adopt(task.task_id, seq=1, report_no=1, adopt={"to": self.worker.remote.to_dict()})
        self.assertEqual(decision.reason, "adopt_not_reassignable")

    def test_capacity_is_a_decision_not_an_exception(self) -> None:
        task = self.delivered()
        with self.a.store.transaction():
            self.a.store.update_task(replace(self.a_task(task.task_id), max_seq=60))
        self.request(task.task_id)
        pump(self.b, self.a, now=T0 + 30)
        self.assertEqual(self.decisions(task.task_id), [("rejected", "capacity_attempts")])
        [notice] = [item for item in self.a_attempts(task.task_id) if item.role == "notice"]
        self.assertEqual((notice.seq, notice.options["adoptRejected"]), (61, "capacity_attempts"))
        self.assertEqual(self.a_task(task.task_id).current_work_seq, 1)
        self.assertEqual(self.a_attempts(task.task_id)[0].authority_state["reportHigh"], 0)  # 失败时整体撤回


class AdoptReaderTests(unittest.TestCase):
    def test_derive_work_skips_adopt_rows_whatever_their_decision(self) -> None:
        rows = [(1, {"kind": "ack"}, "accepted"), (2, {"kind": "adopt"}, None), (3, {"kind": "progress"}, "accepted")]
        self.assertEqual(derive_work("handoff", rows, report_high=3)["work"], "in_progress")
        rows = [(1, {"kind": "adopt"}, "accepted"), (2, {"kind": "ack"}, None)]
        self.assertEqual(derive_work("handoff", rows, report_high=2)["work"], "acknowledged")

    def test_second_line_for_known_and_unknown_reasons(self) -> None:
        from agentstatus_bridge.model import Attempt, Delivery, Role, Work
        from agentstatus_bridge.model import EndpointRef
        target = EndpointRef(provider=Provider.CODEX, native_id=NEW_B, pid=1, start_ticks="1", label=None)
        base = Attempt(id="m" * 32, task_id="t" * 32, seq=3, role=Role.NOTICE, target=target, message_id="m" * 32,
                       created_at=0.0, body="首行\n下一步：看看", refs=[], delivery=Delivery.PENDING, work=Work.NONE,
                       options={"adoptRejected": "adopt_not_reassignable"})
        self.assertEqual(envelope.action_line(base),
                         "需要你做：接手请求被发起设备拒绝（当前工作不是可改派的交接）（见末尾下一步）")
        self.assertEqual(envelope.action_line(replace(base, options={"adoptRejected": "brand_new", "noticeKind": "x"},
                                                      body="没有下一步")),
                         "需要你做：接手请求被发起设备拒绝（原因见下文）")


class AdoptCliCase(federation_cli.FedCliCase):
    """两台设备经真实 CLI：vm 发起、win 执行；win 上执行方换了新会话。"""

    def setUp(self) -> None:
        super().setUp()
        self.fresh = endpoint(replace(federation_cli.WORKER.ref, native_id=NEW_B), name="impl2")

    def publish_a(self, *, features: bool = True) -> None:
        """执行设备缓存发起设备的目录（relay 同步后的状态）；features=False 模拟旧版本发起设备。"""
        from agentstatus_bridge.federation.fedstore import now_ms
        from bridge_support import with_name_views
        with self.store("vm") as store:
            snapshot = directory.snapshot(store, federation_cli.DEV_A,
                                          with_name_views([federation_cli.ORIGIN, federation_cli.LOCAL_REVIEW]),
                                          provider_complete={"claude": True, "codex": True})
        if not features:
            snapshot.pop("features", None)
        with self.store("win") as store:
            store.put_device_state(device_id=federation_cli.DEV_A, name="vm", revision=1, snapshot=snapshot,
                                   last_seen=now_ms(), state="online")

    def ready(self, *, features: bool = True) -> str:
        task_id = self.delivered_task()
        self.assertGreaterEqual(self.pump("win", "vm"), 1)  # A 有了投递证据
        self.publish_a(features=features)
        self.endpoints["win"] = [self.fresh]  # 原执行会话已退出（同一进程里 /new）
        return task_id

    def adopt(self, task_id: str, *extra: str, who: Any = None) -> tuple[int, str, str]:
        return self.run_on("win", "adopt", task_id, "--origin-device", "vm", *extra,
                           caller=federation_cli.as_agent(who or self.fresh))

    def report_envelopes(self) -> list[dict[str, Any]]:
        with self.store("win") as store:
            rows = [json.loads(item["envelope_json"]) for item in store.outbox()]
        return [item for item in rows if item["kind"] == "report"]

    def deliver_to(self, *sessions: Any) -> RecordingTransport:
        transport = RecordingTransport(Provider.CODEX)
        with self.store("win") as store:
            FederationDispatcher(store, self.ident("win"), RelayPaths(self.states["win"]),
                                 discover=lambda: list(sessions), transports={Provider.CODEX: transport},
                                 reply_address=None, command="ab").run_once()
        return transport


class AdoptCliTests(AdoptCliCase):
    def test_request_is_accepted_and_the_new_session_gets_the_next_handoff(self) -> None:
        task_id = self.ready()
        code, out, err = self.adopt(task_id, "--as", "executor")
        self.assertEqual(code, 0, err)
        self.assertIn(f"已提交接手请求：跨设备任务 {task_id[:8]} 第 1 次尝试（原执行方 codex@id:{federation_cli.THREAD_B} 已不在）",
                      out)
        self.assertIn("确认后你会收到新开的一次交接（正文同原任务），照它的页脚汇报", out)
        [request] = self.report_envelopes()
        self.assertEqual(request["data"]["report"]["kind"], "adopt")
        self.assertEqual(request["data"]["report"]["adopt"]["to"]["nativeId"], NEW_B)
        self.assertEqual(request["actor"]["nativeId"], federation_cli.THREAD_B)  # actor 仍是原执行方
        self.pump("win", "vm")
        with self.store("vm") as store:
            attempts = store.attempts(federation_cli.DEV_A, task_id)
        self.assertEqual([(item.seq, item.role) for item in attempts], [(1, "handoff"), (2, "handoff")])
        self.pump("vm", "win")
        transport = self.deliver_to(self.fresh)
        [(target, text, _context)] = transport.calls
        self.assertEqual(target.ref.native_id, NEW_B)
        lines = text.splitlines()
        self.assertIn("attempt=2", lines[0])
        self.assertEqual(lines[1], "需要你做：完成任务后按末尾命令汇报")
        self.assertIn("执行设备上的新会话接手（原执行方", text)
        self.assertIn("请处理 X", text)
        self.assertIn(f"ab report {task_id} --origin-device vm --attempt 2 --result", text)
        # 状态里能看到接手请求与采纳
        code, out, err = self.run_on("win", "status", task_id, "--origin-device", "vm")
        self.assertEqual(code, 0, err)
        self.assertIn("已提交接手请求，等待发起设备确认", out)
        self.assertIn("发起设备已采纳接手请求", out)
        code, out, err = self.run_on("vm", "status", task_id)
        self.assertEqual(code, 0, err)
        self.assertIn("执行设备上的新会话接手执行方，已开新的一次交接", out)
        # 新会话交结果：回执写第 2 次尝试
        code, _out, err = self.run_on("win", "report", task_id, "--origin-device", "vm", "--attempt", "2", "--result",
                                      "--note", "完成", caller=federation_cli.as_agent(self.fresh))
        self.assertEqual(code, 0, err)
        self.pump("win", "vm")
        with self.store("vm") as store:
            receipt = [item for item in store.attempts(federation_cli.DEV_A, task_id) if item.role == "notice"][-1]
        self.assertIn("第 2 次尝试，用时", receipt.body.splitlines()[0])

    def test_json_output_marks_the_request_pending(self) -> None:
        task_id = self.ready()
        code, out, err = self.adopt(task_id, "--json")
        self.assertEqual(code, 0, err)
        adopted = json.loads(out)["adopted"]
        self.assertEqual(adopted, {"role": "executor", "from": f"codex@id:{federation_cli.THREAD_B}", "forced": False,
                                   "attempt": 1, "pending": True, "reportNo": 1, "to": f"codex@id:{NEW_B}"})

    def old_authority_refusal(self, task_id: str) -> None:
        self.endpoints["win"] = [self.fresh]
        code, out, err = self.adopt(task_id, "--as", "executor", "--json")
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_remote_executor_unsupported"), err)
        # 文字与改派说明不变（§105.11）：发起方在发起设备上 retry --force --device win --to 本会话
        text = json.loads(out)["reasonText"]
        self.assertTrue(text.startswith("跨设备任务的执行方本轮不能接手：请发起方在发起设备上执行"), text)
        self.assertIn(f"retry {task_id} --force --device win --to codex@id:{NEW_B}", text)
        self.assertEqual(self.report_envelopes(), [])

    def test_authority_directory_not_cached_keeps_the_refusal(self) -> None:
        task_id = self.delivered_task()
        self.pump("win", "vm")
        self.old_authority_refusal(task_id)

    def test_old_authority_without_features_keeps_the_refusal(self) -> None:
        task_id = self.delivered_task()
        self.pump("win", "vm")
        self.publish_a(features=False)  # 旧 A 的目录没有 features 键
        self.old_authority_refusal(task_id)

    def test_stale_request_is_refused_and_the_notice_reaches_the_requester(self) -> None:
        task_id = self.ready()
        self.assertEqual(self.adopt(task_id)[0], 0)
        # 请求在路上时发起方改派给本机会话
        code, out, err = self.run_on("vm", "retry", task_id, "--force", "--to", "codex@review",
                                     caller=federation_cli.as_agent(federation_cli.ORIGIN))
        self.assertIn(code, (0, 6), (out, err))
        self.pump("win", "vm")
        self.pump("vm", "win")
        transport = self.deliver_to(self.fresh)
        [(target, text, context)] = [call for call in transport.calls if call[0].ref.native_id == NEW_B]
        lines = text.splitlines()
        self.assertEqual(lines[1], "需要你做：接手请求被发起设备拒绝（这次尝试已不是当前工作）（见末尾下一步）")
        self.assertIn("role=notice", lines[0])
        self.assertIn("发起设备没有采纳你对第 1 次尝试的接手请求（这次尝试已不是当前工作）。", text)
        self.assertIn(f"ab status {task_id} --origin-device vm", text)  # 执行设备的投递按 command="ab" 渲染
        self.assertEqual(context.sender_name, "AgentStatus 协作桥（接手请求）")
        del target
        code, out, err = self.run_on("win", "status", task_id, "--origin-device", "vm")
        self.assertEqual(code, 0, err)
        self.assertIn("接手请求未被发起设备采纳", out)

    def rejection_reaches_the_requester(self, task_id: str, reason_text: str) -> None:
        """请求已提交、发起设备上的变化已做完：pump 往返后执行设备的真实投递把拒绝告知交给新会话。"""
        self.pump("win", "vm")
        self.pump("vm", "win")
        transport = self.deliver_to(self.fresh)
        [(_target, text, _context)] = [call for call in transport.calls if call[0].ref.native_id == NEW_B]
        self.assertEqual(text.splitlines()[1], f"需要你做：接手请求被发起设备拒绝（{reason_text}）（见末尾下一步）")

    def test_rejection_after_close_is_still_delivered(self) -> None:
        task_id = self.ready()
        self.assertEqual(self.adopt(task_id)[0], 0)
        code, out, err = self.run_on("vm", "close", task_id, caller=federation_cli.as_agent(federation_cli.ORIGIN))
        self.assertIn(code, (0, 6), (out, err))
        self.rejection_reaches_the_requester(task_id, "任务已结束")

    def test_rejection_while_paused_is_still_delivered(self) -> None:
        task_id = self.ready()
        self.assertEqual(self.adopt(task_id)[0], 0)
        origin = federation_cli.as_agent(federation_cli.ORIGIN)
        code, out, err = self.run_on("vm", "retry", task_id, "--force", "--to", "codex@review", caller=origin)
        self.assertIn(code, (0, 6), (out, err))
        self.assertEqual(self.run_on("vm", "pause", task_id, caller=origin)[0], 0)
        self.rejection_reaches_the_requester(task_id, "这次尝试已不是当前工作")

    def test_new_handoff_carries_the_original_attachments_like_retry(self) -> None:
        spec = self.root / "spec.md"
        spec.write_text("规格\n", encoding="utf-8")
        task_id = self.send("--ref", str(spec))
        self.pump("vm", "win")
        self.deliver_on_b()
        self.pump("win", "vm")
        self.publish_a()
        self.endpoints["win"] = [self.fresh]
        self.assertEqual(self.adopt(task_id)[0], 0)
        self.pump("win", "vm")
        with self.store("vm") as store:
            first, new = [item for item in store.attempts(federation_cli.DEV_A, task_id) if item.role == "handoff"]
            rows = store.connection.execute("SELECT state, sha256 FROM fed_attachments WHERE msg_id=?",
                                            (new.msg_id,)).fetchall()
            originals = store.connection.execute("SELECT state, sha256 FROM fed_attachments WHERE msg_id=?",
                                                 (first.msg_id,)).fetchall()
            sent = [json.loads(item["envelope_json"]) for item in store.outbox()]
        self.assertEqual(new.refs, first.refs)  # 附件清单同原尝试（与 retry --force 继承当前尝试同口径）
        # 冻结副本照常登记给新消息（与首条交接同一 sha256、同为 staged），relay 随新交接发出
        self.assertEqual([(row[0], row[1]) for row in rows], [("staged", originals[0][1])])
        [envelope] = [item for item in sent if item.get("msg_id") == new.msg_id]
        self.assertEqual([item["sha256"] for item in envelope["refs"]], [item["sha256"] for item in first.refs])

    def test_original_session_present_needs_force(self) -> None:
        task_id = self.ready()
        self.endpoints["win"] = [federation_cli.WORKER, self.fresh]
        code, out, err = self.adopt(task_id, "--json")
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_original_present"), err)
        self.assertIn(f"{command_name()} adopt {task_id} --origin-device vm --as executor --force",
                      json.loads(out)["reasonText"])
        self.assertEqual(self.report_envelopes(), [])
        code, out, err = self.adopt(task_id, "--force", "--json")
        self.assertEqual(code, 0, err)
        self.assertTrue(json.loads(out)["adopted"]["forced"])
        self.pump("win", "vm")
        with self.store("vm") as store:
            new = store.attempts(federation_cli.DEV_A, task_id)[-1]
        self.assertIn("仍在线，按 --force 强接", new.body)

    def test_mirror_refusals_before_any_write(self) -> None:
        task_id = self.ready()
        # 原执行会话自己不能接；只读会话不能接；--as origin 仍是 adopt_nothing
        self.endpoints["win"] = [federation_cli.WORKER]
        code, out, _err = self.adopt(task_id, "--json", who=federation_cli.WORKER)
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_nothing"))
        grok = endpoint(federation_cli.ref(Provider.GROK, "11110000-abcd-4000-abcd-222222222222", pid=9301,
                                           label="grok"), issues=("no_inbox",))
        self.endpoints["win"] = [grok]
        code, out, _err = self.adopt(task_id, "--json", who=grok)
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_requires_inbox"))
        self.endpoints["win"] = [self.fresh]
        code, out, _err = self.adopt(task_id, "--as", "origin", "--json")
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_nothing"))
        self.assertEqual(self.report_envelopes(), [])

    def test_paused_task_says_the_new_handoff_waits(self) -> None:
        task_id = self.ready()
        code, _out, err = self.run_on("vm", "pause", task_id, caller=federation_cli.as_agent(federation_cli.ORIGIN))
        self.assertEqual(code, 0, err)
        self.pump("vm", "win")
        code, out, err = self.adopt(task_id)
        self.assertEqual(code, 0, err)
        self.assertIn("任务已被发起方暂停，新开的交接要等发起方恢复后才会送到", out)

    def test_pending_terminal_report_is_not_adoptable_until_decided(self) -> None:
        # §106 审计 A3：原执行方已交终态汇报、发起设备还没确认（源端终态冻结）：todo 不列、--orphaned 不列、adopt 写前拒绝
        # 且说明对题（不落到 report_pending 的汇报说明）；裁决回来后按当时的资格重判
        task_id = self.delivered_task()
        self.pump("win", "vm")
        self.publish_a()
        code, _out, err = self.run_on("win", "report", task_id, "--origin-device", "vm", "--result", "--note", "完成",
                                      caller=federation_cli.as_agent(federation_cli.WORKER))
        self.assertEqual(code, 0, err)
        self.endpoints["win"] = [self.fresh]
        me = federation_cli.as_agent(self.fresh)
        code, out, err = self.run_on("win", "todo", "--json", caller=me)
        self.assertEqual([item for item in json.loads(out) if item["category"] == "adopt"], [], err)
        code, out, err = self.run_on("win", "tasks", "--orphaned", "--json", caller=me)
        self.assertEqual(json.loads(out)["federation"], [], err)
        before = len(self.report_envelopes())
        code, out, err = self.adopt(task_id, "--as", "executor", "--json")
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_nothing"), err)
        self.assertIn("原执行方已交终态汇报，正等发起设备确认，不需要接手", json.loads(out)["reasonText"])
        self.assertEqual(len(self.report_envelopes()), before)  # 没有接手请求入队
        # 裁决回来（这里模拟被拒）：冻结解除，按当前资格重判，三处都恢复可接
        with self.store("win") as store:
            [row] = store.reports(federation_cli.DEV_A, task_id)
            store.add_decision(reporter_device=row["reporter_device"], report_operation_id=row["operation_id"],
                               authority_revision=1, decision="rejected", reason="stale_attempt")
        code, out, err = self.run_on("win", "todo", "--json", caller=me)
        self.assertEqual([item["commands"] for item in json.loads(out) if item["category"] == "adopt"],
                         [[f"{command_name()} adopt {task_id} --origin-device vm --as executor"]], err)
        code, out, err = self.run_on("win", "tasks", "--orphaned", "--json", caller=me)
        self.assertEqual([item["id"] for item in json.loads(out)["federation"]], [task_id], err)
        self.assertEqual(self.adopt(task_id, "--as", "executor")[0], 0)

    def test_finalized_terminal_report_says_the_work_is_over(self) -> None:
        # §106 复核后小修 P3-02：终态汇报已被采纳、而镜像的工作投影还停在前一步——裁决乱序到达：前面的进展还没有裁决，
        # 读时推导只折叠连续前缀（views.derive_work）停在它前面。拒绝说明写「已被采纳，这项工作已结束」，不写「正等发起设备确认」
        task_id = self.delivered_task()
        self.pump("win", "vm")
        self.publish_a()
        worker = federation_cli.as_agent(federation_cli.WORKER)
        for kind in ("--progress", "--result"):
            code, _out, err = self.run_on("win", "report", task_id, "--origin-device", "vm", kind, "--note", "完成",
                                          caller=worker)
            self.assertEqual(code, 0, err)
        self.endpoints["win"] = [self.fresh]
        with self.store("win") as store:
            final = [row for row in store.reports(federation_cli.DEV_A, task_id) if row["report"]["kind"] == "result"]
            store.add_decision(reporter_device=final[0]["reporter_device"], report_operation_id=final[0]["operation_id"],
                               authority_revision=2, decision="accepted", reason=None)
        before = len(self.report_envelopes())
        code, out, err = self.adopt(task_id, "--as", "executor", "--json")
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_nothing"), err)
        reason = json.loads(out)["reasonText"]
        self.assertIn("原执行方的终态汇报已被采纳，这项工作已结束", reason)
        self.assertNotIn("正等发起设备确认", reason)
        self.assertEqual(len(self.report_envelopes()), before)

    def test_authority_executor_refusal_for_a_remote_review_is_one_sentence(self) -> None:
        # §106 审计 B9：发起设备上 --as executor、当前尝试是别的设备上的复核：一句话说清，不说「执行方在别的设备上」
        from agentstatus_bridge.federation.fedstore import now_ms
        from bridge_support import with_name_views
        reviewer = endpoint(replace(federation_cli.WORKER.ref, native_id=OTHER_B, pid=32010, start_ticks="780", pane="%7"),
                            name="rev")
        with self.store("win") as store:
            snapshot = directory.snapshot(store, federation_cli.DEV_B, with_name_views([federation_cli.WORKER, reviewer]),
                                          provider_complete={"codex": True})
        with self.store("vm") as store:
            store.put_device_state(device_id=federation_cli.DEV_B, name="win", revision=2, snapshot=snapshot,
                                   last_seen=now_ms(), state="online")
        code, out, err = self.run_on("vm", "send", "--device", "win", "--to", f"codex@id:{federation_cli.THREAD_B}",
                                     "--review-device", "win", "--review-by", f"codex@id:{OTHER_B}", "-m", "实现 Y",
                                     "--json", caller=federation_cli.as_agent(federation_cli.ORIGIN))
        self.assertEqual(code, 0, err)
        task_id = json.loads(out)["id"]
        self.pump("vm", "win")
        self.deliver_on_b()
        self.assertEqual(self.run_on("win", "report", task_id, "--origin-device", "vm", "--result",
                                     caller=federation_cli.as_agent(federation_cli.WORKER))[0], 0)
        self.pump("win", "vm")
        with self.store("vm") as store:
            current = store.get_task(federation_cli.DEV_A, task_id)
            roles = {item.seq: item.role for item in store.attempts(federation_cli.DEV_A, task_id)}
        assert current is not None
        self.assertEqual(roles[current.current_work_seq], "review")
        code, out, err = self.run_on("vm", "adopt", task_id, "--as", "executor", "--json",
                                     caller=federation_cli.as_agent(federation_cli.LOCAL_REVIEW))
        self.assertEqual((code, json.loads(out).get("code")), (3, "adopt_nothing"), err)
        text = json.loads(out)["reasonText"]
        self.assertIn("当前尝试是复核，复核方不接手；请发起方用", text)
        self.assertNotIn("执行方在别的设备上", text)

    def test_authority_todo_lists_the_local_executor(self) -> None:
        # §106 审计 B15/N27：发起设备上 todo 也提示本机执行方的「可接手」（命令带 --as executor）
        task_id = self.delivered_task()
        self.pump("win", "vm")
        code, _out, err = self.run_on("win", "report", task_id, "--origin-device", "vm", "--blocked", "--note", "缺权限",
                                      caller=federation_cli.as_agent(federation_cli.WORKER))
        self.assertEqual(code, 0, err)
        self.pump("win", "vm")
        origin = federation_cli.as_agent(federation_cli.ORIGIN)
        code, out, err = self.run_on("vm", "retry", task_id, "--force", "--to", "codex@review", "-m", "换人", caller=origin)
        self.assertIn(code, (0, 6), (out, err))
        transport = RecordingTransport(Provider.CODEX)
        with self.store("vm") as store:
            FederationDispatcher(store, self.ident("vm"), RelayPaths(self.states["vm"]),
                                 discover=lambda: [federation_cli.LOCAL_REVIEW], transports={Provider.CODEX: transport},
                                 reply_address=None, command="ab").run_once()
        self.assertEqual(len(transport.calls), 1)
        fresh = endpoint(replace(federation_cli.LOCAL_REVIEW.ref, native_id="review-thread-9"), name="review9")
        self.endpoints["vm"] = [federation_cli.ORIGIN, fresh]
        code, out, err = self.run_on("vm", "todo", "--json", caller=federation_cli.as_agent(fresh))
        self.assertEqual(code, 0, err)
        self.assertEqual([item["commands"] for item in json.loads(out) if item["category"] == "adopt"],
                         [[f"{command_name()} adopt {task_id} --origin-device vm --as executor"]])

    def test_todo_and_orphaned_list_the_executor_on_the_executor_device(self) -> None:
        task_id = self.ready()
        code, out, err = self.run_on("win", "todo", "--json", caller=federation_cli.as_agent(self.fresh))
        self.assertEqual(code, 0, err)
        self.assertEqual([item["commands"] for item in json.loads(out) if item["category"] == "adopt"],
                         [[f"{command_name()} adopt {task_id} --origin-device vm --as executor"]])
        code, out, err = self.run_on("win", "tasks", "--orphaned", "--json", caller=federation_cli.as_agent(self.fresh))
        self.assertEqual(code, 0, err)
        self.assertEqual([item["id"] for item in json.loads(out)["federation"]], [task_id])
        # 旧发起设备：不提示、不算孤儿（这台设备接不了）
        self.publish_a(features=False)
        code, out, err = self.run_on("win", "todo", "--json", caller=federation_cli.as_agent(self.fresh))
        self.assertEqual([item for item in json.loads(out) if item["category"] == "adopt"], [])
        code, out, err = self.run_on("win", "tasks", "--orphaned", "--json", caller=federation_cli.as_agent(self.fresh))
        self.assertEqual(json.loads(out)["federation"], [])


if __name__ == "__main__":
    unittest.main()
