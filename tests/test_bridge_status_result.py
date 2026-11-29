"""`ab status <ID> --result`（DESIGN §106.2）：只看最新一份带说明的工作汇报。

本机：取 attempts.result，blocked 取汇报事件的 detail.note；跨设备：发起设备只认已采纳的汇报、附件连 fed_attachments
取落地路径（未落地写「未落地」），镜像只看本设备交出的汇报、附件只给名字与 sha256；过了保留期写「结论已过保留期」。
"""

from __future__ import annotations

from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import json
import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

import bridge_support  # noqa: F401  导入即隔离宿主会话环境

from agentstatus_bridge import cli, observer_dbus
from agentstatus_bridge.federation import mirror
from agentstatus_bridge.federation.fedstore import now_ms
from agentstatus_bridge.model import Delivery
from agentstatus_bridge.store import Store
from bridge_support import discovering, with_name_views
from test_bridge_cli import IMPL, LEAD, REVIEW, USER, as_agent
from agentstatus_bridge.federation.relay import RelayPaths
from test_bridge_federation_cli import DEV_A, DEV_B, LOCAL_REVIEW, ORIGIN, WORKER, FedCliCase

EMPTY_KEYS = {"task", "attempt", "kind", "reportedAt", "note", "files", "commit"}


class LocalResultTests(unittest.TestCase):
    """本机任务：与 ClosureCliTests 同一套替身（空 observer 快照、固定发现与调用方）。"""

    def setUp(self) -> None:
        self._tmp = TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.state = Path(self._tmp.name) / "bridge"
        self.caller = USER
        patches = [
            patch.object(observer_dbus, "_observer_rows", return_value=[]),
            patch.dict(os.environ, {"AB_STATE_DIR": str(self.state)}),
            patch.object(cli, "discover", side_effect=discovering(lambda: with_name_views([IMPL, REVIEW, LEAD]))),
            patch.object(cli, "identify_caller", side_effect=lambda _endpoints: self.caller),
            patch.object(cli, "ensure_worker", return_value=False),
            patch.object(cli, "worker_running", return_value=True),
            patch.object(cli, "_receiver_class", return_value="bypass"),
            patch.object(cli, "permission_class", side_effect=lambda caller: "prompting" if caller.endpoint else "bypass"),
        ]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)

    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    def send(self, *extra: str) -> str:
        self.caller = as_agent(LEAD)
        code, out, err = self.run_cli("send", "--to", "codex@impl", "-m", "实现 X", "--no-wait", "--json", *extra)
        self.assertEqual(code, cli.EXIT_OK, err)
        return json.loads(out)["id"]

    def deliver(self, task_id: str, delivery: Delivery = Delivery.QUEUED) -> None:
        with Store.open(self.state) as store:
            attempt = [item for item in store.attempts(task_id) if item.delivery is Delivery.PENDING][-1]
            self.assertTrue(store.begin_send(attempt.id, now=1.0, pid=1, start_ticks="1"))
            store.finish_send(attempt.id, delivery=delivery, reason="test", provider_ref=None, detail={}, now=2.0)

    def report(self, task_id: str, *argv: str, who: object = IMPL) -> None:
        self.caller = as_agent(who)  # type: ignore[arg-type]
        code, _, err = self.run_cli("report", task_id, *argv)
        self.assertEqual(code, cli.EXIT_OK, err)

    def result(self, task_id: str) -> tuple[list[str], dict[str, object]]:
        code, out, err = self.run_cli("status", task_id, "--result")
        self.assertEqual(code, cli.EXIT_OK, err)
        code, raw, err = self.run_cli("status", task_id, "--result", "--json")
        self.assertEqual(code, cli.EXIT_OK, err)
        return out.splitlines(), json.loads(raw)

    def test_no_result_yet_including_ack_and_progress(self) -> None:
        task_id = self.send()
        self.deliver(task_id)
        for step in ((), ("--ack",), ("--progress", "--note", "进展说明不算结果")):
            if step:
                self.report(task_id, *step)
            with self.subTest(step=step):
                rows, document = self.result(task_id)
                self.assertEqual(rows, [f"任务 {task_id[:8]} 「实现 X」 还没有结果"])
                self.assertEqual(document, {"task": task_id, "attempt": None, "kind": None, "reportedAt": None,
                                            "note": None, "files": [], "commit": None})

    def test_result_with_note_file_and_commit(self) -> None:
        task_id = self.send()
        self.deliver(task_id)
        attachment = Path(self._tmp.name) / "结果.txt"
        attachment.write_text("内容\n", encoding="utf-8")
        self.report(task_id, "--result", "--note", "第一行\n第二行", "--file", str(attachment), "--commit", "abcdef1")
        rows, document = self.result(task_id)
        self.assertEqual(set(document), EMPTY_KEYS)
        self.assertEqual((document["attempt"], document["kind"], document["note"], document["commit"]),
                         (1, "result", "第一行\n第二行", "abcdef1"))
        self.assertIsInstance(document["reportedAt"], float)
        [entry] = document["files"]  # type: ignore[misc]
        self.assertEqual(entry["name"], "结果.txt")  # type: ignore[index]
        self.assertEqual(Path(entry["path"]), attachment.resolve())  # type: ignore[index]
        self.assertEqual(entry["size"], len("内容\n".encode()))  # type: ignore[index]
        self.assertEqual(len(entry["sha256"]), 64)  # type: ignore[index]
        self.assertTrue(rows[0].startswith(f"任务 {task_id[:8]} 「实现 X」 最新结果：#1 已完成（"), rows[0])
        self.assertEqual(rows[1:3], ["说明：第一行", "第二行"])
        self.assertTrue(rows[3].startswith(f"文件：{attachment.resolve()}（sha256 "), rows[3])
        self.assertEqual(rows[4], "提交：abcdef1（本机未找到该提交）")

    def test_blocked_note_comes_from_the_report_event(self) -> None:
        task_id = self.send()
        self.deliver(task_id)
        self.report(task_id, "--blocked", "--note", "缺权限")
        self.report(task_id, "--progress", "--note", "之后的进展不覆盖结果")
        rows, document = self.result(task_id)
        self.assertEqual((document["kind"], document["note"], document["files"], document["commit"]),
                         ("blocked", "缺权限", [], None))
        self.assertIn("最新结果：#1 受阻", rows[0])
        self.assertEqual(rows[1:], ["说明：缺权限"])

    def test_review_verdict_is_the_latest_result(self) -> None:
        task_id = self.send("--review-by", "claude@review")
        self.deliver(task_id)
        self.report(task_id, "--result", "--note", "v1")
        self.deliver(task_id, Delivery.DELIVERED)
        self.report(task_id, "--changes", who=REVIEW)
        rows, document = self.result(task_id)
        self.assertEqual((document["attempt"], document["kind"], document["note"]), (2, "changes", ""))
        self.assertIn("最新结果：#2 复核要求修改", rows[0])
        self.assertEqual(rows[1], "说明：（未附说明）")

    def test_persistent_result_survives_a_pruned_event_window(self) -> None:
        # §106 审计 A4：实现方交了结果，复核方长时间保活报进展；结果事件被 256 条时间线上限裁掉，持久结果仍在
        task_id = self.send("--review-by", "claude@review")
        self.deliver(task_id)
        self.report(task_id, "--result", "--note", "v1 结论")
        self.deliver(task_id, Delivery.DELIVERED)
        for index in range(256):
            self.report(task_id, "--progress", "--note", f"复核中 {index}", who=REVIEW)
        with Store.open(self.state) as store:
            self.assertIsNone(store.latest_event(task_id, ("result",)))  # 结果事件已被裁掉
        rows, document = self.result(task_id)
        self.assertEqual((document["attempt"], document["kind"], document["note"]), (1, "result", "v1 结论"))
        self.assertIn("最新结果：#1 已完成", rows[0])

    def test_legacy_review_row_without_kind_uses_the_task_verdict(self) -> None:
        task_id = self.send("--review-by", "claude@review")
        self.deliver(task_id)
        self.report(task_id, "--result", "--note", "v1")
        self.deliver(task_id, Delivery.DELIVERED)
        self.report(task_id, "--changes", "--note", "要改", who=REVIEW)
        with Store.open(self.state) as store, store.transaction() as conn:  # 本版之前写的行没有 kind，事件也已裁掉
            for row in conn.execute("SELECT id, result FROM attempts WHERE task_id = ?", (task_id,)).fetchall():
                if row["result"]:
                    stored = json.loads(row["result"])
                    stored.pop("kind", None)
                    conn.execute("UPDATE attempts SET result = ? WHERE id = ?", (json.dumps(stored), row["id"]))
            conn.execute("DELETE FROM events WHERE task_id = ?", (task_id,))
        self.assertEqual(self.result(task_id)[1]["kind"], "changes")

    def deliver_work(self, task_id: str) -> None:
        """把最新一条还没发出的工作尝试（不是通知）记为已送达。"""
        with Store.open(self.state) as store:
            attempt = [item for item in store.attempts(task_id)
                       if item.delivery is Delivery.PENDING and item.role.value != "notice"][-1]
            self.assertTrue(store.begin_send(attempt.id, now=1.0, pid=1, start_ticks="1"))
            store.finish_send(attempt.id, delivery=Delivery.DELIVERED, reason="test", provider_ref=None, detail={},
                              now=2.0)

    def as_legacy_rows(self, task_id: str) -> None:
        """本版之前（基线 0cb09bf）写的结果没有 kind：去掉这个键，得到与基线写法相同的持久结果。"""
        with Store.open(self.state) as store, store.transaction() as conn:
            for row in conn.execute("SELECT id, result FROM attempts WHERE task_id = ?", (task_id,)).fetchall():
                if row["result"]:
                    stored = json.loads(row["result"])
                    stored.pop("kind", None)
                    conn.execute("UPDATE attempts SET result = ? WHERE id = ?", (json.dumps(stored), row["id"]))

    def test_legacy_approve_followed_by_a_forced_re_review_stays_approve(self) -> None:
        # §106 复核后小修 P2-01：通过后发起方 retry --force 重新复核（下一次是 review），第二次复核保活把 approve 事件裁掉，
        # retry 已清掉任务 verdict；旧行没有 kind，按随后那次的角色推断为通过，不再当成要求修改
        task_id = self.send("--review-by", "claude@review")
        self.deliver_work(task_id)
        self.report(task_id, "--result", "--note", "实现")
        self.deliver_work(task_id)
        self.report(task_id, "--approve", "--note", "通过了", who=REVIEW)
        self.caller = as_agent(LEAD)
        code, _out, err = self.run_cli("retry", task_id, "--force", "-m", "再独立复核一次")
        self.assertIn(code, (cli.EXIT_OK, cli.EXIT_UNAVAILABLE), err)
        self.deliver_work(task_id)
        for index in range(256):
            self.report(task_id, "--progress", "--note", f"复核中 {index}", who=REVIEW)
        self.as_legacy_rows(task_id)
        with Store.open(self.state) as store:
            task = store.get_task(task_id)
            assert task is not None
            roles = [item.role.value for item in store.attempts(task_id) if item.role.value != "notice"]
            self.assertEqual((roles, task.verdict, store.latest_event(task_id, ("approve",))),
                             (["handoff", "review", "review"], None, None))
        rows, document = self.result(task_id)
        self.assertEqual((document["attempt"], document["kind"], document["note"]), (2, "approve", "通过了"))
        self.assertIn("最新结果：#2 复核通过", rows[0])

    def test_legacy_changes_followed_by_rework_stays_changes(self) -> None:
        # 对照：要求修改后 retry 交回实现方返工（下一次是 handoff），旧行推断为要求修改
        task_id = self.send("--review-by", "claude@review")
        self.deliver_work(task_id)
        self.report(task_id, "--result", "--note", "实现")
        self.deliver_work(task_id)
        self.report(task_id, "--changes", "--note", "要改", who=REVIEW)
        self.caller = as_agent(LEAD)
        code, _out, err = self.run_cli("retry", task_id, "-m", "按意见改")
        self.assertIn(code, (cli.EXIT_OK, cli.EXIT_UNAVAILABLE), err)
        self.deliver_work(task_id)
        for index in range(256):
            self.report(task_id, "--progress", "--note", f"返工中 {index}")
        self.as_legacy_rows(task_id)
        with Store.open(self.state) as store:
            task = store.get_task(task_id)
            assert task is not None
            roles = [item.role.value for item in store.attempts(task_id) if item.role.value != "notice"]
            self.assertEqual((roles, task.verdict, store.latest_event(task_id, ("changes",))),
                             (["handoff", "review", "handoff"], None, None))
        rows, document = self.result(task_id)
        self.assertEqual((document["attempt"], document["kind"], document["note"]), (2, "changes", "要改"))
        self.assertIn("最新结果：#2 复核要求修改", rows[0])

    def test_legacy_review_that_cannot_be_decided_says_unknown(self) -> None:
        # 判定不了（没有结论事件、任务 verdict 已空、后面也没有工作尝试）的旧行不猜：kind 写 review、文字写「复核（结论未知）」
        task_id = self.send("--review-by", "claude@review")
        self.deliver_work(task_id)
        self.report(task_id, "--result", "--note", "实现")
        self.deliver_work(task_id)
        self.report(task_id, "--approve", "--note", "看过了", who=REVIEW)
        self.as_legacy_rows(task_id)
        with Store.open(self.state) as store, store.transaction() as conn:
            conn.execute("DELETE FROM events WHERE task_id = ?", (task_id,))
            conn.execute("UPDATE tasks SET verdict = NULL WHERE id = ?", (task_id,))
        rows, document = self.result(task_id)
        self.assertEqual((document["attempt"], document["kind"], document["note"]), (2, "review", "看过了"))
        self.assertIn("最新结果：#2 复核（结论未知）", rows[0])

    def test_body_and_result_are_mutually_exclusive(self) -> None:
        task_id = self.send()
        with self.assertRaises(SystemExit) as parsed:
            self.run_cli("status", task_id, "--result", "--body")
        self.assertEqual(parsed.exception.code, 2)


class FederatedResultTests(FedCliCase):
    """跨设备任务：发起设备 vm（A）、执行设备 win（B）。"""

    def pump_with_blobs(self, src: str, dst: str) -> None:
        """同 FedCliCase.pump，但先按 relay 的顺序登记附件 manifest（begin_receiving），落地与否由用例决定。"""
        with self.store(src) as source, self.store(dst) as target:
            for item in source.outbox():
                envelope = json.loads(item["envelope_json"])
                if envelope["targetDeviceId"] != self.ids[dst]:
                    continue
                mirror.begin_receiving(target, envelope, source_device=self.ids[src],
                                       payload_hash=item["payload_hash"], now=now_ms())
                mirror.receive(target, self.ident(dst), envelope, source_device=self.ids[src],
                               payload_hash=item["payload_hash"], now=now_ms())
                source.set_outbox_state(item["msg_id"], state="received")

    def result(self, device: str, task_id: str) -> tuple[list[str], dict[str, object]]:
        caller = as_agent(ORIGIN) if device == "vm" else as_agent(WORKER)
        code, out, err = self.run_on(device, "status", task_id, "--result", caller=caller)
        self.assertEqual(code, cli.EXIT_OK, err)
        code, raw, err = self.run_on(device, "status", task_id, "--result", "--json", caller=caller)
        self.assertEqual(code, cli.EXIT_OK, err)
        return out.splitlines(), json.loads(raw)

    def reported(self) -> tuple[str, Path]:
        task_id = self.delivered_task()
        attachment = self.root / "结果.txt"
        attachment.write_text("result\n", encoding="utf-8")
        code, _, err = self.run_on("win", "report", task_id, "--origin-device", "vm", "--result", "--note",
                                   "跨设备结论", "--file", str(attachment), caller=as_agent(WORKER))
        self.assertEqual(code, 0, err)
        return task_id, attachment

    def test_nothing_before_the_report_on_both_devices(self) -> None:
        task_id = self.delivered_task()
        for device in ("vm", "win"):
            with self.subTest(device=device):
                rows, document = self.result(device, task_id)
                self.assertEqual(rows, [f"跨设备任务 {task_id[:8]}  请处理 X 还没有结果"])
                self.assertEqual(document["attempt"], None)

    def test_authority_shows_only_adopted_reports_and_the_landed_path(self) -> None:
        task_id, attachment = self.reported()
        rows, document = self.result("vm", task_id)  # 报告还没到 A：发起设备不认未采纳的
        self.assertEqual(document["kind"], None)
        self.pump_with_blobs("win", "vm")
        rows, document = self.result("vm", task_id)
        self.assertEqual(set(document), EMPTY_KEYS)
        self.assertEqual((document["attempt"], document["kind"], document["note"]), (1, "result", "跨设备结论"))
        [entry] = document["files"]  # type: ignore[misc]
        self.assertEqual((entry["name"], entry["path"], entry["size"]), ("结果.txt", None, 7))  # type: ignore[index]
        self.assertEqual(len(entry["sha256"]), 64)  # type: ignore[index]
        self.assertIn("最新结果：#1 已完成（", rows[0])
        self.assertEqual(rows[1], "说明：跨设备结论")
        self.assertEqual(rows[2], f"文件：结果.txt（sha256 {entry['sha256'][:12]}，未落地）")  # type: ignore[index]
        # relay 落地后给本机路径
        with self.store("vm") as store:
            [row] = [item for item in store.connection.execute(
                "SELECT msg_id, ref_index FROM fed_attachments WHERE report_operation_id IS NOT NULL").fetchall()]
            store.update_attachment(row[0], int(row[1]), state="ready", location="delivery",
                                    local_relpath="t/结果.txt")
            base = Path(fed_paths_delivery(self, store))
        rows, document = self.result("vm", task_id)
        self.assertEqual(document["files"][0]["path"], str(base / "t/结果.txt"))  # type: ignore[index]
        self.assertTrue(rows[2].startswith(f"文件：{base / 't/结果.txt'}（sha256 "), rows[2])

    def test_authority_ignores_a_late_report_it_superseded(self) -> None:
        # 乱序到达：较晚的 progress #2 先被采纳，较早的 blocked #1 后到被判 superseded；发起设备只认已采纳的，不把它当结果
        task_id = self.delivered_task()
        for argv in (("--blocked", "--note", "缺权限"), ("--progress", "--note", "其实在做")):
            code, _, err = self.run_on("win", "report", task_id, "--origin-device", "vm", *argv, caller=as_agent(WORKER))
            self.assertEqual(code, 0, err)
        with self.store("win") as source, self.store("vm") as target:
            items = list(source.outbox())
            reports = [item for item in items if json.loads(item["envelope_json"])["kind"] == "report"]
            others = [item for item in items if item not in reports]
            for item in others + list(reversed(reports)):
                if json.loads(item["envelope_json"])["targetDeviceId"] != DEV_A:
                    continue
                mirror.receive(target, self.ident("vm"), json.loads(item["envelope_json"]), source_device=DEV_B,
                               payload_hash=item["payload_hash"], now=now_ms())
                source.set_outbox_state(item["msg_id"], state="received")
            decisions = sorted((row["report_no"], target.decision(DEV_B, row["operation_id"])["decision"])  # type: ignore[index]
                               for row in target.reports(DEV_A, task_id))
        self.assertEqual(decisions, [(1, "superseded"), (2, "accepted")])
        self.assertEqual(self.result("vm", task_id)[1]["kind"], None)

    def test_mirror_sees_its_own_report_with_names_only(self) -> None:
        task_id, _attachment = self.reported()
        rows, document = self.result("win", task_id)  # 还没裁决也算本设备交出的汇报
        self.assertEqual((document["kind"], document["note"]), ("result", "跨设备结论"))
        [entry] = document["files"]  # type: ignore[misc]
        self.assertIsNone(entry["path"])  # type: ignore[index]
        self.assertEqual(rows[2], f"文件：结果.txt（sha256 {entry['sha256'][:12]}）")  # type: ignore[index]
        self.assertIsInstance(document["reportedAt"], float)
        # 已知被拒的不算
        with self.store("win") as store:
            [row] = store.reports(DEV_A, task_id)
            store.add_decision(reporter_device=row["reporter_device"], report_operation_id=row["operation_id"],
                               authority_revision=1, decision="rejected", reason="stale_attempt")
        self.assertEqual(self.result("win", task_id)[1]["kind"], None)

    def test_authority_local_reviewer_gives_its_original_path(self) -> None:
        task_id = self.local_review_requested()
        attachment = self.root / "复核.txt"
        attachment.write_text("ok\n", encoding="utf-8")
        code, _, err = self.run_on("vm", "report", task_id, "--approve", "--note", "通过", "--file", str(attachment),
                                   caller=as_agent(LOCAL_REVIEW))
        self.assertEqual(code, 0, err)
        rows, document = self.result("vm", task_id)
        self.assertEqual((document["attempt"], document["kind"], document["note"]), (2, "approve", "通过"))
        [entry] = document["files"]  # type: ignore[misc]
        self.assertEqual(Path(entry["path"]), attachment.resolve())  # type: ignore[index]
        self.assertIn("最新结果：#2 复核通过", rows[0])

    def test_authority_local_reference_file_keeps_its_original_path(self) -> None:
        # §106 审计 A5：发起设备本机复核方交的超限文件只记引用（没有 sha256），仍给汇报方可读的原始路径
        task_id = self.local_review_requested()
        big = self.root / "大文件.bin"
        big.write_bytes(b"x" * (8 * 1024 * 1024 + 1))
        code, _, err = self.run_on("vm", "report", task_id, "--approve", "--note", "通过", "--file", str(big),
                                   caller=as_agent(LOCAL_REVIEW))
        self.assertEqual(code, 0, err)
        rows, document = self.result("vm", task_id)
        [entry] = document["files"]  # type: ignore[misc]
        self.assertIsNotNone(entry["path"], entry)  # type: ignore[index]
        self.assertEqual(Path(entry["path"]), big.resolve())  # type: ignore[index]
        self.assertEqual((entry["sha256"], entry["size"]), (None, 8 * 1024 * 1024 + 1))  # type: ignore[index]
        self.assertEqual(rows[2], f"文件：{big.resolve()}（只有引用，未计算 sha256）")

    def test_expired_report_says_so(self) -> None:
        task_id, _attachment = self.reported()
        self.pump_with_blobs("win", "vm")
        with self.store("vm") as store:
            [row] = store.reports(DEV_A, task_id)
            with store.transaction() as conn:  # 保留期清理留下的形状（retention._compact_task）
                conn.execute("UPDATE fed_reports SET report_json=? WHERE operation_id=?",
                             (json.dumps({"kind": "result", "reportNo": 1, "contentExpired": True}),
                              row["operation_id"]))
        rows, document = self.result("vm", task_id)
        self.assertEqual(rows[1:], ["结论已过保留期"])
        self.assertEqual((document["kind"], document["note"], document["files"], document.get("contentExpired")),
                         ("result", None, [], True))


def fed_paths_delivery(case: FedCliCase, store: object) -> str:
    """发起设备的交付根（与 commands._attempt_rows 同一算法）。"""
    return str(RelayPaths(case.states["vm"]).delivery_base(store.ledger_instance_id()))  # type: ignore[attr-defined]

if __name__ == "__main__":
    unittest.main()
