"""`ab guide` 的行为与内容守卫（DESIGN §108.9、§108.10）。

可移植：只看生成好的文本与解析器，随公开镜像走。「文本与 docs 一致」在 `test_guide_docs.py`，镜像里没有 docs。
"""

from __future__ import annotations

import argparse
from collections.abc import Iterator
from contextlib import redirect_stderr, redirect_stdout
from io import StringIO
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import Any
import unittest
from unittest.mock import patch

from agentstatus_bridge import cli, guide, naming
from agentstatus_bridge.federation import hub_cli

COMMANDS = ("ab", naming.DEFAULT_COMMAND)
# 不要求写进 guide 的内部命令；现在每个命令都写到了（`worker`、`hub stdio` 写明不用手动运行）。
# 要加条目，先说明为什么 agent 用不到，并交复核
EXEMPT: frozenset[tuple[str, ...]] = frozenset()
# 不要求写进 guide 的选项；目前只有 `-m` 的长写法。同样先说明理由再加
EXEMPT_OPTIONS = frozenset({"--message"})


def subcommands(parser: argparse.ArgumentParser) -> dict[str, argparse.ArgumentParser]:
    """解析器的下一级子命令。"""
    found: dict[str, argparse.ArgumentParser] = {}
    for action in parser._actions:  # noqa: SLF001 - argparse 没有公开的遍历接口
        if isinstance(action, argparse._SubParsersAction):  # noqa: SLF001
            found.update(action.choices)
    return found


def command_paths(parser: argparse.ArgumentParser, prefix: tuple[str, ...] = ()) -> Iterator[tuple[str, ...]]:
    """注册过的全部命令路径，例如 ("federation", "enable")。"""
    for name, child in subcommands(parser).items():
        yield (*prefix, name)
        yield from command_paths(child, (*prefix, name))


def root_parser() -> argparse.ArgumentParser:
    return cli.build_parser(include_alias=True)  # 带上只在 Windows 注册的 alias


def example_problem(line: str, command: str) -> str | None:
    """示例命令哪里不对；没问题时为 None。

    按解析器本身逐级往下走，不看 `prog`：它随命令名变化，拿来和 "ab" 比会在独立名下永远成立。
    `hub` 不在主解析器里，有自己的入口。"""
    words = line.split("#", 1)[0].split()
    if not words or words.pop(0) != command:
        return "不是这个命令名"
    parser = root_parser()
    if words and words[0] == "hub":
        words.pop(0)
        parser = hub_cli.build_parser()
    while subcommands(parser) and not (words and words[0] in parser._option_string_actions):  # noqa: SLF001
        if not words or words[0] not in subcommands(parser):
            return f"没有这个子命令：{words[0] if words else '（缺少）'}"
        parser = subcommands(parser)[words.pop(0)]
    known = parser._option_string_actions  # noqa: SLF001
    unknown = [option for option in re.findall(r"(?<![\w-])(?:--[a-z][a-z-]*|-[a-z](?![\w-]))", " ".join(words))
               if option not in known]
    return f"没有这个选项：{unknown[0]}" if unknown else None


def example_lines(text: str, command: str) -> Iterator[str]:
    """代码块里以命令名开头的行。"""
    fenced = False
    for line in text.splitlines():
        if line.startswith("```"):
            fenced = not fenced
        elif fenced and line.startswith(f"{command} "):
            yield line


def options(parser: argparse.ArgumentParser, prefix: tuple[str, ...]) -> Iterator[tuple[tuple[str, ...], tuple[str, ...]]]:
    """每条命令路径上的长选项；同一选项的几种写法放在一起。"""
    for action in parser._actions:  # noqa: SLF001
        spellings = tuple(name for name in action.option_strings if name.startswith("--") and name != "--help")
        if spellings:
            yield prefix, spellings
    for name, child in subcommands(parser).items():
        yield from options(child, (*prefix, name))


def blocks(text: str) -> Iterator[tuple[str, str]]:
    """把一份 guide 拆成语义块，给出（所在标题，块）：一行示例、一行表格、一个列表项、一段话各是一块。"""
    fenced, heading, block = False, "", list[str]()
    for line in text.splitlines():
        fence = line.startswith("```")
        fenced ^= fence
        starts = fence or fenced or not line.strip() or re.match(r"\s*(?:- |\d+\. |\||#|\*\*)", line) is not None
        if starts and block:
            yield heading, "\n".join(block)
            block = []
        if line.startswith("#") and not fenced:
            heading = line
        if line.strip() and not fence:
            block.append(line)
    if block:
        yield heading, "\n".join(block)


def described_options(text: str, command: str, paths: set[tuple[str, ...]]) -> set[tuple[tuple[str, ...], str]]:
    """这份文本里说明过的（命令路径，长选项）。

    选项算在同一块里、离它最近的前一组命令名下；块里在它之前没有命令时，算在标题写的命令名下。连着写的几个命令算一组
    （「`accept`、`retry` 都可加 `--json`」）。所以同一主题里别的命令恰好有同名选项，顶替不了。
    """
    names = "|".join(re.escape(" ".join(path)) for path in sorted(paths, key=lambda path: -len(" ".join(path))))
    token = re.compile(rf"(?<![A-Za-z0-9_./@-]){re.escape(command)}(?: (?P<full>{names})(?![A-Za-z0-9_-])|(?P<root>(?= --)))"
                       rf"|`(?P<bare>{names})(?![A-Za-z0-9_-])|(?<![A-Za-z0-9_-])(?P<option>--[a-z][a-z-]*)")
    found = set()
    for heading, block in blocks(text):
        owners = [match for match in token.finditer(heading) if not match["option"]]
        grouping = False
        for match in token.finditer(block):
            if match["option"]:
                found.update((tuple((owner["full"] or owner["bare"] or "").split()), match["option"]) for owner in owners)
            else:
                owners = [*owners, match] if grouping else [match]
            grouping = not match["option"]
    return found


def registered_paths() -> set[tuple[str, ...]]:
    """全部命令路径；`hub` 有自己的入口，它的顶层选项算在 ("hub",) 名下。"""
    return {*command_paths(root_parser()), ("hub",), *(("hub", *path) for path in command_paths(hub_cli.build_parser()))}


def undescribed_options(command: str) -> set[tuple[tuple[str, ...], tuple[str, ...]]]:
    """注册了、guide 却没有在它自己的命令名下说明的选项；同一选项的几种写法说明了一种就行。"""
    paths = registered_paths()
    found = {item for text in every_output(command).values() for item in described_options(text, command, paths)}
    return {(path, spellings) for path, spellings in (*options(root_parser(), ()), *options(hub_cli.build_parser(), ("hub",)))
            if not any((path, name) in found for name in spellings) and not EXEMPT_OPTIONS.intersection(spellings)}


def every_output(command: str) -> dict[str, str]:
    """`ab guide` 能打印的每一份文本。"""
    outputs = {
        "card": guide.card_text(command, windows=False),
        "card-windows": guide.card_text(command, windows=True),
        "list": guide.list_text(command),
    }
    for name in guide.topic_names():
        text = guide.topic_text(name, command)
        assert text is not None
        outputs[name] = text
    return outputs


class GuideCommandTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.state = Path(temporary.name) / "bridge"
        environment = patch.dict(os.environ, {"AB_STATE_DIR": str(self.state), naming.COMMAND_ENV: "ab"})
        environment.start()
        self.addCleanup(environment.stop)

    def run_cli(self, *argv: str) -> tuple[int, str, str]:
        out, err = StringIO(), StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = cli.main(list(argv))
        return code, out.getvalue(), err.getvalue()

    @staticmethod
    def on(platform: str) -> Any:
        """不论在哪个系统上跑，都按指定平台分派。"""
        return patch.object(cli, "get_platform", return_value=SimpleNamespace(name=platform))

    def test_card_topic_and_list_have_no_side_effects(self) -> None:
        def forbidden(*_args: object, **_kwargs: object) -> None:
            raise AssertionError("guide 不能碰发现、账本、摘要或 worker")

        with patch.object(cli, "discover", side_effect=forbidden), patch.object(cli, "_open_store", side_effect=forbidden), \
                patch.object(cli, "_refresh_summary", side_effect=forbidden), \
                patch.object(cli, "ensure_worker", side_effect=forbidden):
            for platform in ("linux", "windows"):
                for argv, expected in ((("guide",), guide.card_text("ab", windows=platform == "windows")),
                                       (("guide", "send"), guide.topic_text("send", "ab")),
                                       (("guide", "--list"), guide.list_text("ab"))):
                    with self.subTest(platform=platform, argv=argv), self.on(platform):
                        self.assertEqual(self.run_cli(*argv), (0, expected, ""))
        self.assertFalse(self.state.exists())

    def test_unknown_topic_lists_the_real_ones(self) -> None:
        code, out, err = self.run_cli("guide", "sending")
        self.assertEqual((code, out), (cli.EXIT_TARGET, ""))
        for name in guide.topic_names():
            self.assertIn(name, err)

    def test_only_the_windows_card_carries_the_platform_summary_and_unknown_platforms_still_work(self) -> None:
        cards = {}
        for platform in ("linux", "windows"):
            with self.on(platform):
                cards[platform] = self.run_cli("guide")[1]
        self.assertIn("## Windows 上的坑", cards["windows"])
        self.assertNotIn("## Windows 上的坑", cards["linux"])
        self.assertTrue(cards["windows"].startswith(cards["linux"]))
        with patch.object(cli, "get_platform", side_effect=ValueError("platform_unsupported")):
            self.assertEqual(self.run_cli("guide"), (0, cards["linux"], ""))

    def test_top_level_help_points_to_the_guide_and_to_takeover(self) -> None:
        text = root_parser().format_help()
        for phrase in ("ab guide（速查卡）", "ab guide --list", "ab guide <主题>", "ab tasks --orphaned、ab todo"):
            with self.subTest(phrase=phrase):
                self.assertIn(phrase, text)
        self.assertNotIn("--full", text)

    def test_review_device_help_allows_local_executor_with_remote_reviewer(self) -> None:
        text = re.sub(r"\s", "", subcommands(root_parser())["send"].format_help())
        self.assertIn("发起、执行、复核合计最多两台设备", text)
        self.assertNotIn("只能是本机或目标设备", text)


class GuideContentTests(unittest.TestCase):
    def test_every_output_stays_under_the_measured_limit(self) -> None:
        """速查卡（含 Windows 摘要）、每个主题与列表共用一个上限；超过就拆主题或压缩，不是调大上限。"""
        self.assertLessEqual(guide.MAX_OUTPUT_BYTES * 2, 30_000)  # Claude Code 的实测截断点，留一倍余量
        for command in COMMANDS:
            for name, text in every_output(command).items():
                with self.subTest(command=command, output=name):
                    self.assertLessEqual(len(text.encode("utf-8")), guide.MAX_OUTPUT_BYTES)

    def test_standalone_name_replaces_every_command_mention(self) -> None:
        for name, text in every_output(naming.DEFAULT_COMMAND).items():
            with self.subTest(output=name):
                self.assertNotIn(guide.PLACEHOLDER, text)
                self.assertEqual(re.findall(r"(?<![A-Za-z0-9_-])ab(?![A-Za-z0-9_-]).{0,20}", text), [])

    def test_every_registered_command_is_explained(self) -> None:
        """新增子命令而 guide 没跟上时变红：按完整命令路径找，不按子串。"""
        text = "\n".join(every_output("ab").values())
        paths = {*command_paths(root_parser()), *(("hub", *path) for path in command_paths(hub_cli.build_parser()))}
        self.assertIn(("alias", "set"), paths)
        self.assertIn(("hub", "init"), paths)
        missing = {path for path in paths
                   if re.search(rf"(?<![A-Za-z0-9_./@-])ab {' '.join(path)}(?![A-Za-z0-9_-])", text) is None}
        self.assertEqual(missing, set(EXEMPT))

    def test_every_registered_option_is_explained(self) -> None:
        """选项要写在它自己的命令名下：同一主题里别的命令恰好有同名选项不算说明过。"""
        for command in COMMANDS:
            with self.subTest(command=command):
                self.assertEqual(undescribed_options(command), set())
        # 豁免的确实是现在还注册着的选项，不留过时的条目
        self.assertLessEqual(EXEMPT_OPTIONS, {name for _path, spellings in options(root_parser(), ()) for name in spellings})

    def test_an_option_of_another_command_in_the_same_topic_does_not_count(self) -> None:
        """给 `federation enable` 加一个没说明的 `--once`：同一主题的 `federation relay` 有同名选项，也要查出来。"""
        build = cli.build_parser

        def extended(**options_: Any) -> argparse.ArgumentParser:
            parser = build(**options_)
            subcommands(subcommands(parser)["federation"])["enable"].add_argument("--once", action="store_true")
            return parser

        with patch.object(cli, "build_parser", extended):
            for command in COMMANDS:
                with self.subTest(command=command):
                    self.assertEqual(undescribed_options(command), {(("federation", "enable"), ("--once",))})

    def test_options_belong_to_the_nearest_command_before_them(self) -> None:
        text = """## 等待：`ab wait`

- `--until`：到哪一步为止。`ab status` 的 `--body` 是另一回事
- `accept`、`retry` 都可加 `--json`；`ab send --fyi` 单向

| `ab federation enable --name …` | 首次启用；接着用 `--hub-port` |
| `ab federation relay [--once]` | 只跑一轮 |

```sh
ab send --to x
ab --version
```
"""
        paths = {("wait",), ("status",), ("accept",), ("retry",), ("send",), ("federation",), ("federation", "enable"), ("federation", "relay")}
        self.assertEqual(described_options(text, "ab", paths), {
            (("wait",), "--until"), (("status",), "--body"), (("accept",), "--json"), (("retry",), "--json"), (("send",), "--fyi"),
            (("federation", "enable"), "--name"), (("federation", "enable"), "--hub-port"), (("federation", "relay"), "--once"),
            (("send",), "--to"), ((), "--version")})

    def test_control_topic_only_promises_a_wake_up_where_there_is_one(self) -> None:
        """单看 `guide control` 也不能以为什么任务都会叫醒：没有推送的要自己查，告知没有结果可等。"""
        for command in COMMANDS:
            with self.subTest(command=command):
                text = guide.topic_text("control", command)
                assert text is not None
                [block] = [block for _heading, block in blocks(text) if "叫醒" in block]
                pushed, silent, one_way = block.split("；")[-3:]
                self.assertIn("没加 `--no-notify` 的普通任务，回执会作为新消息叫醒你", pushed)
                for word in ("加了 `--no-notify`", "终端", "Grok", "没有推送", f"`{command} status <ID>`"):
                    self.assertIn(word, silent)
                for word in (f"`{command} send --fyi`", "单向", "没有结果可等"):
                    self.assertIn(word, one_way)

    def test_example_commands_use_registered_subcommands_and_options(self) -> None:
        for command in COMMANDS:
            checked = 0
            for name, text in every_output(command).items():
                for line in example_lines(text, command):
                    with self.subTest(command=command, output=name, line=line):
                        self.assertIsNone(example_problem(line, command))
                        checked += 1
            self.assertGreater(checked, 60)

    def test_example_check_rejects_mistakes_under_both_names(self) -> None:
        wrong = ("peerz", "peers --nope", "send --to demo -z", "federation", "federation enabel", "federation enable --nope",
                 "hub", "hub inti", "hub add-device --nope", "--nope")
        right = ("peers", "federation status --json", "hub init", "hub status --json", "--version")
        for command in COMMANDS:
            for words in wrong:
                with self.subTest(command=command, words=words):
                    self.assertIsNotNone(example_problem(f"{command} {words}", command))
            for words in right:
                with self.subTest(command=command, words=words):
                    self.assertIsNone(example_problem(f"{command} {words}  # 说明", command))

    def test_examples_use_only_made_up_sessions_and_ids(self) -> None:
        """guide 随公开版本发布：示例里的会话名、会话与任务 ID 都得是虚构的。加新例子时沿用这几个。"""
        names = {"demo", "impl", "work", "示例会话", "示例"}
        ids = {"1234abcd"}
        for name, text in every_output("ab").items():
            with self.subTest(output=name):
                found = set(re.findall(r"(?:codex|claude|grok)@(?!id:)([A-Za-z0-9_\u4e00-\u9fff-]+)", text))
                self.assertLessEqual(found, names)
                hexadecimal = set(re.findall(r"(?<![0-9A-Za-z])(?=[0-9a-f]*[0-9])[0-9a-f]{8,}(?![0-9A-Za-z])", text))
                self.assertLessEqual(hexadecimal, ids)
                self.assertEqual(re.findall(r"(?<![A-Za-z])W3(?![A-Za-z0-9])", text), [])

    def test_only_describes_ab_itself(self) -> None:
        """§108.9 第 2、11 条：不写授权声明、设计出处与仓库内引用；VM 专有路径一律禁，通用的 `~/` 只放行状态根。"""
        banned = ("DESIGN", "§", "AS-20", "G-9", "主仓", "已授权", "docs/", "/home/", "/mnt/", "/var/", ".rec", "sshd",
                  "--full", "只是数据")
        for name, text in every_output("ab").items():
            with self.subTest(output=name):
                self.assertEqual([word for word in banned if word in text], [])
                self.assertIsNone(re.search(r"(?<![A-Za-z_])owner(?![A-Za-z_])", text))
                self.assertIsNone(re.search(r"\]\((?!https?://)", text))
                self.assertLessEqual(set(re.findall(r"~/[^\s`）]*", text)),
                                     {"~/.local/state/agentstatus/bridge/", "~/.local/state/agent-bridge/"})

    def test_topic_cross_references_exist(self) -> None:
        names = set(guide.topic_names())
        for name, text in every_output("ab").items():
            with self.subTest(output=name):
                self.assertLessEqual(set(re.findall(r"ab guide ([a-z][a-z-]*)", text)), names)


if __name__ == "__main__":
    unittest.main()
