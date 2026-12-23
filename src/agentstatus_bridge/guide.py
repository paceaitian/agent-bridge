"""`ab guide` 的输出（DESIGN §108.9、§108.10）：文本在生成的 `guide_text`，这里只拼接并换上命令名。

纯函数，不碰平台、账本与发现；查询帮助不能有副作用。
"""

from __future__ import annotations

from typing import Final

from .guide_text import CARD, TOPICS, WINDOWS_CARD

PLACEHOLDER: Final[str] = "{ab}"
# 单次输出（速查卡含 Windows 摘要、每个主题、主题列表）的字节上限。2026-12-22 在真实会话里实测：Claude Code 2.1.354 的
# 工具输出超过 30,000 字节只给约 2 KB 预览，Codex 0.179.0 超过约 40,000 字节截掉中段。取较小值的一半，一次连看两段也完整
MAX_OUTPUT_BYTES: Final[int] = 15_000


def _named(text: str, command: str) -> str:
    return text.replace(PLACEHOLDER, command)


def topic_names() -> tuple[str, ...]:
    """全部主题，按主题表的顺序。"""
    return tuple(name for name, _, _ in TOPICS)


def card_text(command: str, *, windows: bool) -> str:
    """速查卡；Windows 上末尾附平台摘要。"""
    return _named(f"{CARD}\n{WINDOWS_CARD}" if windows else CARD, command)


def topic_text(name: str, command: str) -> str | None:
    """一个主题的完整输出；没有这个主题时为 None。"""
    for key, summary, text in TOPICS:
        if key == name:
            return _named(f"# {PLACEHOLDER} guide {key}：{summary}\n\n{text}\n其他主题：`{PLACEHOLDER} guide --list`\n", command)
    return None


def list_text(command: str) -> str:
    """主题列表，每行一个可照抄的命令。"""
    width = max(len(name) for name in topic_names())
    rows = [f"{PLACEHOLDER} guide {name:<{width}}  {summary}\n" for name, summary, _ in TOPICS]
    return _named(f"{PLACEHOLDER} guide{' ' * (width + 3)}速查卡\n{''.join(rows)}", command)
