"""会话接管 `ab adopt`（DESIGN §105）：原会话换了 ID 或已退出时，由当前会话接手发起方或执行方——纯判定。

这里只回答三件事，不做发现、不读写账本、不打印：
- 原会话在不在：与 worker 判 target_gone、status「未发现对方会话」同一标准（select_generation），并且该 provider
  本轮发现必须看全；看不全或发现为空时按「在」处理，要 `--force` 才能接；
- 一项任务里哪些角色结构上可接、该接哪一个（拒绝码与退出码的取舍见 choose）；
- `ab todo`「可接手」与 `ab tasks --orphaned` 的资格。

同进程换 ID 只提示、不自动转移（§105.1）：同一进程换了 ID 也可能是同进程 /resume 到一个无关的旧会话。
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass

from .closure import delivered_endpoint
from .dispatch import select_generation
from .model import (
    MAY_HAVE_ARRIVED,
    Attempt,
    Endpoint,
    EndpointRef,
    Provider,
    Role,
    Task,
    Verdict,
    Work,
    effective_target,
    work_attempts,
)
from .todo import TodoItem

ORIGIN = "origin"
EXECUTOR = "executor"
ROLES = (ORIGIN, EXECUTOR)
# 接手执行方要求工作还开着：与 todo「待你汇报」、ab note 同口径；已交结果、受阻、失败的尝试没有可接的活
_OPEN_WORK = frozenset({Work.AWAITING_ACK, Work.ACKNOWLEDGED, Work.IN_PROGRESS})

# 判某个原会话还在不在：调用方按本轮发现构造（见 session_present）
Presence = Callable[[EndpointRef], bool]


class AdoptError(Exception):
    """接手被拒，带固定原因码；退出码由 CLI 映射（adopt_role_ambiguous 为 2，其余为 3）。"""

    def __init__(self, code: str) -> None:
        super().__init__(code)
        self.code = code


# 原会话此刻的在线状态（§105.11 F3）：live 确实发现到它；unsure 本轮发现为空或该 provider 没看全，无法确认已退出；
# absent 发现看全了也没有它。拒绝说明要区分前两种，判定只看是不是 absent
LIVE = "live"
UNSURE = "unsure"
ABSENT = "absent"


def presence_state(ref: EndpointRef, endpoints: list[Endpoint], *, complete: Callable[[Provider], bool]) -> str:
    """原会话此刻的在线状态：发现到它的任一进程代际（含代际歧义）为 live。

    找不到时只有该 provider 本轮发现看全了才算 absent；发现为空（发现失败）或看不全为 unsure——认不出的
    Codex 根会话（native_id 为 `-`）可能就是它（§105.3、§45.32 同一标准）。
    """
    if not endpoints:
        return UNSURE
    live, problem = select_generation(ref, endpoints)
    if live is not None or problem is not None:
        return LIVE
    return ABSENT if complete(ref.provider) else UNSURE


def session_present(ref: EndpointRef, endpoints: list[Endpoint], *, complete: Callable[[Provider], bool]) -> bool:
    """原会话此刻是否仍在（含无法确认已退出）：接手、todo「可接手」与 --orphaned 的判定都用它。"""
    return presence_state(ref, endpoints, complete=complete) != ABSENT


def adoptable_work(task: Task, attempts: list[Attempt]) -> Attempt | None:
    """可接手执行方的那次工作尝试：任务未结束；当前工作尝试是交接（复核方不接，§105.2）、可能已到对方、工作仍开着。

    确定未送达的尝试没有执行方可接（发起方 retry 即可）；已交结果、受阻、失败的尝试也不接，免得执行方交完结果退出后、
    发起方 /clear 时两种角色都成立而要求写 --as。
    """
    if task.finished:
        return None
    working = work_attempts(attempts)
    current = working[-1] if working else None
    if (current is None or current.role is not Role.HANDOFF or current.delivery not in MAY_HAVE_ARRIVED
            or current.work not in _OPEN_WORK):
        return None
    return current


def why_not(task: Task, attempts: list[Attempt], role: str) -> tuple[str, Attempt | None]:
    """某个角色结构上不可接时，具体是哪一条不满足：(闭集码, 相关的工作尝试)，说明文字见 labels.adopt_nothing_text。

    只在 choose 报 adopt_nothing 之后调用：那时角色要么条件不满足，要么调用方自己就是它（*_is_me）。
    条件与 candidates、adoptable_work 逐条对应，顺序即排查顺序。
    """
    if role == ORIGIN:
        return ("no_origin" if task.origin is None else "origin_is_me"), None
    working = work_attempts(attempts)
    current = working[-1] if working else None
    if current is None:
        return "no_work", None
    if current.role is not Role.HANDOFF:
        # 复核按当前状态分三态（§105.11 第二轮 R2）：已要求修改时 retry 是交实现方返工；已送达、未交结论时
        # 发起方可确认风险后 --force 改派复核；其余（还没送到、受阻、已通过等）只说现状
        if current.role is Role.REVIEW and task.verdict is Verdict.CHANGES:
            return "review_changes", current
        if current.role is Role.REVIEW and current.delivery in MAY_HAVE_ARRIVED and current.work in _OPEN_WORK:
            return "review_open", current
        return "not_handoff", current
    if current.delivery not in MAY_HAVE_ARRIVED:
        return "not_delivered", current
    if current.work not in _OPEN_WORK:
        return "work_closed", current
    return "executor_is_me", current


@dataclass(frozen=True)
class Candidate:
    """一种结构上可接的角色：原会话（有效发起方或有效执行方）、它此刻在不在、执行方对应的工作尝试。"""

    role: str
    original: EndpointRef
    present: bool
    attempt: Attempt | None = None


def candidates(task: Task, attempts: list[Attempt], me: EndpointRef, *, present: Presence) -> list[Candidate]:
    """调用方 me 结构上能接的角色（先发起方后执行方），不看 --force。

    - 发起方：任务有发起会话（用户本人发起的没有可接的发起方），且 me 不是它；
    - 执行方：adoptable_work 成立，且 me 不是它此刻的有效接收方（被接手过就按接手方算，可以再接一次）。
    """
    if task.finished:
        return []
    found: list[Candidate] = []
    if task.origin is not None and not task.origin.same_session(me):
        found.append(Candidate(ORIGIN, task.origin, present(task.origin)))
    work = adoptable_work(task, attempts)
    if work is not None:
        receiver = effective_target(work)
        if not receiver.same_session(me):
            found.append(Candidate(EXECUTOR, receiver, present(receiver), work))
    return found


def choose(found: list[Candidate], *, wanted: str | None, force: bool) -> Candidate:
    """按 §105.3 选角色。

    - 写了 --as：该角色结构上不可接报 adopt_nothing；原会话仍在且没加 --force 报 adopt_original_present；
    - 没写 --as：原会话已不在（或加了 --force）的角色恰好一个就接它，两个报 adopt_role_ambiguous；
      一个都没有时，有结构上可接、只是原会话仍在的报 adopt_original_present，否则 adopt_nothing。
    """
    if wanted is not None:
        match = next((item for item in found if item.role == wanted), None)
        if match is None:
            raise AdoptError("adopt_nothing")
        if match.present and not force:
            raise AdoptError("adopt_original_present")
        return match
    available = [item for item in found if force or not item.present]
    if len(available) > 1:
        raise AdoptError("adopt_role_ambiguous")
    if available:
        return available[0]
    raise AdoptError("adopt_original_present" if found else "adopt_nothing")


def _same_process(me: EndpointRef, *others: EndpointRef) -> bool:
    """me 是否就是这些引用之一所在的进程代际（同 provider、同 pid 与 start）。"""
    return any(me.provider is other.provider and (me.pid, me.start_ticks) == (other.pid, other.start_ticks)
               for other in others)


def todo_item(task: Task, attempts: list[Attempt], me: EndpointRef, *, present: Presence, command: str,
              scope: str = "local", command_ref: str | None = None,
              roles: tuple[str, ...] = ROLES, me_source: str = "process") -> TodoItem | None:
    """`ab todo`「可接手」（§105.4）：me 所在进程以前承载过这项任务的发起方或执行方，ID 不同，而原会话已不在。

    情形包括 /clear、/branch、/new；同进程 /resume 到无关会话时也会出现，只是提示，接不接由 agent 决定。
    执行方按有效接收方与实际收到消息的那一代比对。每个命中的角色一条带 `--as` 的完整命令：两种角色都可接时
    不带 --as 会撞 adopt_role_ambiguous。command_ref 同 todo.local_items（联邦权威任务带 --origin-device）；
    roles 限定提示哪些角色（联邦任务：权威端两种角色都判，远端执行方的原会话是显示引用、对不上本进程，不会命中；
    镜像只传 executor，§106.4）。
    me_source 是调用方端点的 generation_source：为 daemon 时 (pid, start) 是 daemon 的，同 daemon 下无关的会话也对得上，
    不做同进程判定、不给提示，只留显式 adopt 与 --orphaned（§105.11 F4）。
    """
    if me_source == "daemon":
        return None
    hits: list[Candidate] = []
    for item in candidates(task, attempts, me, present=present):
        if item.present or item.role not in roles:
            continue
        others = (item.original,) if item.attempt is None else (item.original, delivered_endpoint(item.attempt))
        if _same_process(me, *others):
            hits.append(item)
    if not hits:
        return None
    ref = command_ref or task.id
    seq = next((item.attempt.seq for item in hits if item.attempt is not None), None)
    return TodoItem("adopt", scope, task.id, task.title, seq,
                    tuple(f"{command} adopt {ref} --as {item.role}" for item in hits))


def orphaned(task: Task, attempts: list[Attempt], *, present: Presence) -> bool:
    """`ab tasks --orphaned`（§105.3）：未结束的任务里，发起会话或可接手的当前执行方会话已不在。

    执行方一侧与接手同口径（adoptable_work）：已交结果后退出的执行方不算孤儿，那是正常收尾。
    """
    if task.finished or task.is_fyi:
        return False
    if task.origin is not None and not present(task.origin):
        return True
    work = adoptable_work(task, attempts)
    return work is not None and not present(effective_target(work))
