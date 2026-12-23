#!/usr/bin/env python3
"""Lightweight Windows CI selection; never launches agents or enables providers.

Fake tests run on both OSes. Native tests explicitly SKIP on non-Windows, and
the private Store gate explicitly SKIPs elevated tokens instead of weakening ACL.
Federation (DESIGN 88): portable attachment freeze/land, the Windows delivery
model and protocol codec run here; tests needing POSIX permission bits, FIFOs,
symlinks or Linux link-based landing SKIP with a reason starting "POSIX-only:".
Task filters/follows (DESIGN 93, 94.3): pure and Fake-kernel Windows cases run;
the Linux-fixture and federation-store classes SKIP with the same "POSIX-only:" prefix.
ab note (DESIGN 95.5/95.6): pure footer/capacity/reminder cases run; Linux CLI and ledger
fixture classes SKIP with the same "POSIX-only:" prefix. Codex turn/steer: the classification
table and Fake-kernel Windows client run; the Linux UDS fake daemon class SKIPs likewise.
Claude titles (DESIGN 99): rule/chunk/locate/memo/count cases run; symlink, FIFO and Linux
open cases SKIP with the same "POSIX-only:" prefix (Fake-kernel title discovery is in _discovery).
DESIGN 104: the pure marker/defer-bound module runs; its ledger/CLI behaviour tests are Linux-fixture modules
outside this selection (nudges are Linux-only; Windows worker passes observe=None).
Message second line (DESIGN 104.2/104.9): the pure action_line/render cases run, since a VM->Windows
task is rendered by Windows as the delivering device.
"""
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
MODULES = ('test_bridge_windows', 'test_bridge_windows_streams',
           'test_bridge_windows_codex',
           'test_bridge_windows_discovery',
           'test_bridge_windows_callers',
           'test_bridge_windows_delivery',
           'test_bridge_windows_boundaries',
           'test_bridge_windows_storage',
           'test_bridge_windows_roots',
           'test_bridge_windows_roots_rework',
           'test_bridge_windows_process_role',
           'test_bridge_registration', 'test_bridge_labels', 'test_bridge_hints',
           'test_bridge_windows_native', 'test_bridge_local_display',
           'test_bridge_federation_codec', 'test_bridge_federation_attachments',
           'test_bridge_federation_windows', 'test_bridge_federation_packaging',
           'test_bridge_federation_transport_close',
           'test_bridge_task_filters', 'test_bridge_task_follows',
           'test_bridge_note', 'test_bridge_codex_steer', 'test_bridge_fyi',
           'test_bridge_worker_lock', 'test_bridge_claude_titles',
           'test_bridge_markers',
           'test_bridge_action_line_portable',
           'test_bridge_adopt', 'test_bridge_guide')
# Only these skips may appear; any other skip means a module silently did not qualify.
NATIVE_PREFIX = 'test_bridge_windows_native.'
POSIX_ONLY = "POSIX-only:"


def main() -> int:
    sys.path[:0] = [str(ROOT/'src'),str(ROOT/'tests')]
    # 守卫须在任何测试与 Win32 调用之前装上；tests/ 只在上一行运行时加入 sys.path，pyright 静态解析不到
    import bridge_platform_guard  # pyright: ignore[reportMissingImports]
    suite = unittest.defaultTestLoader.loadTestsFromNames(MODULES)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    # Unexpected module-wide skips or empty selection cannot qualify Fake tests.
    expected_skips = all(unittest.TestCase.id(t).startswith(NATIVE_PREFIX) or reason.startswith(POSIX_ONLY)
                         for t,reason in result.skipped)
    return 0 if result.wasSuccessful() and result.testsRun >= 50 and expected_skips else 1


if __name__=='__main__':
    raise SystemExit(main())
