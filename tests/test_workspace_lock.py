"""Tests for the per-workspace single-instance lock."""

import os
import tempfile
import unittest
from pathlib import Path

from helpers import load_agent_sandbox


class WorkspaceLockTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.mod = load_agent_sandbox(self.tmp / "config", self.tmp / "data")
        self.ws_meta = self.tmp / "meta"
        self.ws_meta.mkdir()

    def test_second_acquire_fails(self):
        first = self.mod._acquire_workspace_lock(self.ws_meta)
        self.addCleanup(first.close)
        with self.assertRaises(self.mod.WorkspaceLockBusy):
            self.mod._acquire_workspace_lock(self.ws_meta)

    def test_release_allows_reacquire(self):
        first = self.mod._acquire_workspace_lock(self.ws_meta)
        first.close()
        second = self.mod._acquire_workspace_lock(self.ws_meta)
        second.close()

    def test_independent_workspaces_do_not_collide(self):
        other = self.tmp / "other-meta"
        other.mkdir()
        first = self.mod._acquire_workspace_lock(self.ws_meta)
        second = self.mod._acquire_workspace_lock(other)
        first.close()
        second.close()

    def test_lock_file_is_owner_only(self):
        handle = self.mod._acquire_workspace_lock(self.ws_meta)
        self.addCleanup(handle.close)
        lock_path = self.ws_meta / ".sandbox.lock"
        self.assertEqual(lock_path.stat().st_mode & 0o777, 0o600)

    def test_lock_records_pid_and_mode(self):
        handle = self.mod._acquire_workspace_lock(self.ws_meta, mode="acp")
        self.addCleanup(handle.close)
        content = (self.ws_meta / ".sandbox.lock").read_text()
        self.assertIn(f"pid={os.getpid()}", content)
        self.assertIn("mode=acp", content)

    def test_busy_error_reports_holder(self):
        first = self.mod._acquire_workspace_lock(self.ws_meta, mode="interactive")
        self.addCleanup(first.close)
        try:
            self.mod._acquire_workspace_lock(self.ws_meta)
        except self.mod.WorkspaceLockBusy as e:
            self.assertIn(f"pid={os.getpid()}", str(e))
            self.assertIn("mode=interactive", str(e))
        else:
            self.fail("expected WorkspaceLockBusy")


if __name__ == "__main__":
    unittest.main()
