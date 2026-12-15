"""Tests for --acp (Agent Client Protocol over stdin/stdout)."""

import io
import json
import os
import sys
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

from helpers import load_agent_sandbox, quiet


class AcpCommandTests(unittest.TestCase):
    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.mod = load_agent_sandbox(tmp / "config", tmp / "data")
        self.plugin = self.mod.PLUGINS["opencode"]

    def test_opencode_uses_absolute_acp_command(self):
        cmd = self.mod._acp_command(self.plugin, [])
        self.assertEqual(cmd, ["/home/developer/.opencode/bin/opencode", "acp"])
        self.assertTrue(cmd[0].startswith("/"))

    def test_rejects_extra_arguments(self):
        with self.assertRaises(ValueError):
            self.mod._acp_command(self.plugin, ["--login"])

    def test_rejects_plugin_without_acp(self):
        plugin = SimpleNamespace(name="dummy", acp_cmd=None)
        with self.assertRaises(ValueError):
            self.mod._acp_command(plugin, [])

    def test_aider_and_claude_do_not_declare_acp(self):
        for name in ("aider", "claude"):
            self.assertIsNone(self.mod.PLUGINS[name].acp_cmd)


class AcpTrustTests(unittest.TestCase):
    """ACP owns stdin, so trust prompts must never be shown."""

    def test_new_privileged_items_denied_without_prompt(self):
        tmp = Path(tempfile.mkdtemp())
        mod = load_agent_sandbox(tmp / "config", tmp / "data")
        ws = tmp / "ws"
        ws.mkdir()
        (ws / ".agent-sandbox.json").write_text(json.dumps({"ssh_auth_sock": True}))
        with (
            mock.patch("builtins.input", side_effect=AssertionError("must not prompt")),
            mock.patch.object(sys.stdin, "isatty", return_value=True),
            quiet(tty=True),
        ):
            cfg = mod.load_sidecar_config(ws, "opencode", interactive=False)
        self.assertFalse(cfg["ssh_auth_sock"])


class AcpMainTests(unittest.TestCase):
    """Drive main() with a fake podman to inspect the generated command."""

    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.mod = load_agent_sandbox(self.tmp / "config", self.tmp / "data")
        self.ws = self.tmp / "ws"
        self.ws.mkdir()
        self.calls = []

        def fake_run(cmd, *args, **kwargs):
            self.calls.append(cmd)
            if cmd[:2] == ["podman", "--version"]:
                return SimpleNamespace(returncode=0, stdout="podman version 5.0.0\n")
            if cmd[:2] == ["podman", "images"]:
                return SimpleNamespace(returncode=0, stdout=b"sha256:deadbeef\n")
            return SimpleNamespace(returncode=7, stdout=b"")

        self.fake_run = fake_run

    def _main(self, *argv):
        out, err = io.StringIO(), io.StringIO()
        cwd = os.getcwd()
        os.chdir(self.ws)
        self.addCleanup(os.chdir, cwd)
        code = None
        with (
            mock.patch.object(self.mod.subprocess, "run", side_effect=self.fake_run),
            mock.patch.object(sys, "argv", ["opencode-sandbox", *argv]),
            mock.patch.object(sys, "stdout", out),
            redirect_stderr(err),
        ):
            try:
                self.mod.main()
            except SystemExit as e:
                code = e.code
            finally:
                # main() holds the workspace lock for the process lifetime.
                while self.mod._held_workspace_locks:
                    self.mod._held_workspace_locks.pop().close()
        return code, out.getvalue(), err.getvalue()

    def _run_cmd(self):
        runs = [c for c in self.calls if c[:2] == ["podman", "run"]]
        self.assertEqual(len(runs), 1)
        return runs[0]

    def test_acp_command_line(self):
        code, out, _ = self._main("--acp")
        cmd = self._run_cmd()
        self.assertIn("-i", cmd)
        self.assertIn("--init", cmd)
        self.assertNotIn("-it", cmd)
        self.assertNotIn("-t", cmd)
        self.assertEqual(cmd[-2:], ["/home/developer/.opencode/bin/opencode", "acp"])
        self.assertNotIn("--login", cmd)
        self.assertEqual(code, 7, "podman's exit status is propagated")
        self.assertEqual(out, "", "nothing but the agent may write to stdout")

    def test_normal_mode_unchanged(self):
        self._main()
        cmd = self._run_cmd()
        self.assertIn("-it", cmd)
        self.assertNotIn("--init", cmd)
        self.assertEqual(cmd[-4:], ["/bin/bash", "--login", "-c", "opencode"])

    def test_acp_refuses_microvm_flag(self):
        code, out, err = self._main("--acp", "--microvm")
        self.assertEqual(code, 1)
        self.assertIn("libkrun#818", err)
        self.assertEqual(out, "")
        self.assertFalse([c for c in self.calls if c[:2] == ["podman", "run"]])

    def test_acp_refuses_microvm_from_config(self):
        (self.ws / ".agent-sandbox.json").write_text(json.dumps({"microvm": True}))
        code, out, err = self._main("--acp")
        self.assertEqual(code, 1)
        self.assertIn("libkrun#818", err)
        self.assertEqual(out, "")
        self.assertFalse([c for c in self.calls if c[:2] == ["podman", "run"]])

    def test_acp_rejects_extra_arguments(self):
        code, _, err = self._main("--acp", "opencode", "run")
        self.assertEqual(code, 1)
        self.assertIn("does not accept extra command arguments", err)


if __name__ == "__main__":
    unittest.main()
