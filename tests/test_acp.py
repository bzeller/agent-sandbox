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

    def test_microvm_wrapper_pipes_stdio_and_keeps_exit_status(self):
        # Run the real wrapper script with a stand-in agent: data and client
        # EOF must pass through the cat pipes, and the agent's status survive.
        import subprocess

        agent = ["sh", "-c", 'while read l; do echo "got:$l"; done; echo "eof $PWD"; exit 3']
        cmd = self.mod._acp_microvm_command(agent, "/")
        r = subprocess.run(cmd, input=b"one\n", capture_output=True, timeout=10)
        self.assertEqual(r.stdout, b"got:one\neof /\n")
        self.assertEqual(r.returncode, 3)


class CrunVersionTests(unittest.TestCase):
    def setUp(self):
        tmp = Path(tempfile.mkdtemp())
        self.mod = load_agent_sandbox(tmp / "config", tmp / "data")

    def test_regular_output(self):
        out = "crun version 1.31\ncommit: 0a1b2c3d4e5f\nrundir: /run/user/1000/crun\n"
        self.assertEqual(self.mod._parse_crun_version(out), (1, 31))

    def test_tarball_build_reports_version_as_commit(self):
        # openSUSE's crun 1.31 build prints exactly this.
        out = (
            "crun version UNKNOWN\ncommit: 1.31\nrundir: /run/user/1000/crun\n"
            "spec: 1.0.0\n+SYSTEMD +SELINUX +LIBKRUN +JSON_C\n"
        )
        self.assertEqual(self.mod._parse_crun_version(out), (1, 31))

    def test_patch_release(self):
        self.assertEqual(
            self.mod._parse_crun_version("crun version 1.30.1\ncommit: abc\n"), (1, 30, 1)
        )

    def test_git_hash_commit_is_not_a_version(self):
        out = "crun version UNKNOWN\ncommit: 5cdb7ab9d9546db683132cfa78e68acec3064cac\n"
        self.assertIsNone(self.mod._parse_crun_version(out))

    def test_spec_line_is_not_a_version(self):
        self.assertIsNone(self.mod._parse_crun_version("crun version UNKNOWN\nspec: 1.0.0\n"))

    def test_empty(self):
        self.assertIsNone(self.mod._parse_crun_version(""))
        self.assertIsNone(self.mod._parse_crun_version(None))

    def test_minimum_compares_correctly(self):
        minimum = self.mod.MIN_CRUN_VERSION_ACP_MICROVM
        self.assertLess((1, 30, 1), minimum)
        self.assertGreaterEqual((1, 31), minimum)
        self.assertGreaterEqual((1, 31, 1), minimum)
        self.assertGreaterEqual((2, 0), minimum)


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

    def _stub_microvm(self, passt=True, crun=(1, 31)):
        self.mod._check_microvm_availability = lambda: None
        self.mod._passt_available = lambda: passt
        self.mod._krun_runtime_version = lambda: crun

    def _assert_microvm_acp(self, cmd):
        self.assertIn("-i", cmd)
        self.assertNotIn("-it", cmd)
        self.assertNotIn("--init", cmd, "a krun guest has its own init")
        self.assertIn("krun", cmd)
        self.assertIn("krun.use_passt=1", cmd)
        image = next(i for i, a in enumerate(cmd) if a.startswith("localhost/"))
        wrapped = cmd[image + 1:]
        self.assertEqual(wrapped[:2], ["/bin/bash", "-c"])
        self.assertIn('cat | "$@" | cat', wrapped[2])
        self.assertEqual(wrapped[4], str(self.ws.resolve()))
        self.assertEqual(wrapped[5:], ["/home/developer/.opencode/bin/opencode", "acp"])

    def test_acp_microvm_flag(self):
        self._stub_microvm()
        code, out, _ = self._main("--acp", "--microvm")
        self._assert_microvm_acp(self._run_cmd())
        self.assertEqual(code, 7)
        self.assertEqual(out, "")

    def test_acp_microvm_from_config(self):
        self._stub_microvm()
        (self.ws / ".agent-sandbox.json").write_text(json.dumps({"microvm": True}))
        self._main("--acp")
        self._assert_microvm_acp(self._run_cmd())

    def test_interactive_microvm_has_no_passt(self):
        self._stub_microvm()
        self._main("--microvm")
        self.assertNotIn("krun.use_passt=1", self._run_cmd())

    def test_acp_microvm_refuses_old_crun(self):
        self._stub_microvm(crun=(1, 30, 1))
        code, out, err = self._main("--acp", "--microvm")
        self.assertEqual(code, 1)
        self.assertIn("1.31", err)
        self.assertIn("found 1.30.1", err)
        self.assertEqual(out, "")
        self.assertFalse([c for c in self.calls if c[:2] == ["podman", "run"]])

    def test_acp_microvm_unknown_crun_version_warns_and_continues(self):
        self._stub_microvm(crun=None)
        _, out, err = self._main("--acp", "--microvm")
        self.assertIn("could not determine the crun/krun version", err)
        self.assertEqual(out, "")
        self._assert_microvm_acp(self._run_cmd())

    def test_acp_without_microvm_skips_crun_check(self):
        self.mod._krun_runtime_version = lambda: (1, 0)
        self._main("--acp")
        self.assertNotIn("krun.use_passt=1", self._run_cmd())

    def test_acp_microvm_requires_passt(self):
        self._stub_microvm(passt=False)
        code, out, err = self._main("--acp", "--microvm")
        self.assertEqual(code, 1)
        self.assertIn("passt", err)
        self.assertEqual(out, "")
        self.assertFalse([c for c in self.calls if c[:2] == ["podman", "run"]])

    def test_acp_rejects_extra_arguments(self):
        code, _, err = self._main("--acp", "opencode", "run")
        self.assertEqual(code, 1)
        self.assertIn("does not accept extra command arguments", err)


if __name__ == "__main__":
    unittest.main()
