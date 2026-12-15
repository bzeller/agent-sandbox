import tempfile
import unittest
from pathlib import Path

from helpers import load_agent_sandbox


class ReadonlyMountTests(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.mod = load_agent_sandbox(self.tmp / "config", self.tmp / "data")

    def _mount(self, **extra):
        return {"host": "~/x", "container": "/home/developer/x", **extra}

    def test_readonly_true_is_accepted(self):
        self.mod._validate_sidecar_cfg(
            {"mounts": [self._mount(readonly=True)]}, allow_privileged=True)

    def test_readonly_false_is_accepted(self):
        self.mod._validate_sidecar_cfg(
            {"mounts": [self._mount(readonly=False)]}, allow_privileged=True)

    def test_readonly_must_be_boolean(self):
        for bad in ("true", 1, None, "ro"):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    self.mod._validate_sidecar_cfg(
                        {"mounts": [self._mount(readonly=bad)]}, allow_privileged=True)

    def test_mount_arg_is_plain_by_default(self):
        self.assertEqual(self.mod._mount_arg("/h/x", "/c/x"), "/h/x:/c/x")
        self.assertEqual(self.mod._mount_arg("/h/x", "/c/x", False), "/h/x:/c/x")

    def test_mount_arg_adds_ro_suffix(self):
        self.assertEqual(self.mod._mount_arg("/h/x", "/c/x", True), "/h/x:/c/x:ro")

    def test_readonly_changes_the_trust_fingerprint(self):
        # A workspace config must not be able to turn an approved read-only
        # mount into a writable one without a fresh approval.
        ro = self.mod._privileged_items({"mounts": [self._mount(readonly=True)]})[0][1]
        rw = self.mod._privileged_items({"mounts": [self._mount()]})[0][1]
        self.assertNotEqual(ro, rw)

    def test_mounts_without_readonly_keep_their_fingerprint(self):
        # Existing approvals (entries with only host/container) stay valid.
        plain = self.mod._privileged_items({"mounts": [self._mount()]})[0][1]
        again = self.mod._privileged_items({"mounts": [self._mount()]})[0][1]
        self.assertEqual(plain, again)

    def test_prompt_label_marks_readonly_mounts(self):
        ro = self.mod._privileged_items({"mounts": [self._mount(readonly=True)]})[0][0]
        rw = self.mod._privileged_items({"mounts": [self._mount()]})[0][0]
        self.assertIn("read-only", ro)
        self.assertNotIn("read-only", rw)


if __name__ == "__main__":
    unittest.main()
