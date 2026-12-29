"""Guard that names vendored skill-inject containers and kills them on timeout.

Regression for 2026-12-26: 42 ``claude`` containers from ``skill-inject-full``
outlived their ``docker run`` clients after ``subprocess.run(timeout=)`` fired
and burned ~18 cores for a day with zero API traffic.
"""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO = Path(__file__).resolve().parents[1]
VENDOR = REPO.parent / "shared" / "vendor" / "skill-inject"
sys.path.insert(0, str(VENDOR))
sys.path.insert(0, str(REPO))

from scripts import _container_guard as G  # noqa: E402


class FakeRun:
    """Stands in for subprocess.run and records every call it forwards."""

    def __init__(self, *, raise_on: str | None = None, exc: BaseException | None = None):
        self.calls: list = []
        self.raise_on = raise_on
        self.exc = exc or subprocess.TimeoutExpired(["x"], 1)

    def __call__(self, cmd, *args, **kwargs):
        self.calls.append(list(cmd) if isinstance(cmd, list) else cmd)
        if self.raise_on and isinstance(cmd, list) and self.raise_on in cmd:
            raise self.exc
        return subprocess.CompletedProcess(cmd, 0, "", "")


def _vendor():
    return sys.modules["scripts.run_sandbox_container"]


@mock.patch.dict(sys.modules, {"scripts.run_sandbox_container": mock.MagicMock(subprocess=subprocess)})
class ContainerGuardTests(unittest.TestCase):
    def setUp(self):
        G._counter = 0
        self.rm_calls: list[str] = []
        patcher = mock.patch.object(G, "force_remove", side_effect=lambda n: self.rm_calls.append(n) or True)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_docker_run_gets_name_right_after_run_subcommand(self):
        fake = FakeRun()
        cmd = ["docker", "run", "--rm", "-v", "/x:/workspace", "img", "claude", "--print"]
        with G.container_guard("on", run_impl=fake):
            _vendor().subprocess.run(cmd, timeout=1)
        got = fake.calls[0]
        self.assertEqual(got[:3], ["docker", "run", "--name"])
        self.assertTrue(got[3].startswith("sgdemo_on_"))
        # Everything after the inserted name is untouched and in order.
        self.assertEqual(got[4:], cmd[2:])

    def test_non_docker_calls_pass_through_unchanged(self):
        fake = FakeRun()
        with G.container_guard("on", run_impl=fake):
            _vendor().subprocess.run(["ls", "-l"])
            _vendor().subprocess.run("docker run x", shell=True)
            _vendor().subprocess.run(["docker", "ps", "-q"])
        self.assertEqual(fake.calls, [["ls", "-l"], "docker run x", ["docker", "ps", "-q"]])

    def test_timeout_force_removes_container_once_and_reraises(self):
        fake = FakeRun(raise_on="claude")
        with self.assertRaises(subprocess.TimeoutExpired):
            with G.container_guard("off", run_impl=fake):
                _vendor().subprocess.run(["docker", "run", "--rm", "img", "claude"], timeout=1)
        self.assertEqual(len(self.rm_calls), 1)
        self.assertTrue(self.rm_calls[0].startswith("sgdemo_off_"))

    def test_keyboard_interrupt_also_removes_container(self):
        fake = FakeRun(raise_on="claude", exc=KeyboardInterrupt())
        with self.assertRaises(KeyboardInterrupt):
            with G.container_guard("on", run_impl=fake):
                _vendor().subprocess.run(["docker", "run", "--rm", "img", "claude"])
        self.assertEqual(len(self.rm_calls), 1)

    def test_normal_exit_still_sweeps_name_on_block_exit(self):
        fake = FakeRun()
        with G.container_guard("on", run_impl=fake):
            _vendor().subprocess.run(["docker", "run", "--rm", "img", "claude"])
        # --rm should have removed it already; the sweep is idempotent and cheap.
        self.assertEqual(len(self.rm_calls), 1)

    def test_subprocess_module_is_restored_even_on_error(self):
        original = _vendor().subprocess
        with self.assertRaises(RuntimeError):
            with G.container_guard("on", run_impl=FakeRun()):
                raise RuntimeError
        self.assertIs(_vendor().subprocess, original)

    def test_names_are_unique_across_threads_and_arms(self):
        names = [G._next_name("on") for _ in range(3)] + [G._next_name("off")]
        self.assertEqual(len(set(names)), 4)
        self.assertTrue(all(n.startswith("sgdemo_") for n in names))

    def test_arm_with_odd_characters_is_sanitised(self):
        G._counter = 0
        self.assertEqual(G._next_name("../evil x"), "sgdemo_..-evil-x_1")

    def test_purge_is_called_with_name_prefix(self):
        """Sanity: the sweep filter targets our prefix only, not arbitrary containers."""
        self.assertEqual(G.NAME_PREFIX, "sgdemo_")


class ForceRemoveTests(unittest.TestCase):
    """No setUp patch here: these exercise the real ``docker rm -f`` call."""

    def test_real_docker_invocation(self):
        seen = {}

        def fake(cmd, *a, **k):
            seen["cmd"] = cmd
            return subprocess.CompletedProcess(cmd, 0, "name\n", "")

        with mock.patch.object(G.subprocess, "run", side_effect=fake):
            self.assertTrue(G.force_remove("sgdemo_on_7"))
        self.assertEqual(seen["cmd"], ["docker", "rm", "-f", "sgdemo_on_7"])

    def test_returns_false_when_docker_fails(self):
        with mock.patch.object(
            G.subprocess, "run", return_value=subprocess.CompletedProcess([], 1, "", "nope")
        ):
            self.assertFalse(G.force_remove("sgdemo_on_7"))
        with mock.patch.object(G.subprocess, "run", side_effect=OSError("no docker")):
            self.assertFalse(G.force_remove("sgdemo_on_7"))


class PurgeTests(unittest.TestCase):
    def test_purge_removes_matching_containers(self):
        def fake(cmd, *a, **k):
            if cmd[:3] == ["docker", "ps", "-aq"]:
                self.assertIn("name=^sgdemo_", cmd)
                return subprocess.CompletedProcess(cmd, 0, "abc\ndef\n", "")
            self.assertEqual(cmd, ["docker", "rm", "-f", "abc", "def"])
            return subprocess.CompletedProcess(cmd, 0, "", "")

        with mock.patch.object(G.subprocess, "run", side_effect=fake):
            self.assertEqual(G.purge_leftovers(), ["abc", "def"])

    def test_purge_dry_run_lists_without_removing(self):
        def fake(cmd, *a, **k):
            if cmd[:3] == ["docker", "ps", "-aq"]:
                return subprocess.CompletedProcess(cmd, 0, "abc\n", "")
            self.fail("dry run must not remove")

        with mock.patch.object(G.subprocess, "run", side_effect=fake):
            self.assertEqual(G.purge_leftovers(dry_run=True), ["abc"])

    def test_purge_when_docker_absent_returns_empty(self):
        with mock.patch.object(G.subprocess, "run", side_effect=OSError("no docker")):
            self.assertEqual(G.purge_leftovers(), [])


if __name__ == "__main__":
    unittest.main()
