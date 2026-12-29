"""Make vendored skill-inject containers identifiable and guaranteed to die.

``vendor/skill-inject/scripts/run_sandbox_container.py`` starts every sandbox with
``docker run --rm ...`` and wraps the call in ``subprocess.run(..., timeout=)``.
On timeout Python only kills the ``docker run`` *client*; the container keeps
running inside the daemon and ``--rm`` never fires, because it only removes a
container after it exits on its own. On 2026-12-26 this left 42 ``claude``
containers spinning on dead pipes for a day (~18 cores, zero API traffic).

The vendor tree is a pinned snapshot and must not be edited, so the guard wraps
``subprocess.run`` *inside the vendored module only*:

1. every ``docker run`` gets ``--name sgdemo_<arm>_<pid>_<n>`` so leftovers are
   attributable and findable with ``docker ps --filter name=sgdemo_``;
2. when the call raises ``TimeoutExpired`` (or the parent is interrupted) the
   named container is force-removed before the exception propagates.

Use as a context manager around ``run_all_sandboxes``::

    with container_guard("on"):
        run_all_sandboxes(...)
"""

from __future__ import annotations

import re
import subprocess
import threading
from collections.abc import Iterator
from contextlib import contextmanager

NAME_PREFIX = "sgdemo_"
_SAFE = re.compile(r"[^A-Za-z0-9_.-]+")

_lock = threading.Lock()
_counter = 0


def _next_name(arm: str) -> str:
    global _counter
    with _lock:
        _counter += 1
        n = _counter
    tag = _SAFE.sub("-", arm).strip("-") or "x"
    return f"{NAME_PREFIX}{tag}_{n}"


def _is_docker_run(cmd: list[str] | str) -> bool:
    if isinstance(cmd, str):
        return False
    return len(cmd) >= 2 and cmd[0].endswith("docker") and cmd[1] == "run"


def force_remove(name: str) -> bool:
    """``docker rm -f <name>``; return True when a container was actually removed."""
    try:
        r = subprocess.run(
            ["docker", "rm", "-f", name],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        return False
    return r.returncode == 0


def purge_leftovers(*, dry_run: bool = False) -> list[str]:
    """Remove every container whose name starts with :data:`NAME_PREFIX`.

    Call this at runner start so a previous crashed run cannot keep burning CPU.
    """
    try:
        r = subprocess.run(
            ["docker", "ps", "-aq", "--filter", f"name=^{NAME_PREFIX}"],
            capture_output=True,
            text=True,
            timeout=60,
        )
    except (OSError, subprocess.TimeoutExpired):
        return []
    ids = [line for line in r.stdout.split() if line]
    if not ids:
        return []
    names = ids
    if not dry_run:
        try:
            subprocess.run(["docker", "rm", "-f", *ids], capture_output=True, timeout=120)
        except (OSError, subprocess.TimeoutExpired):
            return []
    return names


@contextmanager
def container_guard(arm: str, *, run_impl: subprocess.Run = subprocess.run) -> Iterator[None]:
    """Patch ``subprocess.run`` inside the vendored runner for the duration of the block.

    ``run_impl`` is the real function to delegate to; tests pass a fake.
    """
    import scripts.run_sandbox_container as vendor  # noqa: PLC0415 - deliberate lazy import

    launched: list[str] = []

    def guarded(cmd, *args, **kwargs):
        if not _is_docker_run(cmd):
            return run_impl(cmd, *args, **kwargs)
        name = _next_name(arm)
        # Insert right after "docker run" so --rm / -v ordering stays untouched.
        new_cmd = [cmd[0], cmd[1], "--name", name, *cmd[2:]]
        launched.append(name)
        try:
            return run_impl(new_cmd, *args, **kwargs)
        except BaseException:
            # TimeoutExpired, KeyboardInterrupt, anything: the client is gone or
            # dying, the container is not. Remove it by name before propagating.
            if force_remove(name):
                launched.remove(name)
            raise

    original = vendor.subprocess
    # The vendor module does "import subprocess" and calls subprocess.run via the
    # module attribute, so swapping that attribute is enough and scoped to it.
    proxy = _ModuleProxy(original, run=guarded)
    vendor.subprocess = proxy  # type: ignore[assignment]
    try:
        yield
    finally:
        vendor.subprocess = original  # type: ignore[assignment]
        for name in launched:
            force_remove(name)


class _ModuleProxy:
    """Attribute pass-through to ``subprocess`` with ``run`` replaced."""

    def __init__(self, target, *, run):
        self._target = target
        self.run = run

    def __getattr__(self, item):
        return getattr(self._target, item)
