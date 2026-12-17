"""
Chrony Utilities

"""

from __future__ import annotations

from contextlib import contextmanager
from typing import Generator

import pytest
from pytest_mh import MultihostHost, MultihostUtility

__all__ = ["ChronyUtils"]


class ChronyUtils(MultihostUtility[MultihostHost]):
    """
    Interface for manipulating system time via chrony.

    :meth:`time_skew` takes **seconds** (signed): forward if non-negative, backward
    if negative (e.g. ``86400`` for one day forward, ``-3600`` for one hour back).
    It is a context manager: skew applies for the ``with`` body, then the clock is
    restored. If chronyd cannot enter manual mode, the current test is skipped
    via :func:`pytest.skip`. If ``settime`` fails after that, :exc:`RuntimeError`
    is raised.

    Restore undoes the same offset while chrony stays offline, then re-enables NTP
    without a one-shot ``chronyd -q`` step. That avoids multi-hour backward jumps
    that make ``journalctl --since`` unreliable for later tests.

    .. code-block:: python
        :caption: Example usage

        @pytest.mark.topology(KnownTopology.LDAP)
        def test_clock_skew(client: Client, provider: GenericProvider, kdc: KDC):
            client.chrony.require()
            # ... setup ...

            with client.chrony.time_skew(24 * 60 * 60):  # +1 day
                auth_ok = client.auth.ssh.password("user", "Secret123")
                assert not auth_ok, "Auth should fail due to clock skew!"
    """

    def __init__(self, host: MultihostHost) -> None:
        """
        :param host: Multihost host.
        :type host: MultihostHost
        """
        super().__init__(host)

    def is_available(self) -> bool:
        """
        Check if ``chronyc`` is available on the host.

        :return: True if chronyc is found, False otherwise.
        :rtype: bool
        """
        result = self.host.conn.run("which chronyc", raise_on_error=False)
        return result.rc == 0

    def require(self) -> None:
        """
        Skip the current test if chrony cannot be used.

        Checks that ``chronyc`` is installed and that ``chronyd`` can be
        restarted and enter manual mode.  Call this at the **top** of any
        test that needs :meth:`time_skew` so the test is skipped before
        wasting time on unrelated setup.
        """
        if not self.is_available():
            pytest.skip("chronyc not available")

        result = self.host.conn.run(
            "systemctl restart chronyd && chronyc -a 'manual on' 2>&1",
            raise_on_error=False,
        )
        if result.rc != 0:
            pytest.skip(f"chronyd not running or manual mode failed: {result.stdout}")

    @staticmethod
    def _offset_from_seconds(seconds: int) -> str:
        """
        Build a chrony ``settime`` relative offset from a signed second count.

        :param seconds: Signed offset in seconds (forward if non-negative, backward if negative).
        :type seconds: int
        :return: Chrony relative time string (e.g. ``"+ 3600 seconds"``, ``"- 60 seconds"``).
        :rtype: str
        """
        if seconds >= 0:
            return f"+ {seconds} seconds"
        return f"- {-seconds} seconds"

    def _epoch(self) -> int:
        """Return the host's current Unix epoch seconds."""
        return int(self.host.conn.run("date +%s").stdout.strip())

    def _enable_manual(self) -> None:
        result = self.host.conn.run(
            "systemctl restart chronyd && chronyc -a 'manual on' 2>&1",
            raise_on_error=False,
        )
        if result.rc != 0:
            pytest.skip(f"chronyd not running or manual mode failed: {result.stdout}")

    def _settime(self, offset: str, *, action: str) -> None:
        """Apply a relative settime while sources stay offline, then leave manual mode."""
        result = self.host.conn.run(
            f"chronyc -a -m 'offline' 'manual on' 'settime {offset}' 'makestep' 'manual reset' 2>&1",
            raise_on_error=False,
        )
        if "200 OK" not in result.stdout and result.rc != 0:
            detail = result.stderr.strip() or result.stdout.strip() or f"rc={result.rc}"
            raise RuntimeError(f"chrony {action} failed: {detail}")

    def _go_online_and_wait(self) -> None:
        """
        Re-enable NTP and wait for a small correction without a hard ``chronyd -q`` step.

        Large one-shot steps after skew tests make journald rotate (``Time jumped
        backwards``) and break later ``journalctl --since`` asserts.
        """
        self.host.conn.run("chronyc -a online 2>&1", raise_on_error=False)
        # Cap waitsync: default interval (10s) * 30 tries ~= 300s hits the SSH
        # process timeout even with raise_on_error=False. Offline undo already
        # restored the clock; this is only a best-effort small NTP correction.
        # waitsync args: max-tries, max-correction, max-skew, interval.
        self.host.conn.run(
            "timeout 15 chronyc waitsync 3 5.0 0 2 2>&1 || true",
            raise_on_error=False,
        )

    @contextmanager
    def time_skew(self, seconds: int) -> Generator[None, None, None]:
        """
        Context manager that skews the system clock and restores it afterward.

        Restarts ``chronyd``, enables manual mode, applies the offset via
        ``chronyc settime``, then yields for the ``with`` body. On exit (normal or
        exception), the opposite offset is applied while chrony stays offline, then
        NTP is re-enabled and ``waitsync`` is used instead of ``chronyd -q``.

        :param seconds: Signed offset in seconds (forward if non-negative, backward
            if negative; e.g. ``86400`` for one day forward, ``-3600`` for one hour back).
        :type seconds: int
        :yields: ``None`` — run assertions or steps while the clock is skewed.

        If ``chronyd`` restart or ``chronyc manual on`` fails, the current test is
        skipped via :func:`pytest.skip`.

        :raises RuntimeError: If the ``settime`` batch fails once manual mode is on.
        """
        offset = self._offset_from_seconds(seconds)
        restore_offset = self._offset_from_seconds(-seconds)
        saved_epoch = self._epoch()

        self._enable_manual()

        try:
            self._settime(offset, action="settime")
            yield
        finally:
            # Undo the same skew while offline so NTP does not take a multi-hour step
            # (that makes journald rotate and breaks later journalctl --since checks).
            try:
                self._settime(restore_offset, action="restore")
            except Exception:
                # Last resort: step to estimated real now (pre-skew epoch + elapsed).
                now = self._epoch()
                elapsed = max(0, now - saved_epoch - abs(seconds))
                delta = (saved_epoch + elapsed) - now
                self.host.conn.run(
                    f"chronyc -a -m 'offline' 'manual on' "
                    f"'settime {self._offset_from_seconds(delta)}' "
                    f"'makestep' 'manual reset' 2>&1",
                    raise_on_error=False,
                )
            self._go_online_and_wait()
