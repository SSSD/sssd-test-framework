"""IPA multihost host."""

from __future__ import annotations

from pathlib import PurePosixPath
from typing import Any

from pytest_mh.conn import ProcessError, ProcessLogLevel, ProcessTimeoutError

from .base import BaseDomainHost, BaseLinuxHost

__all__ = [
    "IPAHost",
]

_DIRSRV_CONTROL_SCRIPT = """
function stop_dirsrv {
    timeout 60 systemctl stop dirsrv.target 'dirsrv@*' || true
    if pgrep -x ns-slapd > /dev/null; then
        echo "ns-slapd did not exit within 60s, sending SIGKILL" >&2
        systemctl kill -s SIGKILL 'dirsrv@*' || true
        for _ in $(seq 10); do
            pgrep -x ns-slapd > /dev/null || break
            sleep 1
        done
    fi
    systemctl reset-failed 'dirsrv@*' > /dev/null 2>&1 || true
    pgrep -x ns-slapd > /dev/null || return 0
    echo "ERROR: ns-slapd is still running after SIGKILL" >&2
    ps -o pid,stat,wchan:32,cmd -C ns-slapd >&2 || true
    return 1
}

function start_dirsrv {
    systemctl reset-failed 'dirsrv@*' > /dev/null 2>&1 || true
    if timeout 180 systemctl start dirsrv.target; then
        for _ in $(seq 15); do
            if timeout 5 ldapsearch -x -H ldap://localhost -b '' -s base > /dev/null 2>&1; then
                return 0
            fi
            sleep 2
        done
    fi
    echo "ERROR: Directory Server did not become ready" >&2
    systemctl status 'dirsrv@*' --no-pager >&2 || true
    tail -n 50 /var/log/dirsrv/slapd-*/errors >&2 || true
    return 1
}
"""


class IPAHost(BaseDomainHost, BaseLinuxHost):
    """
    IPA host object.

    Provides features specific to IPA server.

    This class adds ``config.adminpw`` multihost configuration option to set
    password of the IPA admin user so we can obtain Kerberos TGT for the user
    automatically.

    .. code-block:: yaml
        :caption: Example multihost configuration
        :emphasize-lines: 6

        - hostname: master.ipa.test
          role: ipa
          config:
            adminpw: Secret123
            client:
              ipa_domain: ipa.test
              krb5_keytab: /enrollment/ipa.keytab
              ldap_krb5_keytab: /enrollment/ipa.keytab

    .. note::

        Full backup and restore is supported. However, the operation relies on
        ``ipa-backup`` and ``ipa-restore`` commands which can take several
        minutes to finish on loaded CI hosts.
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)

        self.adminpw: str = self.config.get("adminpw", "Secret123")
        """Password of the admin user, defaults to ``Secret123``."""

        self.adminuser: str = self.config.get("adminuser", "admin")
        """Administrator user, defaults to ``admin``."""

        self._features: dict[str, bool] | None = None

        # Additional client configuration
        self.client.setdefault("id_provider", "ipa")
        self.client.setdefault("access_provider", "ipa")
        self.client.setdefault("ipa_server", self.hostname)
        self.client.setdefault("dyndns_update", False)

        # Use different default for domain
        if "domain" not in self.config and "ipa_domain" in self.client:
            self.domain = self.client["ipa_domain"]

        # Use different default for realm
        if "realm" not in self.config:
            self.realm = self.domain.upper()

    @property
    def features(self) -> dict[str, bool]:
        """
        Features supported by the host.
        """
        if self._features is not None:
            return self._features

        self.logger.info(f"Detecting features on {self.hostname}")
        self.kinit()

        result = self.conn.run(
            """
            set -ex

            [ -f "/usr/libexec/sssd/passkey_child" ] && \
                ipa user-add-passkey --help >/dev/null 2>&1 && \
                echo "passkey" || :
            """,
            log_level=ProcessLogLevel.Error,
        )

        # Set default values
        self._features = {
            "passkey": False,
        }

        self._features.update({k: True for k in result.stdout_lines})
        self.logger.info("Detected features:", extra={"data": {"Features": self._features}})

        return self._features

    def setup(self) -> None:
        """
        Truncate existing IPA logs before each test to avoid need for restart.
        """
        self.conn.run("""
            set -ex
            truncate --size 0 /var/log/dirsrv/*/*
            truncate --size 0 /var/log/httpd/*
            truncate --size 0 /var/log/ipa/*
            truncate --size 0 /var/log/krb5kdc.log
            """)

    def kinit(self) -> None:
        """
        Obtain ``admin`` user Kerberos TGT.
        """
        self.conn.exec(["kinit", "admin"], input=self.adminpw)

    def start(self) -> None:
        self.svc.start("ipa.service")

    def stop(self) -> None:
        self.svc.stop("ipa.service")

    def backup(self) -> Any:
        """
        Backup all IPA server data.

        :return: Backup data.
        :rtype: Any
        """

        def _backup():
            return self.conn.run(
                _DIRSRV_CONTROL_SCRIPT
                + """
                set -x

                function backup {
                    if [ -d "$1" ] || [ -f "$1" ]; then
                        cp --force --archive "$1" "$2"
                    fi
                }

                set -e

                path=`mktemp -d`

                stop_dirsrv
                backup /etc/dirsrv "$path/dirsrv-etc"
                backup /var/lib/dirsrv "$path/dirsrv-lib"

                # BDB mmap files may live outside /var/lib/dirsrv and hold newer pages.
                for directory in /dev/shm/slapd-*; do
                    backup "$directory" "$path/$(basename "$directory")"
                done

                start_dirsrv

                backup /etc/krb5.conf "$path/krb5.conf"
                backup /etc/krb5.keytab "$path/krb5.keytab"
                backup /etc/sssd "$path/config"
                backup /var/log/sssd "$path/logs"
                backup /var/lib/sss "$path/lib"

                echo $path
                """,
                log_level=ProcessLogLevel.Error,
                timeout=600,
            )

        self.logger.info("Creating backup of IPA server")
        result = _backup()

        return PurePosixPath(result.stdout_lines[-1].strip())

    def restore(self, backup_data: Any | None) -> None:
        """
        Restore all IPA server data to its original state.

        :return: Backup data.
        :rtype: Any
        """
        if backup_data is None:
            return

        if not isinstance(backup_data, PurePosixPath):
            raise TypeError(f"Expected PurePosixPath, got {type(backup_data)}")

        def _restore():
            return self.conn.run(
                _DIRSRV_CONTROL_SCRIPT
                + f"""
                set -x

                function restore {{
                    rm --force --recursive "$2"
                    if [ -d "$1" ] || [ -f "$1" ]; then
                        cp --force --archive "$1" "$2"
                    fi
                }}

                set -e

                stop_dirsrv

                # Restore the BDB mmap files from the same snapshot as the database.
                # Dropping them can lose pages that have not reached the database files.
                rm --force --recursive /dev/shm/slapd-*
                for directory in "{backup_path}"/slapd-*; do
                    if [ -d "$directory" ]; then
                        restore "$directory" "/dev/shm/$(basename "$directory")"
                    fi
                done

                restore "{backup_path}/dirsrv-etc" /etc/dirsrv
                restore "{backup_path}/dirsrv-lib" /var/lib/dirsrv
                start_dirsrv

                rm --force --recursive /etc/sssd /var/lib/sss /var/log/sssd
                restore "{backup_path}/krb5.conf" /etc/krb5.conf
                restore "{backup_path}/krb5.keytab" /etc/krb5.keytab
                restore "{backup_path}/config" /etc/sssd
                restore "{backup_path}/logs" /var/log/sssd
                restore "{backup_path}/lib" /var/lib/sss

                timeout 60 systemctl restart krb5kdc kadmin
                """,
                log_level=ProcessLogLevel.Error,
                timeout=600,
            )

        backup_path = str(backup_data)
        self.logger.info(f"Restoring IPA server from {backup_path}")

        try:
            _restore()
        except (ProcessError, ProcessTimeoutError) as error:
            self.logger.warning(f"Restore failed, retrying: {error}")
            _restore()

        self.svc.restart("sssd.service")
