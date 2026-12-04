"""Base classes and objects for SSSD specific multihost hosts."""

from __future__ import annotations

import contextlib
import csv
from typing import Any, Generator

import ldap
from ldap.ldapobject import ReconnectLDAPObject
from pytest_mh import MultihostBackupHost, MultihostHost
from pytest_mh.utils.fs import LinuxFileSystem
from pytest_mh.utils.services import SystemdServices

from ..config import SSSDMultihostDomain
from ..misc import parse_package_version, retry

__all__ = [
    "BaseHost",
    "BaseDomainHost",
    "BaseLDAPDomainHost",
    "BaseLinuxHost",
]


class BaseHost(MultihostBackupHost[SSSDMultihostDomain]):
    """
    Base class for all SSSD hosts.
    """

    def __init__(self, *args, **kwargs) -> None:
        # restore is handled in topology controllers
        super().__init__(*args, auto_restore=False, **kwargs)

    @property
    def features(self) -> dict[str, bool]:
        """
        Features supported by the host.
        """
        return {}


class BaseDomainHost(BaseHost):
    """
    Base class for all domain (backend) hosts.

    This class extends the multihost configuration with ``config.client``
    section that can contain additional SSSD configuration for the domain to
    allow connection to the domain (like keytab and certificate locations,
    domain name, etc.).

    .. code-block:: yaml
        :caption: Example multihost configuration
        :emphasize-lines: 4-7

        - hostname: master.ipa.test
          role: ipa
          config:
            client:
              ipa_domain: ipa.test
              krb5_keytab: /enrollment/ipa.keytab
              ldap_krb5_keytab: /enrollment/ipa.keytab
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.client: dict[str, Any] = self.config.get("client", {})

        self.domain: str = self.config.get("domain", "test")
        """Identity domain name."""

        self.realm: str = self.config.get("realm", self.domain.upper())
        """Kerberos realm."""


class BaseLDAPDomainHost(BaseDomainHost):
    """
    Base class for all domain (backend) hosts that require direct LDAP access to
    manipulate data (like 389ds or SambaDC).

    Extends :class:`BaseDomainHost` to manage LDAP connection and adds
    ``config.binddn`` and ``config.bindpw`` multihost configuration options.

    .. code-block:: yaml
        :caption: Example multihost configuration
        :emphasize-lines: 6-7

        - hostname: master.ldap.test
          role: ldap
          config:
            binddn: cn=Directory Manager
            bindpw: Secret123
            client:
              ldap_tls_reqcert: demand
              ldap_tls_cacert: /data/certs/ca.crt
              dns_discovery_domain: ldap.test

    .. note::

        The LDAP connection is not opened immediately, but only when
        :attr:`conn` is accessed for the first time.
    """

    def __init__(self, *args, tls: bool = True, **kwargs) -> None:
        """
        :param tls: Require TLS connection, defaults to True
        :type tls: bool, optional
        """
        super().__init__(*args, **kwargs)

        self.tls: bool = tls
        """Use TLS when establishing connection or no?"""

        self.binddn: str = self.config.get("binddn", "cn=Directory Manager")
        """Bind DN ``config.binddn``, defaults to ``cn=Directory Manager``"""

        self.bindpw: str = self.config.get("bindpw", "Secret123")
        """Bind password ``config.bindpw``, defaults to ``Secret123``"""

        # Lazy properties.
        self.__ldap_conn: ReconnectLDAPObject | None = None
        self.__naming_context: str | None = None

    @property
    @retry(on=ldap.SERVER_DOWN)
    def ldap_conn(self) -> ReconnectLDAPObject:
        """
        LDAP connection (``python-ldap`` library).

        :rtype: ReconnectLDAPObject
        """
        if not self.__ldap_conn:
            # Use host from SSH if possible, otherwise fallback to hostname
            host = getattr(self.conn, "host", self.hostname)
            self.__ldap_conn = self.open_ldap_conn(f"ldap://{host}")

        return self.__ldap_conn

    def open_ldap_conn(self, uri: str) -> ReconnectLDAPObject:
        """
        Open a new bound LDAP connection to an arbitrary URI on this host.

        Used by :attr:`ldap_conn` for the default instance, and by hosts that
        run more than one directory server to reach the additional ones.

        :param uri: LDAP URI to connect to.
        :type uri: str
        :return: Bound connection.
        :rtype: ReconnectLDAPObject
        """
        newconn = ReconnectLDAPObject(uri)
        newconn.protocol_version = ldap.VERSION3
        newconn.set_option(ldap.OPT_REFERRALS, 0)

        if self.tls:
            newconn.set_option(ldap.OPT_X_TLS_REQUIRE_CERT, ldap.OPT_X_TLS_NEVER)
            newconn.set_option(ldap.OPT_X_TLS_NEWCTX, 0)
            newconn.start_tls_s()

        newconn.simple_bind_s(self.binddn, self.bindpw)

        return newconn

    @property
    def naming_context(self) -> str:
        """
        Default naming context.

        :raises ValueError: If default naming context can not be obtained.
        :rtype: str
        """
        if not self.__naming_context:
            attr = "defaultNamingContext"
            result = self.ldap_conn.search_s("", ldap.SCOPE_BASE, attrlist=[attr])
            if len(result) != 1:
                raise ValueError(f"Unexpected number of results for rootDSE query: {len(result)}")

            _, values = result[0]
            if attr not in values:
                raise ValueError(f"Unable to find {attr}")

            self.__naming_context = str(values[attr][0].decode("utf-8"))

        return self.__naming_context

    def disconnect(self) -> None:
        """
        Disconnect LDAP connection.
        """
        if self.__ldap_conn is not None:
            self.__ldap_conn.unbind()
            self.__ldap_conn = None

    def ldap_result_to_dict(
        self, result: list[tuple[str, dict[str, list[bytes]]]]
    ) -> dict[str, dict[str, list[bytes]]]:
        """
        Convert result from python-ldap library from tuple into a dictionary
        to simplify lookup by distinguished name.

        :param result: Search result from python-ldap.
        :type result: tuple[str, dict[str, list[bytes]]]
        :return: Dictionary with distinguished name as key and attributes as value.
        :rtype: dict[str, dict[str, list[bytes]]]
        """
        return dict((dn, attrs) for dn, attrs in result if dn is not None)


class BaseLinuxHost(MultihostHost[SSSDMultihostDomain]):
    """
    Base Linux host.

    Adds linux specific reentrant utilities.
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)

        self.fs: LinuxFileSystem = LinuxFileSystem(self)
        self.svc: SystemdServices = SystemdServices(self)
        self._os_release: dict = {}
        self._distro_name: str = "unknown"
        self._distro_id: str = "unknown"
        self._distro_major: int = 0
        self._distro_minor: int = 0

    def _distro_information(self):
        """
        Pulls distro information from a host from /ets/os-release
        """
        self.logger.info(f"Detecting distro information on {self.hostname}")
        os_release = self.fs.read("/etc/os-release")
        self._os_release = dict(csv.reader([x for x in os_release.splitlines() if x], delimiter="="))
        if "NAME" in self._os_release:
            self._distro_name = self._os_release["NAME"]
        if "ID" in self._os_release:
            self._distro_id = self._os_release["ID"]
        if "VERSION_ID" not in self._os_release:
            return
        if "." in self._os_release["VERSION_ID"]:
            self._distro_major = int(self._os_release["VERSION_ID"].split(".", maxsplit=1)[0])
            self._distro_minor = int(self._os_release["VERSION_ID"].split(".", maxsplit=1)[1])
        else:
            self._distro_major = int(self._os_release["VERSION_ID"])

    @property
    def distro_name(self) -> str:
        """
        Host distribution

        :return: Distribution name or "unknown"
        :rtype: str
        """
        # NAME item from os-release
        if not self._os_release:
            self._distro_information()
        return self._distro_name

    @property
    def distro_id(self) -> str:
        """
        Host distribution short id from ``/etc/os-release`` ``ID``.

        Unlike :attr:`distro_name` (human-readable ``NAME``, e.g.
        ``"Red Hat Enterprise Linux"``), this is the stable short id such as
        ``rhel``, ``centos``, or ``fedora``. Use ``distro_id`` for machine
        checks (version gates, etc.); ``distro_name`` is for display.

        :return: Distribution id or ``"unknown"``
        :rtype: str
        """
        if not self._os_release:
            self._distro_information()
        return self._distro_id

    @property
    def distro_major(self) -> int:
        """
        Host distribution major version

        :return: Major version
        :rtype: int
        """
        # First part of VERSION_ID from os-release
        # Returns zero when could not detect
        if not self._os_release:
            self._distro_information()
        return self._distro_major

    @property
    def distro_minor(self) -> int:
        """
        Host distribution minor version

        :return: Minor version
        :rtype: int
        """
        # Second part of VERSION_ID from os-release
        # Returns zero when no minor version is present
        if not self._os_release:
            self._distro_information()
        return self._distro_minor

    def get_package_version(self, package: str = "sssd", raise_on_error: bool = True) -> dict:
        """
        Parse package version and return it as a dictionary with:
        major, minor, patch, prerelease, update, release

        :param package: package name
        :param raise_on_error: raise exeption when package is missing
        :return: version dictionary
        :rtype: dict
        :raises OSError: If package is missing or version could not be parsed.
        """
        vers = {
            "major": 0,
            "minor": 0,
            "patch": 0,
            "prerelease": "",
            "update": 0,
            "release": "",
        }
        rpm = self.conn.run("test -f /usr/bin/rpm", raise_on_error=False)
        dpkg = self.conn.run("test -f /usr/bin/dpkg-query", raise_on_error=False)
        if rpm.rc == 0:
            ver = self.conn.run(f'rpm -q {package} --queryformat "%{{VERSION}}-%{{RELEASE}}"').stdout
        elif dpkg.rc != 0:
            ver = self.conn.run(f"dpkg-query -f '${{Version}}' -W {package}").stdout
        else:
            if raise_on_error:
                raise OSError(f"Package {package} not found!")
            return vers

        try:
            return parse_package_version(ver.strip())
        except ValueError:
            if raise_on_error:
                raise OSError(f"Package {package} version could not be parsed!")
            return vers

    def compare_package_version(self, other_version: dict, package: str = "sssd") -> int:
        """
        Compare installed package version with other version.

        :param other_version: Version dictionary to compare
          keys: major, minor, patch, prerelease, update, release
        :param package: Package name (default: sssd)
        :return: -1 if installed < other, 0 if equal, 1 if installed > other
        """

        def version_tuple(ver):
            # Compose a tuple for comparable versioning, keeping prerelease (str) sortable
            return (
                ver.get("major", 0),
                ver.get("minor", 0),
                ver.get("patch", 0),
                ver.get("prerelease", ""),
                ver.get("update", 0),
                ver.get("release", ""),
            )

        installed_ver = self.get_package_version(package)
        t_installed = version_tuple(installed_ver)
        t_other = version_tuple(other_version)
        if t_installed < t_other:
            return -1
        elif t_installed > t_other:
            return 1
        else:
            return 0

    def package_version_at_least(
        self,
        version: str | dict,
        package: str = "sssd",
        *,
        distro_ids: tuple[str, ...] | list[str] | None = None,
    ) -> bool:
        """
        Return True if the installed package version is greater than or equal to ``version``.

        :param version: Minimum version as a string (``"2.13.1-3"``) or version dict.
        :param package: Package name (default: sssd).
        :param distro_ids: If set (e.g. ``("rhel",)``), only hosts whose
            :attr:`distro_id` (os-release ``ID``, not :attr:`distro_name`) is
            in this list are version-checked. Other distros (CentOS upstream
            PRCI, Fedora, …) are treated as meeting the requirement. ``None``
            compares on every distro.
        :return: Whether the installed package meets the minimum version.
        """
        min_version = parse_package_version(version) if isinstance(version, str) else version
        if distro_ids is not None and self.distro_id not in distro_ids:
            return True
        return self.compare_package_version(min_version, package) >= 0

    @contextlib.contextmanager
    def selinux_permissive_for_test(self) -> Generator[None, None, None]:
        """Temporarily set SELinux to permissive for tests."""
        result = self.conn.run("getenforce")
        if result.stdout.strip() != "Enforcing":
            yield
            return

        self.conn.run("setenforce 0")

        try:
            yield
        finally:
            result = self.conn.run("setenforce 1", raise_on_error=False)
            if result.rc != 0:
                self.logger.warning("Failed to restore SELinux to enforcing mode.")
