"""Unit tests for topology controllers in sssd_test_framework.topology_controllers."""

from __future__ import annotations

from types import SimpleNamespace
from typing import Any
from unittest.mock import MagicMock

import pytest
from pytest_mh import Topology, TopologyDomain

from sssd_test_framework.hosts.ad import ADHost
from sssd_test_framework.hosts.ipa import IPAHost
from sssd_test_framework.hosts.keycloak import KeycloakHost
from sssd_test_framework.topology_controllers import (
    ADTopologyController,
    GDMTopologyController,
    IPATopologyController,
    IPATrustADTopologyController,
    ProvisionedBackupTopologyController,
)

CLIENT_FILES = {
    "/etc/hostname": "client.test",
    "/etc/hosts": "10.6.12.202 client.test client\n",
    "/etc/resolv.conf": "search redhat.com test\nnameserver 10.30.119.121\n",
}


class FakeConn:
    """
    Fake remote connection with pytest-mh raise_on_error semantics.

    Responses are matched against the executed command (as a string) and
    consumed: the first response whose pattern is a substring of the command
    is used and removed, any other command succeeds with empty output. A
    command with non-zero return code raises unless ``raise_on_error=False``
    was passed, which mirrors :meth:`pytest_mh.conn.SSHConnection.run`.
    """

    def __init__(self) -> None:
        self.calls: list[str] = []
        self.responses: list[tuple[str, int, str, str]] = []

    def add(self, pattern: str, rc: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.responses.append((pattern, rc, stdout, stderr))

    def _run(self, cmd: str | list[str], raise_on_error: bool = True, **kwargs: Any) -> Any:
        command = cmd if isinstance(cmd, str) else " ".join(cmd)
        self.calls.append(command)

        rc, stdout, stderr = 0, "", ""
        for response in self.responses:
            if response[0] in command:
                _, rc, stdout, stderr = response
                self.responses.remove(response)
                break

        if rc != 0 and raise_on_error:
            raise RuntimeError(f"Command failed: {command}\n{stderr}")

        return SimpleNamespace(rc=rc, stdout=stdout, stderr=stderr)

    def run(self, cmd: str, **kwargs: Any) -> Any:
        return self._run(cmd, **kwargs)

    def exec(self, cmd: list[str], **kwargs: Any) -> Any:
        return self._run(cmd, **kwargs)


class FakeFS:
    """Fake file system with pytest-mh backup/restore bookkeeping."""

    def __init__(self, files: dict[str, str] | None = None) -> None:
        self.files: dict[str, str] = dict(files or {})
        self.backups: list[str] = []
        self.restores: list[str] = []
        self.writes: list[str] = []
        self.fail_restore: list[str] = []

    def backup(self, path: str) -> bool:
        self.backups.append(path)
        return path in self.files

    def restore(self, path: str) -> bool:
        self.restores.append(path)
        if path in self.fail_restore:
            raise RuntimeError(f"restore failed: {path}")
        return path in self.backups

    def exists(self, path: str) -> bool:
        return path in self.files

    def read(self, path: str) -> str:
        return self.files.get(path, "")

    def write(self, path: str, content: str) -> None:
        self.writes.append(path)
        self.files[path] = content

    def rm(self, path: str) -> None:
        self.files.pop(path, None)


class FakeHost:
    """Fake multihost host backed by FakeConn and FakeFS."""

    def __init__(
        self, hostname: str, role: str, files: dict[str, str] | None = None, features: dict[str, bool] | None = None
    ) -> None:
        self.hostname = hostname
        self.role = role
        self.features: dict[str, bool] = dict(features or {})
        self.conn = FakeConn()
        self.fs = FakeFS(files)


class FakeDomain:
    """Fake multihost domain."""

    def __init__(self, id: str, hosts: list[Any]) -> None:
        self.id = id
        self.hosts = hosts
        self.roles = sorted({host.role for host in hosts})

    def hosts_by_role(self, role: str) -> list[Any]:
        return [host for host in self.hosts if host.role == role]


def create_controller(controller_class: type, hosts: list[Any], mapping: dict[str, str], topology: Topology) -> Any:
    """
    Create an initialized topology controller over a fake multihost configuration.

    :param controller_class: Topology controller class to instantiate.
    :param hosts: Hosts of the fake multihost domain.
    :param mapping: Host to controller argument mapping.
    :param topology: Topology required by the controller.
    :return: Initialized controller.
    """
    multihost = SimpleNamespace(domains=[FakeDomain("sssd", hosts)], provisioned_topologies=[])
    controller = controller_class()
    controller.init("test", multihost, MagicMock(), topology, mapping)
    return controller


def create_ad_provider() -> Any:
    """Create fake AD provider host."""
    provider = MagicMock(spec=ADHost)
    provider.hostname = "dc.ad.test"
    provider.domain = "ad.test"
    provider.realm = "AD.TEST"
    provider.adminpw = "Secret123"
    provider.config = {}
    provider.role = "ad"
    provider.backup_data = None
    provider.fs = FakeFS()
    provider.get_ca_cert.return_value = "CERT"
    return provider


def create_ad_controller(client: FakeHost, provider: Any) -> Any:
    """Create AD topology controller with the client and AD provider."""
    hosts = [client, provider, FakeHost("master.ldap.test", "ldap"), FakeHost("kdc.test", "kdc")]
    topology = Topology(TopologyDomain("sssd", client=1, ad=1))
    mapping = {"client": "sssd.client[0]", "provider": "sssd.ad[0]"}
    return create_controller(ADTopologyController, hosts, mapping, topology)


def test_backup_client_identity__backups_files_and_returns_running_hostname():
    client = FakeHost("client.test", "client")
    client.conn.add("hostname", stdout="client.test\n")
    controller = create_controller(ADTopologyController, [], {}, Topology())

    assert controller.backup_client_identity(client) == "client.test"
    assert client.fs.backups == list(ProvisionedBackupTopologyController.CLIENT_IDENTITY_FILES)


def test_hosts_outside_topology__excludes_hosts_of_current_topology():
    client = FakeHost("client.test", "client")
    provider = create_ad_provider()
    controller = create_ad_controller(client, provider)

    assert controller._hosts_outside_topology() == ["kdc.test", "master.ldap.test"]


def test_join_domain__second_join_runs_when_realm_leave_fails():
    """
    The uninstall in the join retry must not abort the second join: when the
    first join fails and realm leave fails as well (e.g. "Couldn't find a
    matching realm"), the second join still runs and decides the outcome.
    """
    controller = create_controller(ADTopologyController, [], {}, Topology())
    client = FakeHost("client.test", "client")
    provider = create_ad_provider()
    client.conn.add("realm join", rc=1, stderr="realm: Couldn't authenticate as Administrator@AD.TEST")
    client.conn.add("realm leave", rc=1, stderr="realm: Couldn't find a matching realm")

    controller.join_domain(client, provider)

    assert client.conn.calls.count("realm join ad.test") == 2
    assert "realm leave --unattended ad.test" in client.conn.calls


def test_join_domain__second_join_runs_when_ipa_uninstall_fails():
    controller = create_controller(IPATopologyController, [], {}, Topology())
    client = FakeHost("client.test", "client")
    provider = MagicMock(spec=IPAHost)
    provider.hostname = "master.ipa.test"
    provider.domain = "ipa.test"
    provider.realm = "IPA.TEST"
    provider.adminpw = "Secret123"
    provider.role = "ipa"
    provider.backup_data = None
    provider.fs = FakeFS()
    client.conn.add("realm join", rc=1, stderr="realm: Cannot join")
    client.conn.add("ipa-client-install", rc=1, stderr="Client is not configured")

    controller.join_domain(client, provider)

    assert client.conn.calls.count("realm join ipa.test") == 2
    assert "ipa-client-install --uninstall -U" in client.conn.calls


def test_join_domain__no_uninstall_when_first_join_succeeds():
    controller = create_controller(ADTopologyController, [], {}, Topology())
    client = FakeHost("client.test", "client")
    provider = create_ad_provider()
    client.conn.add("realm join", rc=0)

    controller.join_domain(client, provider)

    assert client.conn.calls.count("realm join ad.test") == 1
    assert not any("realm leave" in call for call in client.conn.calls)


def test_ad_topology_setup__restores_client_identity_on_join_failure():
    """
    A failed AD join must restore /etc/resolv.conf, /etc/hostname, /etc/hosts
    and the running hostname, and must verify that the hosts of the other
    topologies are resolvable again before the setup error is propagated.
    """
    client = FakeHost(
        "client.test", "client", files={**CLIENT_FILES, "/etc/pki/ca-trust/source/anchors/ad-ca.crt": "CERT"}
    )
    provider = create_ad_provider()
    controller = create_ad_controller(client, provider)

    client.conn.add("hostname", stdout="client.test\n")
    client.conn.add("realm join", rc=1, stderr="Cannot contact any KDC for realm 'AD.TEST'")
    client.conn.add("realm leave", rc=1, stderr="realm: Couldn't find a matching realm")
    client.conn.add("realm join", rc=1, stderr="Cannot contact any KDC for realm 'AD.TEST'")
    client.conn.add("getent hosts master.ldap.test", stdout="10.30.119.240 master.ldap.test")
    client.conn.add("getent hosts kdc.test", stdout="10.30.119.121 kdc.test")

    with pytest.raises(RuntimeError, match="realm join ad.test"):
        controller._invoke_with_args(controller.topology_setup)

    # Identity files were backed up before anything was changed and restored
    # after the failure.
    assert client.fs.backups[:3] == list(ProvisionedBackupTopologyController.CLIENT_IDENTITY_FILES)
    assert client.fs.restores == list(ProvisionedBackupTopologyController.CLIENT_IDENTITY_FILES)
    # The running hostname was restored, not only the /etc/hostname file.
    assert "hostname client.test" in client.conn.calls
    # The resolver was verified against the hosts of the other topologies.
    assert "getent hosts master.ldap.test" in client.conn.calls
    assert "getent hosts kdc.test" in client.conn.calls
    # The join was retried before the setup failed.
    assert client.conn.calls.count("realm join ad.test") == 2


def test_ad_topology_setup__reports_client_that_cannot_be_restored():
    """If the restore itself fails, the setup must fail with a clear error."""
    client = FakeHost(
        "client.test", "client", files={**CLIENT_FILES, "/etc/pki/ca-trust/source/anchors/ad-ca.crt": "CERT"}
    )
    provider = create_ad_provider()
    controller = create_ad_controller(client, provider)

    client.conn.add("hostname", stdout="client.test\n")
    client.conn.add("realm join", rc=1, stderr="Cannot contact any KDC for realm 'AD.TEST'")
    client.conn.add("realm leave", rc=1, stderr="realm: Couldn't find a matching realm")
    client.conn.add("realm join", rc=1, stderr="Cannot contact any KDC for realm 'AD.TEST'")
    client.conn.add("getent hosts master.ldap.test", stdout="10.30.119.240 master.ldap.test")
    client.conn.add("getent hosts kdc.test", stdout="10.30.119.121 kdc.test")
    client.fs.fail_restore = ["/etc/resolv.conf"]

    with pytest.raises(RuntimeError, match="Topology setup failed.*realm join ad.test") as excinfo:
        controller._invoke_with_args(controller.topology_setup)

    # The join failure stays visible as the direct cause of the restore error.
    assert "realm join ad.test" in str(excinfo.value.__cause__)


def test_ad_topology_setup__keeps_client_identity_on_successful_join():
    """A successful join keeps the client in AD state, nothing is restored."""
    client = FakeHost(
        "client.test", "client", files={**CLIENT_FILES, "/etc/pki/ca-trust/source/anchors/ad-ca.crt": "CERT"}
    )
    provider = create_ad_provider()
    controller = create_ad_controller(client, provider)

    client.conn.add("hostname", stdout="client.test\n")
    client.conn.add("realm join", rc=0)

    controller._invoke_with_args(controller.topology_setup)

    assert client.fs.restores == []
    assert "hostname client.ad.test" in client.conn.calls
    assert "echo client.ad.test > /etc/hostname" in client.conn.calls
    assert "/etc/krb5.conf.d/ad_pkinit" in client.fs.writes


def test_ipa_topology_setup__restores_client_identity_on_join_failure():
    """A failed IPA join must restore the client identity files and hostname."""
    client = FakeHost(
        "client.test", "client", files={**CLIENT_FILES, "/etc/pki/ca-trust/source/anchors/ipa-ca.crt": "CERT"}
    )
    provider = MagicMock(spec=IPAHost)
    provider.hostname = "master.ipa.test"
    provider.domain = "ipa.test"
    provider.realm = "IPA.TEST"
    provider.adminpw = "Secret123"
    provider.role = "ipa"
    provider.backup_data = None
    provider.fs = FakeFS({"/etc/ipa/ca.crt": "CERT"})
    hosts = [client, provider, FakeHost("master.ldap.test", "ldap"), FakeHost("kdc.test", "kdc")]
    topology = Topology(TopologyDomain("sssd", client=1, ipa=1))
    controller = create_controller(
        IPATopologyController, hosts, {"client": "sssd.client[0]", "ipa": "sssd.ipa[0]"}, topology
    )

    client.conn.add("hostname", stdout="client.test\n")
    client.conn.add("realm join", rc=1, stderr="Cannot contact any KDC for realm 'IPA.TEST'")
    client.conn.add("ipa-client-install", rc=1, stderr="Client is not configured")
    client.conn.add("realm join", rc=1, stderr="Cannot contact any KDC for realm 'IPA.TEST'")
    client.conn.add("getent hosts master.ldap.test", stdout="10.30.119.240 master.ldap.test")
    client.conn.add("getent hosts kdc.test", stdout="10.30.119.121 kdc.test")

    with pytest.raises(RuntimeError, match="realm join ipa.test"):
        controller._invoke_with_args(controller.topology_setup)

    assert client.fs.restores == list(ProvisionedBackupTopologyController.CLIENT_IDENTITY_FILES)
    assert "hostname client.test" in client.conn.calls
    assert "getent hosts master.ldap.test" in client.conn.calls
    assert "getent hosts kdc.test" in client.conn.calls


def test_restore_client_identity__fails_when_other_topology_hosts_do_not_resolve():
    """The resolver check must fail the restore when other topologies cannot be resolved."""
    client = FakeHost("client.test", "client")
    provider = create_ad_provider()
    controller = create_ad_controller(client, provider)

    client.conn.add("hostname", stdout="client.test\n")
    controller.backup_client_identity(client)
    client.conn.add("getent hosts", rc=2, stderr="getent: host not found")
    client.conn.add("getent hosts", rc=2, stderr="getent: host not found")

    with pytest.raises(RuntimeError, match="Unable to resolve hosts of other topologies: kdc.test, master.ldap.test"):
        controller.restore_client_identity(client, "client.test")


def test_restore_client_identity__fails_when_running_hostname_was_not_captured():
    """An empty captured hostname must fail the restore instead of silently skipping it."""
    client = FakeHost("client.test", "client")
    provider = create_ad_provider()
    controller = create_ad_controller(client, provider)

    client.conn.add("hostname", stdout="")
    controller.backup_client_identity(client)
    client.conn.add("getent hosts master.ldap.test", stdout="10.30.119.240 master.ldap.test")
    client.conn.add("getent hosts kdc.test", stdout="10.30.119.121 kdc.test")

    with pytest.raises(RuntimeError, match="Running hostname of the client was not captured"):
        controller.restore_client_identity(client, "")


def test_ipa_trust_ad_topology_setup__restores_client_identity_on_join_failure():
    """A failed join in the ipa-trust-ad topology must restore the client identity."""
    client = FakeHost(
        "client.test", "client", files={**CLIENT_FILES, "/etc/pki/ca-trust/source/anchors/ipa-ca.crt": "CERT"}
    )
    provider = MagicMock(spec=IPAHost)
    provider.hostname = "master.ipa.test"
    provider.domain = "ipa.test"
    provider.realm = "IPA.TEST"
    provider.adminpw = "Secret123"
    provider.role = "ipa"
    provider.backup_data = None
    provider.fs = FakeFS()
    provider.conn = FakeConn()
    trusted = create_ad_provider()
    hosts = [client, provider, trusted, FakeHost("master.ldap.test", "ldap"), FakeHost("kdc.test", "kdc")]
    topology = Topology(TopologyDomain("sssd", client=1, ipa=1, ad=1))
    mapping = {"client": "sssd.client[0]", "ipa": "sssd.ipa[0]", "trusted": "sssd.ad[0]"}
    controller = create_controller(IPATrustADTopologyController, hosts, mapping, topology)

    client.conn.add("hostname", stdout="client.test\n")
    client.conn.add("realm join", rc=1, stderr="Cannot contact any KDC for realm 'IPA.TEST'")
    client.conn.add("ipa-client-install", rc=1, stderr="Client is not configured")
    client.conn.add("realm join", rc=1, stderr="Cannot contact any KDC for realm 'IPA.TEST'")
    client.conn.add("getent hosts master.ldap.test", stdout="10.30.119.240 master.ldap.test")
    client.conn.add("getent hosts kdc.test", stdout="10.30.119.121 kdc.test")

    with pytest.raises(RuntimeError, match="realm join ipa.test"):
        controller._invoke_with_args(controller.topology_setup)

    assert client.fs.restores == list(ProvisionedBackupTopologyController.CLIENT_IDENTITY_FILES)
    assert "hostname client.test" in client.conn.calls
    assert "getent hosts master.ldap.test" in client.conn.calls
    assert "getent hosts kdc.test" in client.conn.calls


def test_gdm_topology_setup__restores_client_identity_on_join_failure():
    """A failed join in the gdm topology must restore the client identity."""
    client = FakeHost("client.test", "client", files=CLIENT_FILES, features={"gdm": True})
    provider = MagicMock(spec=IPAHost)
    provider.hostname = "master.ipa.test"
    provider.domain = "ipa.test"
    provider.realm = "IPA.TEST"
    provider.adminpw = "Secret123"
    provider.role = "ipa"
    provider.backup_data = None
    provider.fs = FakeFS()
    provider.conn = FakeConn()
    keycloak = MagicMock(spec=KeycloakHost)
    keycloak.hostname = "master.keycloak.test"
    keycloak.domain = "keycloak.test"
    keycloak.role = "keycloak"
    keycloak.backup_data = None
    hosts = [client, provider, keycloak, FakeHost("master.ldap.test", "ldap"), FakeHost("kdc.test", "kdc")]
    topology = Topology(TopologyDomain("sssd", client=1, ipa=1, keycloak=1))
    mapping = {"client": "sssd.client[0]", "ipa": "sssd.ipa[0]", "keycloak": "sssd.keycloak[0]"}
    controller = create_controller(GDMTopologyController, hosts, mapping, topology)

    client.conn.add("hostname", stdout="client.test\n")
    client.conn.add("realm join", rc=1, stderr="Cannot contact any KDC for realm 'IPA.TEST'")
    client.conn.add("ipa-client-install", rc=1, stderr="Client is not configured")
    client.conn.add("realm join", rc=1, stderr="Cannot contact any KDC for realm 'IPA.TEST'")
    client.conn.add("getent hosts master.ldap.test", stdout="10.30.119.240 master.ldap.test")
    client.conn.add("getent hosts kdc.test", stdout="10.30.119.121 kdc.test")

    with pytest.raises(RuntimeError, match="realm join ipa.test"):
        controller._invoke_with_args(controller.topology_setup)

    assert client.fs.restores == list(ProvisionedBackupTopologyController.CLIENT_IDENTITY_FILES)
    assert "hostname client.test" in client.conn.calls
    assert "hostname client.keycloak.test" in client.conn.calls
