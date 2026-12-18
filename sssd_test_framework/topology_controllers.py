from __future__ import annotations

import re
import textwrap
from collections.abc import Iterator
from contextlib import contextmanager

from pytest_mh import BackupTopologyController
from pytest_mh.conn import ProcessResult

from .config import SSSDMultihostConfig
from .hosts.ad import ADHost
from .hosts.client import ClientHost
from .hosts.ipa import IPAHost
from .hosts.kdc import KDCHost
from .hosts.keycloak import KeycloakHost
from .hosts.ldap import LDAPHost
from .hosts.samba import SambaHost
from .misc.ssh import retry_command
from .utils.tools import OpenSSLUtils

__all__ = [
    "LDAPTopologyController",
    "LDAPKRB5TopologyController",
    "MultiLDAPTopologyController",
    "BigLDAPTopologyController",
    "IPATopologyController",
    "ADTopologyController",
    "ADForestTopologyController",
    "SambaTopologyController",
    "IPATrustADTopologyController",
    "IPATrustSambaTopologyController",
    "KeycloakTopologyController",
]


class ProvisionedBackupTopologyController(BackupTopologyController[SSSDMultihostConfig]):
    """
    Provide basic restore functionality for topologies.
    """

    CLIENT_IDENTITY_FILES = ("/etc/resolv.conf", "/etc/hostname", "/etc/hosts")
    """
    Client files that end up rewritten when the client is enrolled into a
    domain (by the topology controller, the enrollment tools or the tests)
    and that must be restored to their pre-setup content when the topology
    setup fails, so that the client keeps resolving the hosts of the other
    topologies (e.g. ``/etc/resolv.conf`` may be left pointing only at the
    domain controller, which does not serve the other test domains).
    """

    def __init__(self) -> None:
        super().__init__()

        self.provisioned: bool = False

    def init(self, *args, **kwargs):
        super().init(*args, **kwargs)
        self.provisioned = self.name in self.multihost.provisioned_topologies

    def topology_setup(self, *args, **kwargs) -> None:
        if self.provisioned:
            self.logger.info(f"Topology '{self.name}' is already provisioned")
            return

        super().topology_setup(*args, **kwargs)

    def topology_teardown(self, *args, **kwargs) -> None:
        if self.provisioned:
            return

        super().topology_teardown(*args, **kwargs)

    def teardown(self) -> None:
        if self.provisioned:
            self.restore_vanilla()
            return

        super().teardown()

    def backup_client_identity(self, client: ClientHost) -> str:
        """
        Back up client identity files and return the running hostname.

        The files listed in :attr:`CLIENT_IDENTITY_FILES` are backed up with
        :meth:`LinuxFileSystem.backup` so that they can be restored to their
        current content by :meth:`restore_client_identity` if the topology
        setup fails. This must be called before the setup changes anything
        on the client: the rollback of the file system backups runs when the
        topology is torn down, which is too late for the topologies that are
        set up later in the same test session.

        :param client: Client host.
        :type client: ClientHost
        :return: Running hostname of the client.
        :rtype: str
        """
        for path in self.CLIENT_IDENTITY_FILES:
            client.fs.backup(path)

        return client.conn.run("hostname").stdout.strip()

    def restore_client_identity(self, client: ClientHost, hostname: str) -> None:
        """
        Restore client identity files backed up by :meth:`backup_client_identity`.

        The files are restored to their pre-setup content, the running
        hostname is set back to ``hostname`` (restoring ``/etc/hostname``
        does not change the running hostname) and it is verified that the
        client resolves the hosts of the other topologies again. This makes
        a failed topology setup leave the client able to resolve and enroll
        into other domains, instead of leaving it enrolled in (or pointing
        at) the domain that failed to enroll it.

        Only the client identity is restored here. Other setup changes,
        such as the installed CA certificate or a partially created machine
        account, are reverted by the topology teardown (the file system
        backups rollback) or by the host restore that the topology
        controller runs on error.

        :param client: Client host.
        :type client: ClientHost
        :param hostname: Running hostname to restore, as returned by
            :meth:`backup_client_identity`.
        :type hostname: str
        :raises RuntimeError: If the client state cannot be fully restored.
        """
        errors: list[str] = []

        for path in self.CLIENT_IDENTITY_FILES:
            try:
                if not client.fs.restore(path):
                    errors.append(f"Backup of {path} was not found")
            except Exception as e:
                errors.append(f"Unable to restore {path}: {e}")

        if hostname:
            self.logger.info(f"Restoring running hostname to {hostname}")
            try:
                client.conn.run(f"hostname {hostname}")
            except Exception as e:
                errors.append(f"Unable to restore running hostname to '{hostname}': {e}")
        else:
            errors.append("Running hostname of the client was not captured, it cannot be restored")

        # The client must resolve the hosts of the other topologies again,
        # otherwise every following topology in this session fails on name
        # resolution (e.g. kinit "Cannot contact any KDC" in another realm).
        hosts = self._hosts_outside_topology()
        if hosts:
            self.logger.info(f"Checking that {client.hostname} resolves: {', '.join(hosts)}")

        unresolvable = []
        for host in hosts:
            result = client.conn.run(f"getent hosts {host}", raise_on_error=False)
            if result.rc != 0 or not result.stdout.strip():
                unresolvable.append(host)

        if unresolvable:
            errors.append(f"Unable to resolve hosts of other topologies: {', '.join(unresolvable)}")

        if errors:
            raise RuntimeError(f"Unable to restore {client.hostname} to its pre-topology state: " + "; ".join(errors))

    def _hosts_outside_topology(self) -> list[str]:
        """
        Return hostnames of all configured hosts that are not part of this topology.

        :return: Sorted list of hostnames.
        :rtype: list[str]
        """
        in_topology = {host.hostname for host in self.hosts}
        hostnames = {
            host.hostname
            for domain in self.multihost.domains
            for host in domain.hosts
            if host.hostname not in in_topology
        }
        return sorted(hostnames)

    @contextmanager
    def client_identity_restored_on_error(self, client: ClientHost, hostname: str) -> Iterator[None]:
        """
        Restore the client identity files if the wrapped block fails.

        Use around the part of topology setup that changes the client
        identity or enrolls the client into a domain: when the block raises,
        :meth:`restore_client_identity` runs (restoring the identity files,
        the running hostname and verifying that the hosts of the other
        topologies are resolvable again) and the original exception is
        propagated. If the client cannot be restored, a RuntimeError naming
        both the setup failure and the restore failure is raised instead.

        :param client: Client host.
        :type client: ClientHost
        :param hostname: Running hostname to restore, as returned by
            :meth:`backup_client_identity`.
        :type hostname: str
        """
        try:
            yield
        except Exception as exc:
            try:
                self.restore_client_identity(client, hostname)
            except Exception as restore_error:
                # Name the setup failure in the error: the unrestorable client
                # is the more severe finding, but the original error is the
                # reason the setup failed and must stay visible for triage.
                raise RuntimeError(
                    f"Topology setup failed ({exc}) and the client could not be restored to its pre-topology "
                    f"state: {restore_error}"
                ) from exc
            raise

    def join_domain(self, client: ClientHost, provider: IPAHost | ADHost | SambaHost):
        """
        Helper method for joining domains
        """
        client.fs.backup("/etc/krb5.conf")
        client.fs.backup("/etc/krb5.keytab")
        self.logger.info(f"Enrolling {client.hostname} into {provider.domain}")

        # Remove any existing Kerberos configuration and keytab
        # Skip removing krb5.conf when provider is AD
        if not isinstance(provider, (ADHost)):
            client.fs.rm("/etc/krb5.conf")
        client.fs.rm("/etc/krb5.keytab")

        # First check if joined.  If so, leave.
        result = client.conn.exec(["realm", "list"])
        self.logger.info(f"REALM_LIST STDOUT: \n{result.stdout}")
        self.logger.info(f"REALM_LIST STDERR: \n{result.stderr}")
        pattern = rf"^{re.escape(provider.domain)}$"
        if re.search(pattern, result.stdout, re.MULTILINE):
            self.logger.info(f"Found {provider.domain} in realm list.  Leaving.")
            result = client.conn.exec(
                ["realm", "leave", provider.domain], input=provider.adminpw, raise_on_error=False
            )
            self.logger.info(f"Optional realm leave failed...continuing to join {provider.domain}.")

        if isinstance(provider, (IPAHost)):
            # Backup ipa-client-install files
            client.fs.backup("/etc/ipa")
            client.fs.backup("/var/lib/ipa-client")

        # Join provider domain
        result = client.conn.exec(["realm", "join", provider.domain], input=provider.adminpw, raise_on_error=False)
        if result.rc != 0:
            self.logger.info(f"Running realm join failed with:\n{result.stdout}\n{result.stderr}")
            self.logger.info("Trying uninstall and join again.")
            if isinstance(provider, (IPAHost)):
                result = client.conn.exec(["ipa-client-install", "--uninstall", "-U"], raise_on_error=False)
            else:
                result = client.conn.exec(
                    ["realm", "leave", "--unattended", provider.domain],
                    input=provider.adminpw,
                    raise_on_error=False,
                )
            if result.rc != 0:
                # The uninstall is a best-effort cleanup before the second
                # join attempt, it must not abort the retry when it fails
                # (e.g. realm leave fails with "Couldn't find a matching
                # realm" when the first join failed before changing
                # anything). The second join is what decides whether the
                # setup succeeded or failed.
                self.logger.info(
                    f"Uninstall failed, continuing with the second join:\n{result.stdout}\n{result.stderr}"
                )
            client.conn.exec(["realm", "join", provider.domain], input=provider.adminpw)

        if isinstance(provider, (ADHost)):
            ad_krb5_content = textwrap.dedent(f"""\
                [realms]
                {provider.realm} = {{
                    default_domain = {provider.domain}
                    pkinit_anchors = FILE:/etc/sssd/pki/sssd_auth_ca_db.pem
                    pkinit_eku_checking = kpServerAuth
                    pkinit_kdc_hostname = {provider.hostname}
                }}
            """)
            client.fs.write("/etc/krb5.conf.d/ad_pkinit", ad_krb5_content)


class ClientTopologyController(ProvisionedBackupTopologyController):
    """
    Client Topology Controller.
    """

    @BackupTopologyController.restore_vanilla_on_error
    def topology_setup(self, client: ClientHost) -> None:
        if self.provisioned:
            self.logger.info(f"Topology '{self.name}' is already provisioned")
            return

        # Run authselect select sssd at a minimum
        client.conn.run("authselect select sssd --force --backup multihost.backup")

        # Backup so we can restore to this state after each test
        super().topology_setup()


class LDAPTopologyController(ProvisionedBackupTopologyController):
    """
    LDAP Topology Controller.
    """

    @BackupTopologyController.restore_vanilla_on_error
    def topology_setup(self, client: ClientHost, ldap: LDAPHost, kdc: KDCHost | None = None) -> None:
        if self.provisioned:
            self.logger.info(f"Topology '{self.name}' is already provisioned")
            return

        if kdc is not None:
            ldap.enable_gssapi(kdc)

        # Run authselect select sssd at a minimum
        client.conn.run("authselect select sssd --force --backup multihost.backup")

        # Backup so we can restore to this state after each test
        super().topology_setup()


class LDAPKRB5TopologyController(LDAPTopologyController):
    """
    Bare LDAP + KDC topology (client + LDAP + KDC, **no NFS**).
    """

    @BackupTopologyController.restore_vanilla_on_error
    def topology_setup(
        self,
        client: ClientHost,
        ldap: LDAPHost,
        provider: LDAPHost,
        kdc: KDCHost,
    ) -> None:
        if self.provisioned:
            self.logger.info(f"Topology '{self.name}' is already provisioned")
            return

        # The client image ships the host keytab for the SASL GSSAPI bind,
        # point the LDAP provider at it.
        ldap.client.setdefault("ldap_krb5_keytab", f"/var/enrollment/{kdc.domain}.keytab")

        super().topology_setup()


class IPATopologyController(ProvisionedBackupTopologyController):
    """
    IPA Topology Controller.
    """

    @BackupTopologyController.restore_vanilla_on_error
    def topology_setup(self, client: ClientHost, ipa: IPAHost) -> None:
        running_hostname = self.backup_client_identity(client)

        with self.client_identity_restored_on_error(client, running_hostname):
            short_hostname = running_hostname.split(".")[0].strip()
            hostname = f"{short_hostname}.{ipa.domain}"
            client.conn.run(f"echo {hostname} > /etc/hostname")
            client.fs.write("/etc/hosts", client.fs.read("/etc/hosts").replace("client.test", hostname))

            # Change client hostname to match the domain
            self.logger.info(f"Changing hostname to {hostname}")
            client.conn.run(f"hostname {hostname}")

            # Install the provider CA certificate on the client.
            openssl = OpenSSLUtils(client, client.fs)
            if not client.fs.exists("/etc/pki/ca-trust/source/anchors/ipa-ca.crt"):
                openssl.install_ca_cert(ipa.fs.read("/etc/ipa/ca.crt"), name="ipa-ca.crt")

            if self.provisioned:
                self.logger.info(f"Topology '{self.name}' is already provisioned")
                return

            # Join IPA domain
            self.join_domain(client, ipa)

            # Backup so we can restore to this state after each test
            super().topology_setup()


class ADTopologyController(ProvisionedBackupTopologyController):
    """
    AD Topology Controller.
    """

    @BackupTopologyController.restore_vanilla_on_error
    def topology_setup(self, client: ClientHost, provider: ADHost | SambaHost) -> None:
        running_hostname = self.backup_client_identity(client)

        with self.client_identity_restored_on_error(client, running_hostname):
            short_hostname = running_hostname.split(".")[0].strip()
            hostname = f"{short_hostname}.{provider.domain}"
            client.conn.run(f"echo {hostname} > /etc/hostname")

            # Change client hostname to match the domain
            self.logger.info(f"Changing hostname to {hostname}")
            client.conn.run(f"hostname {hostname}")

            # Workaround, downstream CI resets resolv.conf pointing to invalid servers.
            if isinstance(provider, SambaHost):
                if "127.0.0.1" not in provider.fs.read("/etc/resolv.conf"):
                    provider.fs.backup("/etc/resolv.conf")
                    provider.fs.write("/etc/resolv.conf", f"search {provider.domain}\nnameserver 127.0.0.1\n\n")

            # Install the provider CA certificate on the client.
            openssl = OpenSSLUtils(client, client.fs)
            if isinstance(provider, SambaHost):
                if not client.fs.exists("/etc/pki/ca-trust/source/anchors/samba-ca.crt"):
                    ca_cert_path = provider.config.get("ca_cert_path", "/var/data/certs/ca.crt")
                    if provider.fs.exists(ca_cert_path):
                        openssl.install_ca_cert(provider.fs.read(ca_cert_path), name="samba-ca.crt")
            elif isinstance(provider, ADHost):
                if not client.fs.exists("/etc/pki/ca-trust/source/anchors/ad-ca.crt"):
                    try:
                        openssl.install_ca_cert(provider.get_ca_cert(), name="ad-ca.crt")
                    except RuntimeError:
                        try:
                            openssl.install_ca_cert_from_server(provider.hostname, name="ad-ca.crt")
                        except Exception as e:
                            self.logger.warning(f"Unable to install AD CA certificate on {client.hostname}: {e}")

            if self.provisioned:
                self.logger.info(f"Topology '{self.name}' is already provisioned")
                return

            # Join AD/Samba domain
            self.join_domain(client, provider)

            # Backup so we can restore to this state after each test
            super().topology_setup()


class ADForestTopologyController(ProvisionedBackupTopologyController):
    """
    AD forest topology: root, child, and tree domain controllers.

    Multihost hosts with role ``ad`` must be ordered root, child, tree.
    Does not enroll the client; use ``join_ad_root``, ``join_ad_child``, or
    ``join_ad_tree`` fixtures. Forest trusts must already exist (lab / IdM-CI).
    """

    @BackupTopologyController.restore_vanilla_on_error
    def topology_setup(
        self,
        client: ClientHost,
        ad: ADHost,
        ad_child: ADHost,
        ad_tree: ADHost,
    ) -> None:
        self.logger.info(f"AD forest: root={ad.domain}, child={ad_child.domain}, tree={ad_tree.domain}")
        if self.provisioned:
            self.logger.info(f"Topology '{self.name}' is already provisioned")
            return
        super().topology_setup()


class SambaTopologyController(ADTopologyController):
    """
    Samba Topology Controller.
    """

    pass


class IPATrustADTopologyController(ProvisionedBackupTopologyController):
    """
    IPA trust AD Topology Controller.
    """

    @BackupTopologyController.restore_vanilla_on_error
    def topology_setup(self, client: ClientHost, ipa: IPAHost, trusted: ADHost | SambaHost) -> None:
        running_hostname = self.backup_client_identity(client)

        with self.client_identity_restored_on_error(client, running_hostname):
            short_hostname = running_hostname.split(".")[0].strip()
            hostname = f"{short_hostname}.{ipa.domain}"
            client.conn.run(f"echo {hostname} > /etc/hostname")

            # Change client hostname to match the domain
            self.logger.info(f"Changing hostname to {hostname}")
            client.conn.run(f"hostname {hostname}")

            if self.provisioned:
                self.logger.info(f"Topology '{self.name}' is already provisioned")
                return

            # Create trust
            self.logger.info(f"Establishing trust between {ipa.domain} and {trusted.domain}")
            ipa.kinit()
            self.trust_add(ipa, trusted)

            # Do not enroll client into IPA domain if it is already joined
            if "ipa" not in self.multihost.provisioned_topologies:
                # Join IPA domain
                self.join_domain(client, ipa)

            # Backup so we can restore to this state after each test
            super().topology_setup()

    # If this command is run on freshly started containers, it is possible the IPA is not yet
    # fully ready to create the trust. It takes a while for it to start working.
    @retry_command(max_retries=20, delay=5, match_stderr='CIFS server communication error: code "3221225581"')
    def trust_add(self, ipa: IPAHost, trusted: ADHost | SambaHost) -> ProcessResult:
        return ipa.conn.exec(
            ["ipa", "trust-add", trusted.domain, "--admin", "Administrator", "--password"], input=trusted.adminpw
        )


class IPATrustSambaTopologyController(IPATrustADTopologyController):
    """
    IPA trust Samba Topology Controller.
    """

    pass


class KeycloakTopologyController(ProvisionedBackupTopologyController):
    """
    Keycloak Topology Controller.
    """

    @BackupTopologyController.restore_vanilla_on_error
    def topology_setup(self, client: ClientHost, keycloak: KeycloakHost) -> None:
        if self.provisioned:
            self.logger.info(f"Topology '{self.name}' is already provisioned")
            return

        self.logger.info(f"Enrolling {client.hostname} into {keycloak.hostname} by creating an IdP client")

        # Create an IdP client
        keycloak.kclogin()
        keycloak.create_client("myclient", "ClientSecret123")

        # Backup so we can restore to this state after each test
        super().topology_setup()


class GDMTopologyController(ProvisionedBackupTopologyController):
    """
    GDM EIdP Topology Controller.
    """

    @BackupTopologyController.restore_vanilla_on_error
    def topology_setup(self, client: ClientHost, ipa: IPAHost, keycloak: KeycloakHost) -> None:
        running_hostname = self.backup_client_identity(client)

        with self.client_identity_restored_on_error(client, running_hostname):
            short_hostname = running_hostname.split(".")[0].strip()
            hostname = f"{short_hostname}.{keycloak.domain}"

            # Change client hostname to match the domain
            self.logger.info(f"Changing hostname to {hostname}")
            client.conn.run(f"hostname {hostname}")

            if "gdm" not in client.features or not client.features["gdm"]:
                self.logger.info(f"Topology '{self.name}' setup skipped because gdm feature not found on client")
                return

            if self.provisioned:
                self.logger.info(f"Topology '{self.name}' is already provisioned")
                return

            self.logger.info(f"Enrolling IPA server {ipa.hostname} into {keycloak.hostname} by creating an IdP client")

            # Join IPA domain
            self.join_domain(client, ipa)

            # Create an IdP client
            keycloak.kclogin()
            keycloak.create_client("ipa_oidc_client", "IPA_Secret123")

            ipa.kinit()
            ipa.conn.run(
                f"ipa idp-add keycloak --provider keycloak --base-url {keycloak.hostname}:8443/auth "
                "--org master --client-id ipa_oidc_client --secret",
                input="IPA_Secret123",
            )

            # Backup so we can restore to this state after each test
            super().topology_setup()

    def topology_teardown(self, client: ClientHost, ipa: IPAHost, keycloak: KeycloakHost) -> None:
        if "gdm" not in client.features or not client.features["gdm"]:
            self.logger.info(f"Topology '{self.name}' teardown skipped because gdm feature not found on client")
            return

        self.logger.info(f"Un-enrolling IPA server {ipa.hostname} from {keycloak.hostname} by deleting the IdP client")
        keycloak.kclogin()
        keycloak.conn.run(
            "ID=$(/opt/keycloak/bin/kcadm.sh get clients -q clientId=ipa_oidc_client --fields=id|jq -r '.[0].id'); "
            "/opt/keycloak/bin/kcadm.sh delete clients/$ID"
        )

        ipa.kinit()
        ipa.conn.run("ipa idp-del keycloak")

        super().topology_teardown()


class MultiLDAPTopologyController(LDAPTopologyController):
    """
    LDAP Topology Controller with a second directory server instance.

    The second instance runs on the same host as the first one, under a
    different name so that SSSD treats the two as distinct servers, and is
    created and removed with the topology rather than with each test.

    Tests address it as ``ldap://master2.ldap.test:2389``, typically as
    ``ldap_backup_uri``. The instance starts out empty apart from its suffix
    entry, exactly like the primary one does, so a test that needs the second
    server to answer a lookup has to populate it first.
    """

    instance_name: str = "master2"
    """Name of the additional instance, also the first label of its hostname."""

    instance_port: int = 2389
    """LDAP port of the additional instance."""

    instance_secure_port: int = 2636
    """LDAPS port of the additional instance."""

    @BackupTopologyController.restore_vanilla_on_error
    def topology_setup(self, client: ClientHost, ldap: LDAPHost) -> None:
        if not self.provisioned:
            ldap.create_additional_instance(
                self.instance_name,
                hostname=f"{self.instance_name}.{ldap.domain}",
                port=self.instance_port,
                secure_port=self.instance_secure_port,
            )

        super().topology_setup(client, ldap)

    def topology_teardown(self, client: ClientHost, ldap: LDAPHost) -> None:
        if not self.provisioned:
            try:
                ldap.remove_additional_instance(self.instance_name)
            except Exception:
                # Leaving the instance behind only costs the next run a skipped
                # creation, it is not worth failing the teardown over, but it
                # should not pass unnoticed either.
                self.logger.warning(
                    f"Failed to remove 389ds instance '{self.instance_name}', it is left on the host",
                    exc_info=True,
                )

        super().topology_teardown()


class BigLDAPTopologyController(ProvisionedBackupTopologyController):
    """
    LDAP Topology Controller with large amount of users and large groups.
    """

    @BackupTopologyController.restore_vanilla_on_error
    def topology_setup(self, client: ClientHost, ldap: LDAPHost) -> None:
        super().topology_setup()

        ldap.stop()
        ldap.conn.run("dsctl `dsctl -l` bak2db largedata")
        ldap.start()

    def topology_teardown(self, client: ClientHost, ldap: LDAPHost) -> None:
        try:
            # Not a big deal if this fails; teardown will just take a long time
            # deleting the content one by one.
            ldap.stop()
            ldap.conn.run("dsctl `dsctl -l` bak2db base")
            ldap.start()
        except Exception:
            pass
        super().topology_teardown()
