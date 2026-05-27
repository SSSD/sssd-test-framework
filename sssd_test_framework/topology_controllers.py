from __future__ import annotations

import re
import tempfile
import textwrap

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


def _set_client_hostname(client: ClientHost, domain: str) -> None:
    """
    Helper function to set client hostname consistently across topology controllers
    """
    short_hostname = client.conn.run("hostname").stdout.split(".")[0].strip()
    hostname = f"{short_hostname}.{domain}"
    client.fs.backup("/etc/hostname")
    client.fs.backup("/etc/hosts")
    client.conn.run(f"echo {hostname} > /etc/hostname")
    client.fs.write("/etc/hosts", client.fs.read("/etc/hosts").replace("client.test", hostname))

    # Change client hostname to match the domain
    client.logger.info(f"Changing hostname to {hostname}")
    client.conn.run(f"hostname {hostname}")


class ProvisionedBackupTopologyController(BackupTopologyController[SSSDMultihostConfig]):
    """
    Provide basic restore functionality for topologies.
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

    def join_domain(self, client: ClientHost, provider: IPAHost | ADHost | SambaHost):
        """
        Helper method for joining domains that are not already provisioned.  In some CI
        environments, the domain may already be joined before tests run.  These cases
        should be handled by the provisioned checks that run before the join_domain that
        like this:

            if self.provisioned:
                self.logger.info(f"Topology '{self.name}' is already provisioned")
                return

        And this is handled in the mhc.yaml config file under the "provisioned_topologies"
        section.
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
                uninstall_cmd = ["ipa-client-install", "--uninstall", "-U"]
                uninstall_input = None
                cmd_desc = "ipa-client-install --uninstall"
            else:
                uninstall_cmd = ["realm", "leave", "--unattended", provider.domain]
                uninstall_input = provider.adminpw
                cmd_desc = "realm leave"

            result = client.conn.exec(uninstall_cmd, input=uninstall_input, raise_on_error=False)
            if result.rc != 0:
                self.logger.info(f"Running {cmd_desc} failed with:\n{result.stdout}\n{result.stderr}")
                self.logger.info("Removing sssd.conf now")
                client.fs.backup("/etc/sssd/sssd.conf")
                client.fs.rm("/etc/sssd/sssd.conf")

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
    def topology_setup(self, client: ClientHost, ldap: LDAPHost) -> None:
        if self.provisioned:
            self.logger.info(f"Topology '{self.name}' is already provisioned")
            return

        # Run authselect select sssd at a minimum
        client.conn.run("authselect select sssd --force --backup multihost.backup")

        # Backup so we can restore to this state after each test
        super().topology_setup()


class LDAPKRB5TopologyController(LDAPTopologyController):
    """
    Bare LDAP + KDC topology (client + LDAP + KDC, **no NFS**).

    Central place for **LDAP + Kerberos** multihost setup beyond what
    :class:`LDAPTopologyController` does. Today this provisions the client's host
    principal keytab for GSSAPI; additional steps can be added here as LDAP/KRB5
    tests grow.

    Current setup:

    * Ensure ``host/<client fqdn>`` exists in the KDC database
    * Export it to a keytab on the KDC, copy to the client as ``/etc/krb5.keytab``
    * Set ``ldap_krb5_keytab`` on the LDAP provider client defaults (unless already set)

    """

    _KDC_KEYTAB_STAGING = "/root/.sssd-test-framework-host.keytab"
    _CLIENT_KEYTAB_PATH = "/etc/krb5.keytab"

    @staticmethod
    def _kadmin_local(kdc: KDCHost, command: str) -> ProcessResult:
        result = kdc.conn.exec(["kadmin.local", "-q", command])
        if len(result.stdout_lines) > 1:
            result.stdout_lines = result.stdout_lines[1:]
            result.stdout = "\n".join(result.stdout_lines)
        return result

    def _ensure_host_principal(self, kdc: KDCHost, principal: str) -> None:
        getp = self._kadmin_local(kdc, f'getprinc "{principal}"')
        # kadmin.local often returns exit code 0 even when the principal is missing
        # (error text only on stderr); do not rely on rc alone.
        combined = ((getp.stdout or "") + (getp.stderr or "")).lower()
        if "does not exist" in combined:
            self._kadmin_local(kdc, f'addprinc -randkey "{principal}"')
            return
        if getp.rc != 0:
            self._kadmin_local(kdc, f'addprinc -randkey "{principal}"')

    def _provision_client_host_keytab(self, client: ClientHost, ldap: LDAPHost, kdc: KDCHost) -> None:
        principal = f"host/{client.hostname}"
        self.logger.info(f"Provisioning host keytab for {principal} -> {self._CLIENT_KEYTAB_PATH}")

        self._ensure_host_principal(kdc, principal)

        kdc.conn.run(f"rm -f {self._KDC_KEYTAB_STAGING}", raise_on_error=False)
        self._kadmin_local(kdc, f'ktadd -k {self._KDC_KEYTAB_STAGING} -norandkey "{principal}"')

        with tempfile.NamedTemporaryFile() as tmp:
            kdc.fs.download(self._KDC_KEYTAB_STAGING, tmp.name)
            client.fs.upload(tmp.name, self._CLIENT_KEYTAB_PATH)

        kdc.conn.run(f"rm -f {self._KDC_KEYTAB_STAGING}", raise_on_error=False)
        client.conn.run(
            f"chmod 600 {self._CLIENT_KEYTAB_PATH} && chown root:root {self._CLIENT_KEYTAB_PATH}",
            raise_on_error=False,
        )

        ldap.client.setdefault("ldap_krb5_keytab", self._CLIENT_KEYTAB_PATH)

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

        self._provision_client_host_keytab(client, ldap, kdc)
        super().topology_setup()


class IPATopologyController(ProvisionedBackupTopologyController):
    """
    IPA Topology Controller.
    """

    @BackupTopologyController.restore_vanilla_on_error
    def topology_setup(self, client: ClientHost, ipa: IPAHost) -> None:

        _set_client_hostname(client, ipa.domain)

        client.fs.backup("/etc/resolv.conf")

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
        _set_client_hostname(client, provider.domain)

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
        _set_client_hostname(client, ipa.domain)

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

        # First delete client if it exists
        result = keycloak.conn.run(
            "/opt/keycloak/bin/kcadm.sh get clients -q clientId=myclient --fields=id|jq -r '.[0].id'",
            raise_on_error=False,
        )
        # Strip all whitespace then check if the returned string looks like a UUID
        client_id = "".join(result.stdout.split())
        if re.search(r"^[0-9a-f]{8}-[0-9a-f]{4}", client_id, re.IGNORECASE):
            self.logger.info("Keycloak already has a client named myclient. Removing.")
            keycloak.conn.run(f"/opt/keycloak/bin/kcadm.sh delete clients/{client_id}")

        keycloak.conn.run(
            "/opt/keycloak/bin/kcadm.sh create clients -r master "
            '-b \'{"clientId": "myclient", "clientAuthenticatorType": "client-secret", '
            '"secret": "ClientSecret123", "serviceAccountsEnabled": true, '
            '"attributes": {"oauth2.device.authorization.grant.enabled": "true"}}\' '
        )
        keycloak.conn.run(
            "/opt/keycloak/bin/kcadm.sh add-roles -r master "
            "--cclientid account --rolename view-groups --uusername service-account-myclient"
        )
        keycloak.conn.run(
            "/opt/keycloak/bin/kcadm.sh add-roles -r master "
            "--cclientid master-realm --rolename view-users --uusername service-account-myclient"
        )
        keycloak.conn.run(
            "/opt/keycloak/bin/kcadm.sh add-roles -r master "
            "--cclientid master-realm --rolename query-users --uusername service-account-myclient"
        )
        keycloak.conn.run(
            "/opt/keycloak/bin/kcadm.sh add-roles -r master "
            "--cclientid master-realm --rolename query-groups --uusername service-account-myclient"
        )

        # Backup so we can restore to this state after each test
        super().topology_setup()


class GDMTopologyController(ProvisionedBackupTopologyController):
    """
    GDM EIdP Topology Controller.
    """

    @BackupTopologyController.restore_vanilla_on_error
    def topology_setup(self, client: ClientHost, ipa: IPAHost, keycloak: KeycloakHost) -> None:
        _set_client_hostname(client, ipa.domain)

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

        # First delete client if it exists
        result = keycloak.conn.run(
            "/opt/keycloak/bin/kcadm.sh get clients -q clientId=ipa_oidc_client --fields=id|jq -r '.[0].id'",
            raise_on_error=False,
        )
        # Strip all whitespace then check if the returned string looks like a UUID
        client_id = "".join(result.stdout.split())
        if re.search(r"^[0-9a-f]{8}-[0-9a-f]{4}", client_id, re.IGNORECASE):
            self.logger.info("Keycloak already has a client named ipa_oidc_client. Removing.")
            keycloak.conn.run(f"/opt/keycloak/bin/kcadm.sh delete clients/{client_id}")

        keycloak.conn.run(
            "/opt/keycloak/bin/kcadm.sh create clients -r master "
            '-b \'{"clientId": "ipa_oidc_client", "clientAuthenticatorType": "client-secret", '
            '"secret": "IPA_Secret123", "serviceAccountsEnabled": true, '
            '"redirectUris" : [ "https://ipa-ca.ipa.test/ipa/idp/*" ], '
            '"webOrigins" : [ "https://ipa-ca.ipa.test" ],'
            '"attributes": {"oauth2.device.authorization.grant.enabled": "true"}}\' '
        )

        ipa.kinit()

        # Check if IPA entry for Keycloak already exists and delete
        result = ipa.conn.run("ipa idp-show keycloak", raise_on_error=False)
        if result.rc == 0:
            self.logger.info("IPA already enrolled in keycloak. Removing.")
            ipa.conn.run("ipa idp-del keycloak")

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
        ldap.stop()
        ldap.conn.run("dsctl `dsctl -l` bak2db largedata")
        ldap.start()

        super().topology_setup()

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
