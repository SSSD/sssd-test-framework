"""LDAP multihost host."""

from __future__ import annotations

import textwrap
from typing import Any, NamedTuple

import ldap
from ldap.ldapobject import ReconnectLDAPObject
from pytest_mh.conn import ProcessLogLevel

from ..utils.ldap import LDAPUtils
from .base import BaseLDAPDomainHost, BaseLinuxHost
from .kdc import KDCHost

__all__ = [
    "LDAPHost",
]


class AdditionalInstance(NamedTuple):
    """Connection details of an instance created at runtime."""

    port: int
    """LDAP port the instance listens on."""

    suffix: str
    """Naming context the instance was created with."""


class LDAPHost(BaseLDAPDomainHost, BaseLinuxHost):
    """
    LDAP host object.

    Provides features specific to native directory server like 389ds.

    .. note::

        Full backup and restore is supported, including any additional
        instances created with :func:`create_additional_instance`.
    """

    DEFAULT_INSTANCE: str = "localhost"
    """Key used for the instance that the host was provisioned with."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)

        self._features: dict[str, bool] | None = None
        self._ldap_service_name = self.config.get("ldap_service_name", "dirsrv@localhost.service")
        self._ldap_cert_dir = self.config.get("ldap_cert_dir", "/var/data/certs")
        self._additional_instances: dict[str, AdditionalInstance] = {}
        self.__additional_conns: dict[str, ReconnectLDAPObject] = {}
        self.extra_naming_contexts: set[str] = set()
        """Additional naming contexts created for tests (multi-suffix rootDSE)."""

        # Additional client configuration
        self.client.setdefault("id_provider", "ldap")
        self.client.setdefault("ldap_uri", f"ldap://{self.hostname}")

        # Use different default for domain
        if "domain" not in self.config and "dns_discovery_domain" in self.client:
            self.domain = self.client["dns_discovery_domain"]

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

        result = self.conn.run(
            """
            set -ex

            grep -r "passkey" /etc/dirsrv/ &> /dev/null && echo "passkey" || :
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

    def create_additional_instance(
        self,
        name: str,
        *,
        hostname: str,
        port: int,
        secure_port: int,
        suffix: str | None = None,
    ) -> None:
        """
        Create, configure and start an additional 389ds instance on this host.

        The primary instance is provisioned when the host image is built, this
        only ever adds further instances alongside it.

        The instance shares the host's bind credentials and TLS certificate, so
        it can be used as a second, distinct LDAP server in failover topologies.
        SSSD keys its failover server list on the hostname, therefore ``hostname``
        must differ from the primary instance's name for the two to be treated
        as separate servers, even though they share an address.

        The operation is idempotent, an existing instance of the same name is
        left untouched.

        This is meant to be called from a topology controller, so that the
        instance is shared by every test in the topology instead of being paid
        for per test. See
        :class:`~sssd_test_framework.topology_controllers.MultiLDAPTopologyController`
        for the implementation used by ``KnownTopology.MultiLDAP``, and
        subclass it to change the instance name or ports rather than calling
        this directly.

        :param name: Instance name, the resulting unit is ``dirsrv@<name>.service``.
        :type name: str
        :param hostname: Fully qualified name the instance is reachable under.
        :type hostname: str
        :param port: LDAP port.
        :type port: int
        :param secure_port: LDAPS port.
        :type secure_port: int
        :param suffix: Naming context, defaults to the primary instance's suffix.
        :type suffix: str | None, optional
        """
        if suffix is None:
            suffix = self.naming_context

        self.logger.info(f"Creating 389ds instance '{name}' on {self.hostname} as {hostname}:{port}")

        self.conn.run(
            textwrap.dedent(f"""
            set -ex

            # Nothing to do if the instance already exists.
            if dsctl -l | grep -qx 'slapd-{name}'; then
                exit 0
            fi

            # The extra ports are not part of ldap_port_t, so a confined
            # ns-slapd cannot bind them until they are labelled, and they must
            # be opened in the firewall. Both are skipped where the tooling is
            # absent or inactive, such as containers run with SELinux disabled.
            if command -v semanage > /dev/null && selinuxenabled 2> /dev/null; then
                for extra_port in {port} {secure_port}; do
                    semanage port -a -t ldap_port_t -p tcp "$extra_port" 2> /dev/null \
                        || semanage port -m -t ldap_port_t -p tcp "$extra_port"
                done
            fi

            # Permanent, because the instance has to outlive the individual
            # tests and pytest_mh's Firewalld utility reloads firewalld in its
            # per test setup and teardown, which drops runtime only rules.
            if command -v firewall-cmd > /dev/null && firewall-cmd --state > /dev/null 2>&1; then
                firewall-cmd --permanent --add-port={port}/tcp --add-port={secure_port}/tcp
                firewall-cmd --reload
            fi

            cat > '/root/{name}.inf' <<EOF
            [general]
            config_version = 2
            full_machine_name = {hostname}

            [slapd]
            instance_name = {name}
            port = {port}
            secure_port = {secure_port}
            root_dn = {self.binddn}
            root_password = {self.bindpw}

            [backend-userroot]
            suffix = {suffix}
            create_suffix_entry = True
            EOF

            dscreate from-file '/root/{name}.inf'

            # Share the primary instance's certificate. It carries the alias as a
            # subjectAltName, so TLS to the second name passes hostname validation.
            dsconf '{name}' security ca-certificate add --file '{self._ldap_cert_dir}/ca.crt' --name 'sssd-ca'
            dsconf '{name}' security ca-certificate set-trust-flags 'sssd-ca' --flags 'CT,,'

            ARGS=
            # Workaround for https://github.com/389ds/389-ds-base/issues/7470
            if dsctl '{name}' tls import-server-key-cert --help 2>&1 | grep -q -- '--nickname'; then
                ARGS='--nickname Server-Cert'
            fi
            dsctl '{name}' tls import-server-key-cert $ARGS \
                '{self._ldap_cert_dir}/{self.hostname}.crt' '{self._ldap_cert_dir}/{self.hostname}.key'

            systemctl restart 'dirsrv@{name}.service'

            # The unit returning does not mean the instance is already
            # answering, wait for it so that callers and the modify below do
            # not race against startup. The final search is unguarded on
            # purpose, so that an instance that never comes up fails here
            # rather than somewhere less obvious.
            for _ in $(seq 30); do
                ldapsearch -x -H 'ldap://localhost:{port}' -b '' -s base > /dev/null 2>&1 && break
                sleep 1
            done
            ldapsearch -x -H 'ldap://localhost:{port}' -b '' -s base > /dev/null
            """),
            log_level=ProcessLogLevel.Error,
        )

        self._additional_instances[name] = AdditionalInstance(port=port, suffix=suffix)

        # Match the primary instance, which grants anonymous read access, and
        # the aci added by the LDAP role's setup, which only ever reaches the
        # default instance over its own connection.
        # Sent as two separate modifies under -c, rather than one modify with
        # two values, so that an aci that is already present does not abort the
        # request and leave the other one unapplied.
        result = self.conn.run(
            f"""ldapmodify -c -D '{self.binddn}' -w '{self.bindpw}' -H 'ldap://localhost:{port}' -x""",
            input=(
                f"dn: {suffix}\n"
                "changetype: modify\n"
                "add: aci\n"
                'aci: (targetattr=*)(version 3.0; acl "Enable anyone read"; '
                'allow (read, search, compare)(userdn="ldap:///anyone");)\n'
                "\n"
                f"dn: {suffix}\n"
                "changetype: modify\n"
                "add: aci\n"
                'aci: (targetattr="userpassword")(version 3.0; acl "pwp test"; '
                'allow (all) userdn="ldap:///self";)\n'
            ),
            log_level=ProcessLogLevel.Error,
            raise_on_error=False,
        )

        # The aci is already there if the instance is being reused, anything
        # else is a real failure and must not pass silently.
        if result.rc != 0 and "Type or value exists" not in result.stderr:
            result.throw()

    def remove_additional_instance(self, name: str) -> None:
        """
        Stop and remove an instance created by :func:`create_additional_instance`.

        Also drops the firewall rule and SELinux port label that
        :func:`create_additional_instance` added, so the host is left as it was
        found. The operation is idempotent, removing a non existent instance is
        a no-op.

        Called from a topology controller's teardown, see
        :class:`~sssd_test_framework.topology_controllers.MultiLDAPTopologyController`.

        :param name: Instance name.
        :type name: str
        """
        self.logger.info(f"Removing 389ds instance '{name}' from {self.hostname}")

        self._additional_instances.pop(name, None)
        self.__additional_conns.pop(name, None)

        self.conn.run(
            textwrap.dedent(f"""
            set -ex

            dse='/etc/dirsrv/slapd-{name}/dse.ldif'
            extra_ports=
            if [ -f "$dse" ]; then
                # Recover the ports from the instance itself so the host is
                # left as it was found, rather than trusting the caller to
                # pass the same values again.
                extra_ports=$(sed -n 's/^nsslapd-\\(secure\\)\\?[Pp]ort: *//p' "$dse" | sort -u)
            fi

            if dsctl -l | grep -qx 'slapd-{name}'; then
                dsctl '{name}' remove --do-it
            fi

            rm --force '/root/{name}.inf'

            for extra_port in $extra_ports; do
                if command -v firewall-cmd > /dev/null && firewall-cmd --state > /dev/null 2>&1; then
                    firewall-cmd --permanent --remove-port="$extra_port"/tcp || :
                fi

                # Only removes a locally added label, entries that come from
                # the base policy are left alone.
                if command -v semanage > /dev/null && selinuxenabled 2> /dev/null; then
                    semanage port -d -t ldap_port_t -p tcp "$extra_port" 2> /dev/null || :
                fi
            done

            if [ -n "$extra_ports" ] \
                && command -v firewall-cmd > /dev/null && firewall-cmd --state > /dev/null 2>&1; then
                firewall-cmd --reload
            fi
            """),
            log_level=ProcessLogLevel.Error,
        )

    def remove_backup(self, backup_data: Any | None) -> None:
        """
        Remove backup data from the host.

        :param backup_data: Backup data.
        :type backup_data: Any | None
        """
        # Nothing to do since we store backup in memory
        pass

    def start(self) -> None:
        self.svc.start(self._ldap_service_name)
        self.wait_until_online()

    def stop(self) -> None:
        self.svc.stop(self._ldap_service_name)

    def wait_until_online(self, port: int = 389, timeout: int = 30) -> None:
        """
        Block until a directory server instance accepts connections.

        ``systemctl start`` returns before 389ds is ready to answer, so
        anything that restarts an instance has to wait for it, otherwise the
        next operation, including this host's own :func:`restore`, can race
        against startup.

        :param port: Port to probe, defaults to 389.
        :type port: int, optional
        :param timeout: How long to wait in seconds, defaults to 30.
        :type timeout: int, optional
        :raises TimeoutError: If the instance is not available in time.
        """
        result = self.conn.run(
            f"""
            for _ in $(seq {timeout}); do
                ldapsearch -x -H 'ldap://localhost:{port}' -b '' -s base > /dev/null 2>&1 && exit 0
                sleep 1
            done
            exit 1
            """,
            log_level=ProcessLogLevel.Error,
            raise_on_error=False,
        )

        if result.rc != 0:
            raise TimeoutError(f"Directory server on port {port} did not come up within {timeout} seconds")

    def enable_gssapi(
        self,
        kdc: KDCHost,
        keytab_path: str = "/etc/dirsrv/ds.keytab",
        proxy_cn: str = "sssd-gssapi",
        mapping_cn: str = "SSSD service principals",
    ) -> None:
        """
        Make the directory server a SASL GSSAPI target.

        :param kdc: KDC host that holds the service principal.
        :type kdc: KDCHost
        :param keytab_path: Path of the directory server keytab, defaults to '/etc/dirsrv/ds.keytab'
        :type keytab_path: str
        :param proxy_cn: CN of the proxy entry the service principals are mapped to, defaults to 'sssd-gssapi'
        :type proxy_cn: str
        :param mapping_cn: CN of the SASL mapping, defaults to 'SSSD service principals'
        :type mapping_cn: str
        """
        directory = LDAPUtils(self)
        mapping_dn = f"cn={mapping_cn},cn=mapping,cn=sasl,cn=config"
        principal = f"ldap/{self.hostname}"

        # The KDC database is restored to its original state at the end of a
        # test session, which drops the service principal, while the changes
        # on the directory server persist. Everything is set up again unless
        # both the principal and the SASL mapping are in place.
        try:
            directory.conn.search_s(mapping_dn, ldap.SCOPE_BASE)
            mapping_exists = True
        except ldap.NO_SUCH_OBJECT:
            mapping_exists = False

        if mapping_exists and kdc.principal_exists(principal):
            self.logger.info(f"SASL GSSAPI is already enabled on {self.hostname}")
            return

        service = self._ldap_service_name
        instance = service.partition("@")[2].removesuffix(".service")
        self.logger.info(f"Enabling SASL GSSAPI on {self.hostname} for {principal}")

        kdc.create_keytab(principal, self, keytab_path)
        self.fs.chown(keytab_path, user="dirsrv", group="dirsrv")
        self.fs.chmod("600", keytab_path)
        self.conn.run(f"restorecon -F {keytab_path}", raise_on_error=False)

        # Optional EnvironmentFile read by dirsrv@.service.
        envfile = f"/etc/sysconfig/dirsrv-{instance}" if instance else "/etc/sysconfig/dirsrv"
        self.conn.run(f"echo 'KRB5_KTNAME={keytab_path}' > {envfile}")

        # ns-slapd looks the SASL plugin up by application name, both names are needed.
        self.conn.run(
            f"mkdir -p /etc/sasl2 && "
            f"printf 'mech_list: GSSAPI EXTERNAL PLAIN LOGIN\\nkeytab: {keytab_path}\\n' "
            f"> /etc/sasl2/slapd.conf && cp /etc/sasl2/slapd.conf /etc/sasl2/ns-slapd.conf"
        )

        # The bind principal is mapped to a proxy entry that is kept out of the
        # suffixes the tests populate.
        proxy_dn = f"cn={proxy_cn},{self.naming_context}"
        try:
            directory.add(
                proxy_dn,
                {
                    "objectClass": ["top", "organizationalRole"],
                    "cn": proxy_cn,
                    "description": "SASL GSSAPI mapping target owned by the test framework",
                },
            )
        except ldap.ALREADY_EXISTS:
            pass

        try:
            directory.add(
                mapping_dn,
                {
                    "objectClass": ["top", "nsSaslMapping"],
                    "cn": mapping_cn,
                    "nsSaslMapRegexString": "^host/.*$",
                    "nsSaslMapBaseDNTemplate": proxy_dn,
                    "nsSaslMapFilterTemplate": "(objectclass=*)",
                    "nsSaslMapPriority": 10,
                },
            )
        except ldap.ALREADY_EXISTS:
            pass

        self.svc.restart(service)
        self.wait_until_online()

    def backup(self) -> Any:
        """
        Backup all directory server data.

        Full backup of ``cn=config``, every naming context (including any extra
        suffixes), mapping-tree entries, and backend instances is performed for
        the primary instance. Additional instances created via
        :func:`create_additional_instance` are backed up separately.

        :return: Backup data.
        :rtype: Any
        """
        self.logger.info("Creating backup of LDAP server")

        backup: dict[str, dict] = {self.DEFAULT_INSTANCE: self._ldap_state()}
        for name, instance in self._additional_instances.items():
            backup[name] = self.__backup_conn(self.instance_conn(name), instance.suffix)

        return backup

    def instance_conn(self, name: str) -> ReconnectLDAPObject:
        """
        Get a bound connection to an instance created by
        :func:`create_additional_instance`.

        :param name: Instance name.
        :type name: str
        :raises ValueError: If the instance is not known to this host.
        :return: Bound connection to the instance.
        :rtype: ReconnectLDAPObject
        """
        if name not in self._additional_instances:
            raise ValueError(f"Unknown additional instance: {name}")

        if name not in self.__additional_conns:
            host = getattr(self.conn, "host", self.hostname)
            instance = self._additional_instances[name]
            self.__additional_conns[name] = self.open_ldap_conn(f"ldap://{host}:{instance.port}")

        return self.__additional_conns[name]

    def __backup_conn(self, conn: ReconnectLDAPObject, suffix: str) -> dict:
        """
        Read the state of a single instance over the given connection.

        :param conn: Connection to the instance.
        :type conn: ReconnectLDAPObject
        :param suffix: Naming context of that instance, which is not
            necessarily the one the host was provisioned with.
        :type suffix: str
        :return: Backup data for that instance.
        :rtype: dict
        """
        data = conn.search_s(suffix, ldap.SCOPE_SUBTREE)
        config = conn.search_s("cn=config", ldap.SCOPE_BASE)
        nc = conn.search_s(suffix, ldap.SCOPE_BASE, attrlist=["aci"])

        dct = self.ldap_result_to_dict(data)
        dct.update(self.ldap_result_to_dict(config))
        dct.update(self.ldap_result_to_dict(nc))

        return dct

    def restore(self, backup_data: Any | None) -> None:
        """
        Restore directory server data.

        Current directory server content in ``cn=config``, naming contexts,
        mapping trees, and backends is modified to its original data. Extra
        naming contexts created during a test are removed because they are
        absent from the backup.

        :return: Backup data.
        :rtype: Any
        """
        if backup_data is None:
            return

        self.logger.info("Restoring LDAP server from memory")

        if not isinstance(backup_data, dict):
            raise TypeError(f"Expected dict, got {type(backup_data)}")

        for name, instance_backup in backup_data.items():
            if name == self.DEFAULT_INSTANCE:
                self.__restore_default_instance(instance_backup)
                continue

            instance = self._additional_instances[name]
            self.__restore_conn(self.instance_conn(name), instance_backup, instance.suffix)

        self.extra_naming_contexts.clear()

    def __restore_default_instance(self, backup_data: dict) -> None:
        """Restore the primary instance including extra naming contexts."""
        data = self._ldap_state()

        for dn, attrs in reversed(data.items()):
            if dn in backup_data:
                original_attrs = backup_data[dn]
                modlist = ldap.modlist.modifyModlist(attrs, original_attrs)
                modlist = self.__filter_modlist(dn, modlist)
                if modlist:
                    self.ldap_conn.modify_s(dn, modlist)

        # Delete records that were added (deepest entries first; drop suffix
        # data before mapping-tree/backend config that references it).
        to_delete = [dn for dn in data if dn not in backup_data]
        to_delete.sort(key=self._restore_delete_key)
        for dn in to_delete:
            try:
                self.ldap_conn.delete_s(dn)
            except ldap.NO_SUCH_OBJECT:
                continue

        for dn, attrs in backup_data.items():
            if dn not in data:
                self.ldap_conn.add_s(dn, list(attrs.items()))

    def __restore_conn(self, conn: ReconnectLDAPObject, backup_data: dict, suffix: str) -> None:
        """
        Restore a single instance to the state captured by :func:`backup`.

        :param conn: Connection to the instance.
        :type conn: ReconnectLDAPObject
        :param backup_data: Backup data for that instance.
        :type backup_data: dict
        :param suffix: Naming context of that instance.
        :type suffix: str
        """
        data = conn.search_s(suffix, ldap.SCOPE_SUBTREE)
        config = conn.search_s("cn=config", ldap.SCOPE_BASE)
        nc = conn.search_s(suffix, ldap.SCOPE_BASE, attrlist=["aci"])

        data = self.ldap_result_to_dict(data)
        data.update(self.ldap_result_to_dict(config))
        data.update(self.ldap_result_to_dict(nc))

        for dn, attrs in reversed(data.items()):
            if dn in backup_data:
                original_attrs = backup_data[dn]
                modlist = ldap.modlist.modifyModlist(attrs, original_attrs)
                modlist = self.__filter_modlist(dn, modlist)
                if modlist:
                    conn.modify_s(dn, modlist)

        for dn, attrs in reversed(data.items()):
            if dn not in backup_data:
                conn.delete_s(dn)
                continue

        for dn, attrs in backup_data.items():
            if dn not in data:
                conn.add_s(dn, list(attrs.items()))

    def _backup_naming_contexts(self) -> set[str]:
        """Naming contexts included in backup/restore (default, tracked, rootDSE)."""
        contexts = {self.naming_context, *self.extra_naming_contexts}
        try:
            result = self.ldap_conn.search_s("", ldap.SCOPE_BASE, attrlist=["namingContexts"])
        except ldap.LDAPError:
            return contexts

        if not result:
            return contexts

        _, attrs = result[0]
        for key, values in attrs.items():
            if key.lower() == "namingcontexts":
                contexts.update(v.decode("utf-8") for v in values)
        return contexts

    def _ldap_state(self) -> dict[str, dict[str, list[bytes]]]:
        """
        Snapshot LDAP entries covered by backup/restore.

        Includes every naming context, ``cn=config``, mapping-tree children, and
        backend instances so extra suffixes created during a test are visible to
        restore and removed when absent from the backup.
        """
        dct: dict[str, dict[str, list[bytes]]] = {}

        for nc in self._backup_naming_contexts():
            try:
                data = self.ldap_conn.search_s(nc, ldap.SCOPE_SUBTREE)
                dct.update(self.ldap_result_to_dict(data))
                nc_aci = self.ldap_conn.search_s(nc, ldap.SCOPE_BASE, attrlist=["aci"])
                dct.update(self.ldap_result_to_dict(nc_aci))
            except ldap.NO_SUCH_OBJECT:
                continue

        config = self.ldap_conn.search_s("cn=config", ldap.SCOPE_BASE)
        dct.update(self.ldap_result_to_dict(config))

        for base, scope in (
            ("cn=mapping tree,cn=config", ldap.SCOPE_ONELEVEL),
            ("cn=ldbm database,cn=plugins,cn=config", ldap.SCOPE_SUBTREE),
        ):
            try:
                entries = self.ldap_conn.search_s(base, scope)
                dct.update(self.ldap_result_to_dict(entries))
            except ldap.NO_SUCH_OBJECT:
                continue

        return dct

    @staticmethod
    def _restore_delete_key(dn: str) -> tuple[int, int, str]:
        """Sort key: suffix data, then mapping tree, then backends; deeper first."""
        dn_l = dn.lower()
        if "cn=mapping tree,cn=config" in dn_l:
            phase = 1
        elif "cn=ldbm database,cn=plugins,cn=config" in dn_l:
            phase = 2
        elif dn_l == "cn=config" or dn_l.endswith(",cn=config"):
            phase = 3
        else:
            phase = 0
        return (phase, -dn.count(","), dn)

    def __filter_modlist(self, dn: str, modlist: list) -> list:
        """
        Remove special items that can not be modified from ``modlist``.

        :param dn: Object's DN.
        :type dn: str
        :param modlist: LDAP modlist.
        :type modlist: list
        :return: Filtered modlist.
        :rtype: list
        """
        if dn != "cn=config":
            return modlist

        result = []
        for op, attr, value in modlist:
            # We are not allowed to touch these
            if attr.startswith("nsslapd"):
                continue

            result.append((op, attr, value))

        return result
