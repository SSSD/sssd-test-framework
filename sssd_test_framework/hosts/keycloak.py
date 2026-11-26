"""Keycloak multihost host."""

from __future__ import annotations

import re
import time
from pathlib import PurePosixPath
from typing import Any

from pytest_mh.conn import ProcessError, ProcessLogLevel

from .base import BaseDomainHost, BaseLinuxHost

__all__ = [
    "KeycloakHost",
]


class KeycloakHost(BaseDomainHost, BaseLinuxHost):
    """
    Keycloak host object.

    Provides features specific for Keycloak server.

    This class adds ``config.adminpw`` multihost configuration option to set
    password of the Keycloak admin user so we run kcadm.sh commands to set
    options in Keycloak.

    .. code-block:: yaml
        :caption: Example multihost configuration
        :emphasize-lines: 4

        - hostname: master.keycloak.test
          role: keycloak
          config:
            adminpw: Secret123

    .. note::

        Full backup and restore is supported. However, the operation relies on
        ``kc.sh export`` and ``kc.sh import`` commands which can take several
        seconds to finish.
    """

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)

        self.adminpw = self.config.get("adminpw", "Secret123")

        self.client.setdefault("id_provider", "idp")
        self.client.setdefault("idp_type", f"keycloak:https://{self.hostname}:8443/auth/admin/realms/master/")
        self.client.setdefault("idp_client_id", "myclient")
        self.client.setdefault("idp_client_secret", "ClientSecret123")
        self.client.setdefault(
            "idp_token_endpoint", f"https://{self.hostname}:8443/auth/realms/master/protocol/openid-connect/token"
        )
        self.client.setdefault(
            "idp_userinfo_endpoint",
            f"https://{self.hostname}:8443/auth/realms/master/protocol/openid-connect/userinfo",
        )
        self.client.setdefault(
            "idp_device_auth_endpoint",
            f"https://{self.hostname}:8443/auth/realms/master/protocol/openid-connect/auth/device",
        )
        self.client.setdefault("idp_id_scope", "profile")
        self.client.setdefault("idp_auth_scope", "openid profile email")

    def kclogin(self) -> None:
        """
        Obtain ``admin`` user credentials for Keycloak.
        """
        for x in range(0, 20):
            try:
                str_error = None
                self.conn.exec(
                    [
                        "/opt/keycloak/bin/kcadm.sh",
                        "config",
                        "credentials",
                        "--server",
                        f"https://{self.hostname}:8443/auth/",
                        "--realm",
                        "master",
                        "--user",
                        "admin",
                        "--password",
                        self.adminpw,
                    ]
                )
            except ProcessError as err:
                str_error = str(err)

            if str_error:
                time.sleep(2)
            else:
                break

    def create_client(self, client_id: str, secret: str = "ClientSecret123") -> str:
        """
        Create a confidential Keycloak IdP client.

        The client is created with the OAuth 2.0 device authorization grant
        enabled. The ``kc-admin-api`` client scope is assigned when it exists
        and the client's service account is granted the roles required to search
        users and groups through the Keycloak REST API.

        .. note::

            This assumes an authenticated kcadm session is already active (see
            :meth:`kclogin`).

        :param client_id: Client id (``clientId``) to create.
        :type client_id: str
        :param secret: Client secret, defaults to ``"ClientSecret123"``.
        :type secret: str
        :return: Internal id (uuid) of the created client.
        :rtype: str
        """
        # First delete client if it exists
        result = self.conn.run(
            f"/opt/keycloak/bin/kcadm.sh get clients -q clientId={client_id} --fields=id|jq -r '.[0].id'",
            raise_on_error=False,
        )
        # Strip all whitespace then check if the returned string looks like a UUID
        client_id_num = "".join(result.stdout.split())
        if re.search(r"^[0-9a-f]{8}-[0-9a-f]{4}", client_id_num, re.IGNORECASE):
            self.logger.info(f"Keycloak already has a client named {client_id}. Removing.")
            self.conn.run(f"/opt/keycloak/bin/kcadm.sh delete clients/{client_id_num}")

        result = self.conn.run(
            "/opt/keycloak/bin/kcadm.sh create clients -i -r master "
            f'-b \'{{"clientId": "{client_id}", "clientAuthenticatorType": "client-secret", '
            f'"secret": "{secret}", "serviceAccountsEnabled": true, '
            f'"attributes": {{"oauth2.device.authorization.grant.enabled": "true"}}}}\' '
        )

        # Newer versions of Keycloak require the scope "kc-admin-api" to allow
        # access to the REST API for user and group searches. It is not set by
        # default and we set it if it is available.
        kc_admin_api_id = self.conn.run(
            "/opt/keycloak/bin/kcadm.sh get -r master "
            "client-scopes --fields id,name |jq -r '.[]|select(.name==\"kc-admin-api\")|.id'"
        )
        if kc_admin_api_id.stdout and result.stdout:
            self.conn.run(
                "/opt/keycloak/bin/kcadm.sh update -r master "
                f"clients/{result.stdout.strip()}/default-client-scopes/{kc_admin_api_id.stdout.strip()}"
            )

        self.conn.run(
            "/opt/keycloak/bin/kcadm.sh add-roles -r master "
            f"--cclientid account --rolename view-groups --uusername service-account-{client_id}"
        )
        self.conn.run(
            "/opt/keycloak/bin/kcadm.sh add-roles -r master "
            f"--cclientid master-realm --rolename view-users --uusername service-account-{client_id}"
        )
        self.conn.run(
            "/opt/keycloak/bin/kcadm.sh add-roles -r master "
            f"--cclientid master-realm --rolename query-users --uusername service-account-{client_id}"
        )
        self.conn.run(
            "/opt/keycloak/bin/kcadm.sh add-roles -r master "
            f"--cclientid master-realm --rolename query-groups --uusername service-account-{client_id}"
        )

        return result.stdout.strip()

    def start(self) -> None:
        self.svc.start("keycloak.service")

    def stop(self) -> None:
        self.svc.stop("keycloak.service")

    def backup(self) -> Any:
        """
        Backup all Keycloak server data.

        :return: Backup data.
        :rtype: Any
        """
        self.logger.info("Creating backup of Keycloak")

        cmd = self.conn.run(
            """
            set -ex

            function backup {
                if [ -d "$1" ] || [ -f "$1" ]; then
                    cp --force --archive "$1" "$2"
                fi
            }

            path=`mktemp -d`

            systemctl stop keycloak.service
            backup /opt/keycloak/conf "$path/keycloak-conf"
            backup /opt/keycloak/data "$path/keycloak-data"
            systemctl start keycloak.service

            echo $path
            """,
            log_level=ProcessLogLevel.Error,
        )

        return PurePosixPath(cmd.stdout_lines[-1].strip())

    def restore(self, backup_data: Any | None) -> None:
        """
        Restore all Keycloak server data to its original state.

        :return: Backup data.
        :rtype: Any
        """
        if backup_data is None:
            return

        if not isinstance(backup_data, PurePosixPath):
            raise TypeError(f"Expected PurePosixPath, got {type(backup_data)}")

        backup_path = str(backup_data)
        self.logger.info(f"Restoring Keycloak from {backup_path}")

        self.conn.run(
            f"""
            set -ex

            function restore {{
                rm --force --recursive "$2"
                if [ -d "$1" ] || [ -f "$1" ]; then
                    cp --force --archive "$1" "$2"
                fi
            }}

            systemctl stop keycloak.service
            restore "{backup_path}/keycloak-conf" /opt/keycloak/conf
            restore "{backup_path}/keycloak-data" /opt/keycloak/data
            systemctl start keycloak.service
            """,
            log_level=ProcessLogLevel.Error,
        )
