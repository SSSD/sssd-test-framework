"""Testing authentications and authorization mechanisms."""

from __future__ import annotations

from configparser import ConfigParser
from datetime import datetime
from enum import Enum
from typing import Any

from pytest_mh import MultihostHost, MultihostUtility
from pytest_mh.conn import Connection, ProcessLogLevel, ProcessResult
from pytest_mh.utils.fs import LinuxFileSystem

from ..misc.errors import ExpectScriptError
from ..misc.globals import test_venv_bin
from .idp import IdpAuthenticationUtils

__all__ = [
    "AuthenticationUtils",
    "KerberosAuthenticationUtils",
    "SSHAuthenticationUtils",
    "SUAuthenticationUtils",
    "SudoAuthenticationUtils",
]

DEFAULT_AUTHENTICATION_TIMEOUT: int = 60
"""Default timeout for authentication failure."""


def _get_idp_provider_name(fs: LinuxFileSystem, idp_provider: str | None = None) -> str:
    """
    Determine IdP provider name from parameter or host configuration.

    :param fs: Linux file system used to read the SSSD configuration.
    :type fs: LinuxFileSystem
    :param idp_provider: Optional explicit provider name ('keycloak' or 'entra_id')
    :type idp_provider: str | None
    :return: Provider name (defaults to 'keycloak')
    :rtype: str
    """
    if idp_provider:
        return idp_provider.lower()

    # Try to auto-detect from host configuration
    # idp_type format: "keycloak:https://..." or "entra_id:https://..." or just "entra_id"
    try:
        # Check if this is a ClientHost with idp_type configured
        sssd_conf = fs.read("/etc/sssd/sssd.conf")
        config = ConfigParser(interpolation=None)
        config.read_string(sssd_conf)
        for domain in config["sssd"]["domains"].replace(" ", "").split(","):
            if config.has_section(f"domain/{domain}") and config[f"domain/{domain}"]["idp_type"]:
                idp_type = config[f"domain/{domain}"]["idp_type"]
                if idp_type.startswith("keycloak:") or idp_type == "keycloak":
                    return "keycloak"
                elif idp_type.startswith("entra_id:") or idp_type == "entra_id":
                    return "entra_id"
    except (AttributeError, KeyError):
        pass

    # Default to keycloak for backward compatibility
    return "keycloak"


class PasskeyAuthenticationUseCases(Enum):
    """
    Authentication methods for passkey authentication.
    """

    PASSKEY_PIN = 0
    PASSKEY_PIN_AND_PROMPTS = 1
    PASSKEY_PROMPTS_NO_PIN = 2
    PASSKEY_NO_PIN_NO_PROMPTS = 3
    PASSKEY_FALLBACK_TO_PASSWORD = 4


class AuthenticationUtils(MultihostUtility[MultihostHost]):
    """
    Methods for testing various authentication and authorization mechanisms.

    It executes commands on remote host in order to test authentication and
    authorization via su, ssh, sudo and kerberos.

    .. note::

        Since the authentication via su and ssh command can be mostly done via
        the same mechanisms (like password or two-factor authentication), it
        implements the same API. Therefore you can test su and ssh in the same
        test case through parametrization.

        .. code-block:: python
            :caption: Example

            @pytest.mark.topology(KnownTopologyGroup.AnyProvider)
            @pytest.mark.parametrize('method', ['su', 'ssh'])
            def test_example(client: Client, provider: GenericProvider, method: str):
                ldap.user('tuser').add(password='Secret123')

                client.sssd.start()
                assert client.auth.parametrize(method).password('tuser', 'Secret123')
    """

    def __init__(self, host: MultihostHost, fs: LinuxFileSystem) -> None:
        """
        :param host: Remote host.
        :type host: MultihostHost
        :param fs: File system utils.
        :type fs: LinuxFileSystem
        """
        super().__init__(host)

        self.fs: LinuxFileSystem = fs
        """File system utils."""

        self.su: SUAuthenticationUtils = SUAuthenticationUtils(host, fs)
        """
        Test authentication and authorization via su.

        .. code-block:: python
            :caption: Example usage

            @pytest.mark.topology(KnownTopology.LDAP)
            def test_example(client: Client, ldap: LDAP):
                ldap.user('tuser').add(password='Secret123')

                client.sssd.start()
                assert client.auth.su.password('tuser', 'Secret123')
        """

        self.sudo: SudoAuthenticationUtils = SudoAuthenticationUtils(host)
        """
        Test authentication and authorization via sudo.

        .. code-block:: python
            :caption: Example usage

            @pytest.mark.topology(KnownTopology.LDAP)
            def test_example(client: Client, ldap: LDAP):
                u = ldap.user('tuser').add(password='Secret123')
                ldap.sudorule('allow_ls').add(user=u, host='ALL', command='/bin/ls')

                client.sssd.common.sudo()
                client.sssd.start()

                assert client.auth.sudo.list('tuser', 'Secret123', expected=['(root) /bin/ls'])
                assert client.auth.sudo.run('tuser', 'Secret123', command='/bin/ls /root')
        """

        self.ssh: SSHAuthenticationUtils = SSHAuthenticationUtils(host, fs)
        """
        Test authentication and authorization via ssh.

        .. code-block:: python
            :caption: Example usage

            @pytest.mark.topology(KnownTopology.LDAP)
            def test_example(client: Client, ldap: LDAP):
                ldap.user('tuser').add(password='Secret123')

                client.sssd.start()
                assert client.auth.ssh.password('tuser', 'Secret123')
        """

        self.passwd: PasswdUtils = PasswdUtils(host)
        """
        Change authentication tokens with passwd tool

        .. code-block:: python
            :caption: Example usage

            @pytest.mark.topology(KnownTopology.LDAP)
            def test_example(client: Client, ldap: LDAP):
                ldap.user('tuser').add(password='Secret123')
                # Change the ACI record so that users can change their password
                ldap.aci.add(
                    '(targetattr="userpassword")(version 3.0; acl "pwp test"; allow (all) userdn="ldap:///self";)'
                )

                client.sssd.start()
                assert client.auth.passwd.password('tuser', 'Secret123', 'New_password123')
        """

        self.idp: IdpAuthenticationUtils = IdpAuthenticationUtils(host, fs)
        """
        Authenticate to External Identity Providers
        """

    def parametrize(self, method: str) -> SUAuthenticationUtils | SSHAuthenticationUtils:
        """
        Return authentication tool based on the method. The method can be
        either ``su`` or ``ssh``.

        :param method: ``su`` or ``ssh``
        :type method: str
        :raises ValueError: If invalid method is specified.
        :return: Authentication tool.
        :rtype: HostSU | HostSSH
        """

        allowed = ["su", "ssh"]
        if method not in allowed:
            raise ValueError(f"Unknown method {method}, choose from {allowed}.")

        return getattr(self, method)

    def kerberos(self, ssh: Connection | None = None) -> KerberosAuthenticationUtils:
        """
        Test authentication and authorization via Kerberos.

        .. code-block:: python
            :caption: Example usage

            @pytest.mark.topology(KnownTopology.LDAP)
            def test_example(client: Client, ldap: LDAP, kdc: KDC):
                ldap.user('tuser').add()
                kdc.principal('tuser').add()

                client.sssd.common.krb5_auth(kdc)
                client.sssd.start()

                with client.ssh('tuser', 'Secret123') as ssh:
                    with client.auth.kerberos(ssh) as krb:
                        assert krb.has_tgt(kdc.realm)

        :param ssh: SSH connection for the target user.
        :type ssh: Connection
        :return: Kerberos authentication object.
        :rtype: KerberosAuthenticationUtils
        """
        return KerberosAuthenticationUtils(self.host, self.fs, ssh)


class SUAuthenticationUtils(MultihostUtility[MultihostHost]):
    """
    Methods for testing authentication and authorization via su.
    """

    def __init__(self, host: MultihostHost, fs: LinuxFileSystem) -> None:
        """
        :param host: Multihost host.
        :type host: MultihostHost
        :param fs: Linux File system.
        :type fs: LinuxFileSystem.
        """

        super().__init__(host)
        self.fs: LinuxFileSystem = fs

    def password_with_output(self, username: str, password: str) -> tuple[int, int, str, str]:
        """
        Call ``su - $username`` and authenticate the user with password and captures standard output and error.

        :param username: Username.
        :type username: str
        :param password: User password.
        :type password: str
        :return: Tuple containing [return code, command code, stdout, stderr].
        :rtype: Tuple[int, int, str, str]
        """

        result = self.host.conn.expect_nobody(
            rf"""
            # Disable debug output
            # exp_internal 0

            proc exitmsg {{ msg code }} {{
                # Close spawned program, if we are in the prompt
                catch close

                # Wait for the exit code
                lassign [wait] pid spawnid os_error_flag rc

                puts ""
                puts "expect result: $msg"
                puts "expect exit code: $code"
                puts "expect spawn exit code: $rc"
                exit $code
            }}

            # It takes some time to get authentication failure
            set timeout {DEFAULT_AUTHENTICATION_TIMEOUT}
            set prompt "\n.*\[#\$>\] $"

            spawn su - "{username}"

            expect {{
                "Password:" {{send "{password}\n"}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                -re $prompt {{exitmsg "Password authentication successful" 0}}
                "Authentication failure" {{exitmsg "Authentication failure" 1}}
                "su: Permission denied" {{exitmsg "Permission denied" 2}}
                "Current Password:" {{exitmsg "Password change requested" 3 }}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            exitmsg "Unexpected code path" 203
        """,
            verbose=False,
        )

        if result.rc > 200:
            raise ExpectScriptError(result.rc)

        expect_data = result.stdout_lines[-3:]

        # Get command exit code.
        cmdrc = int(expect_data[2].split(":")[1].strip())

        # Alter stdout, first line is spawned command, the last three are our expect output.
        stdout = "\n".join(result.stdout_lines[1:-3])

        return result.rc, cmdrc, stdout, result.stderr

    def password(self, username: str, password: str) -> bool:
        """
        SSH to the remote host and authenticate the user with password.

        :param username: Username.
        :type username: str
        :param password: User password.
        :type password: str
        :return: True if authentication was successful, False otherwise.
        :rtype: bool
        """
        rc, _, _, _ = self.password_with_output(username, password)
        return rc == 0

    def password_idp(
        self, username: str, password: str, idp_provider: str | None = None, use_fully_qualified_names: str = "true"
    ) -> bool:
        """
        Call ``su - $username`` and authenticate the user with External IdP using OAuth device flow.

        This method initiates SU authentication which triggers an OAuth device authorization grant flow.
        The SU output will contain a verification URL with device code embedded. This method spawns the
        IdP login script to complete browser-based authentication, then completes the SU login.

        :param username: Username.
        :type username: str
        :param password: IdP user password for browser authentication.
        :type password: str
        :param idp_provider: Optional IdP provider name ('keycloak' or 'entra_id'). Auto-detected if not specified.
        :type idp_provider: str | None
        :param use_fully_qualified_names: Option to use fully qualified user names. Defaults to "true".
        :type use_fully_qualified_names: str
        :return: True if authentication was successful, False otherwise.
        :rtype: bool
        """
        # Determine IdP provider and script
        provider = _get_idp_provider_name(self.fs, idp_provider)
        script_name = f"idp_login_{provider}.py"

        idp_user = username
        sut_user = username

        if use_fully_qualified_names.lower() != "true":
            sut_user = username.split("@")[0]

        if provider == "keycloak":
            idp_user = username.split("@")[0]

        result = self.host.conn.expect_nobody(
            rf"""
            # Disable debug output
            exp_internal 0

            proc exitmsg {{ msg code }} {{
                # Close spawned program, if we are in the prompt
                catch close

                puts ""
                puts "expect result: $msg"
                puts "expect exit code: $code"
                exit $code
            }}

            # Longer timeout for device flow
            set timeout 120
            set prompt "\n.*\[#\$>\] $"
            log_user 1
            log_file /tmp/expect_idp_su.log

            # Spawn SU process
            spawn su - "{sut_user}"
            set ID_su $spawn_id

            # Capture device flow output (URL with device code embedded, wrapped in quotes)
            # Expected format: Authenticate at "https://...?user_code=CODE".
            expect {{
                -i $ID_su -re {{Authenticate at "(.+)"\.}} {{}}
                -i $ID_su -re {{Authenticate with PIN "(.+)" at "(.+)"\.}} {{}}
                -i $ID_su timeout {{exitmsg "No device flow output received" 201}}
                -i $ID_su eof {{exitmsg "Unexpected end of file before device flow" 202}}
            }}

            if {{ "{provider}" == "entra_id"}} {{
                set device_code $expect_out(1,string)
                puts "Device Code: $device_code"
                set verification_uri $expect_out(2,string)
                puts "Verification URI: $verification_uri"
            }} else {{
                set verification_uri $expect_out(1,string)
                puts "Verification URI: $verification_uri"
            }}

            # Spawn the IdP login script (provider-specific). The password is no
            # longer passed on the command line; it is sent over the script's
            # stdin below so it never appears in the SUT process listing.
            if {{"{provider}" == "entra_id"}} {{
                # EntraID requires the device code as a separate argument
                spawn {test_venv_bin}/{script_name} $verification_uri $device_code {idp_user}
            }} else {{
                # Keycloak and others use the uri + username format
                spawn {test_venv_bin}/{script_name} $verification_uri {idp_user}
            }}
            set ID_idp $spawn_id

            # Disable echo on the login script's pty so the password we send is
            # not echoed back into stdout / the expect log, then feed it on stdin.
            stty -echo < $spawn_out(slave,name)
            send -i $ID_idp -- "{password}\r"

            # Wait for IdP authentication to complete
            expect {{
                -i $ID_idp eof {{puts "IdP authentication complete"}}
                -i $ID_idp timeout {{exitmsg "IdP authentication timeout" 203}}
            }}

            # Get the exit code of the IdP script
            lassign [wait -i $ID_idp] pid spawnid os_error_flag idp_rc
            if {{$idp_rc != 0}} {{
                exitmsg "IdP authentication failed" 1
            }}

            # Wait for the OAuth server to process the authorization
            # The server needs time to propagate the authorization grant
            sleep 5

            # Send Enter to continue SU after successful browser auth
            send -i $ID_su "\n"

            # Wait for SU authentication result
            expect {{
                -i $ID_su -re $prompt {{exitmsg "SU IdP authentication successful" 0}}
                -i $ID_su "Authentication failure" {{exitmsg "Authentication failure" 1}}
                -i $ID_su "su: Permission denied" {{exitmsg "Permission denied" 2}}
                -i $ID_su timeout {{exitmsg "Unexpected output after device flow" 201}}
                -i $ID_su eof {{exitmsg "Unexpected end of file" 202}}
            }}

            exitmsg "Unexpected code path" 203
            """,
            verbose=False,
            # The expect script carries the IdP password (sent on the login
            # script's stdin), so suppress logging of the script to keep the
            # password out of the test logs.
            log_level=ProcessLogLevel.Error,
        )

        if result.rc > 200:
            raise ExpectScriptError(result.rc)

        expect_data = result.stdout_lines[-3:]
        cmdrc = int(expect_data[2].split(":")[1].strip())
        self.host.logger.info("================ IdP SU authentication output ===================")
        self.host.logger.info(f"STDOUT:\n{result.stdout}")
        self.host.logger.info("=================")
        self.host.logger.info(f"STDERR:\n{result.stderr}")
        self.host.logger.info("===================================================================")

        return cmdrc == 0

    def password_expired_with_output(
        self, username: str, password: str, new_password: str
    ) -> tuple[int, int, str, str]:
        """
        Call ``su - $username`` and authenticate the user with password, expect that the password
        is expired and change it to the new password and captures standard output and error.

        :param username: Username.
        :type username: str
        :param password: Old, expired user password.
        :type password: str
        :param new_password: New user password.
        :type new_password: str
        :return: Tuple containing [return code, command code, stdout, stderr].
        :rtype: Tuple[int, int, str, str]
        """
        result = self.host.conn.expect_nobody(
            rf"""
            # Disable debug output
            # exp_internal 0

            proc exitmsg {{ msg code }} {{
                # Close spawned program, if we are in the prompt
                catch close

                # Wait for the exit code
                lassign [wait] pid spawnid os_error_flag rc

                puts ""
                puts "expect result: $msg"
                puts "expect exit code: $code"
                puts "expect spawn exit code: $rc"
                exit $code
            }}

            # It takes some time to get authentication failure
            set timeout {DEFAULT_AUTHENTICATION_TIMEOUT}
            set prompt "\n.*\[#\$>\] $"
            log_user 1
            log_file /tmp/expect.log

            spawn su - "{username}"

            expect {{
                "Password:" {{send "{password}\n"}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                "Password expired. Change your password now." {{ }}
                -re $prompt {{exitmsg "Authentication succeeded without password change" 2}}
                "Authentication failure" {{exitmsg "Authentication failure" 1}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                "Current Password:" {{send "{password}\n"}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                "New password:" {{send "{new_password}\n"}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                "Retype new password:" {{send "{new_password}\n"}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                -re $prompt {{exitmsg "Password change was successful" 0}}
                "Please make sure the password meets the complexity constraints." {{exitmsg "Complexity failure" 1}}
                "Password too short" {{exitmsg "Complexity failure" 1}}
                "Password is too short" {{exitmsg "Complexity failure" 1}}
                "Failed to update password" {{exitmsg "Password change failed" 1}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            exitmsg "Unexpected code path" 203
        """,
            verbose=False,
        )

        if result.rc > 200:
            raise ExpectScriptError(result.rc)

        expect_data = result.stdout_lines[-3:]

        # Get command exit code.
        cmdrc = int(expect_data[2].split(":")[1].strip())

        # Alter stdout, first line is spawned command, the last three are our expect output.
        stdout = "\n".join(result.stdout_lines[1:-3])

        return result.rc, cmdrc, stdout, result.stderr

    def password_expired(self, username: str, password: str, new_password: str) -> bool:
        """
        Call ``su - $username`` and authenticate the user with password, expect
        that the password is expired and change it to the new password.

        :param username: Username.
        :type username: str
        :param password: Old, expired user password.
        :type password: str
        :param new_password: New user password.
        :type new_password: str
        :return: True if password change is successful.
        :rtype: bool
        """
        rc, _, _, _ = self.password_expired_with_output(username, password, new_password)
        return rc == 0

    def passkey_with_output(
        self,
        **kwargs,
    ) -> tuple[int, int, str, str]:
        """wrapper for passkey_with_output methods"""
        if "virt_type" in kwargs and kwargs["virt_type"] == "vfido":
            del kwargs["virt_type"]
            return self.vfido_passkey_with_output(**kwargs)
        else:
            return self.umockdev_passkey_with_output(**kwargs)

    def passkey(
        self,
        **kwargs,
    ) -> bool:
        """wrapper for passkey methods"""
        if "virt_type" in kwargs and kwargs["virt_type"] == "vfido":
            del kwargs["virt_type"]
            return self.vfido_passkey(**kwargs)
        else:
            return self.umockdev_passkey(**kwargs)

    def umockdev_passkey_with_output(
        self,
        *,
        username: str,
        device: str,
        ioctl: str,
        script: str,
        pin: str | int | None = None,
        interactive_prompt: str = "Insert your passkey device, then press ENTER.",
        touch_prompt: str = "Please touch the device.",
        command: str = "exit 0",
        auth_method: PasskeyAuthenticationUseCases = PasskeyAuthenticationUseCases.PASSKEY_PIN,
    ) -> tuple[int, int, str, str]:
        """
        Call ``su - $username`` and authenticate the user with passkey.

        :param username: Username
        :type username: str
        :param device: Path to local umockdev device file.
        :type device: str
        :param ioctl: Path to local umockdev ioctl file.
        :type ioctl: str
        :param script: Path to local umockdev script file
        :type script: str
        :param pin: Passkey PIN, defaults to None
        :type pin: str | int | None
        :param interactive_prompt: Interactive prompt, defaults to "Insert your passkey device, then press ENTER."
        :type interactive_prompt: str
        :param touch_prompt: Touch prompt, defaults to "Can you touch this device"
        :type touch_prompt: str
        :param command: Command executed after user is authenticated, defaults to "exit 0"
        :type command: str
        :param auth_method: Authentication method, defaults to PasskeyAuthenticationUseCases.PASSKEY_WITH_PIN
        :type auth_method: PasskeyAuthenticationUseCases
        :return: Tuple containing [return code, command code, stdout, stderr].
        :rtype: Tuple[int, int, str, str]
        """
        self.fs.backup("/usr/libexec/sssd/passkey_child")
        self.fs.copy("/usr/libexec/sssd/passkey_child", "/usr/libexec/sssd/passkey_child.orig")

        device_path = self.fs.upload_to_tmp(device, mode="a=r")
        ioctl_path = self.fs.upload_to_tmp(ioctl, mode="a=r")
        script_path = self.fs.upload_to_tmp(script, mode="a=r")

        match auth_method:
            case (PasskeyAuthenticationUseCases.PASSKEY_PIN, PasskeyAuthenticationUseCases.PASSKEY_PIN_AND_PROMPTS):
                if pin is None:
                    raise ValueError(f"PIN is required for {str(auth_method)}")
            case (
                PasskeyAuthenticationUseCases.PASSKEY_PROMPTS_NO_PIN,
                PasskeyAuthenticationUseCases.PASSKEY_FALLBACK_TO_PASSWORD,
                PasskeyAuthenticationUseCases.PASSKEY_NO_PIN_NO_PROMPTS,
            ):
                if pin is not None:
                    raise ValueError(f"PIN is not required for {str(auth_method)}")

        run_su = self.fs.mktmp(
            rf"""
                #!/bin/bash
                set -ex
                echo '#!/bin/bash' > /usr/libexec/sssd/passkey_child
                echo -n 'export ' >> /usr/libexec/sssd/passkey_child
                env | grep ^UMOCKDEV_ >> /usr/libexec/sssd/passkey_child
                echo -n 'export ' >> /usr/libexec/sssd/passkey_child
                printf "LD_PRELOAD=$LD_PRELOAD\n" >> /usr/libexec/sssd/passkey_child
                echo 'exec /usr/libexec/sssd/passkey_child.orig $@' >> /usr/libexec/sssd/passkey_child
                chmod 755 /usr/libexec/sssd/passkey_child
                chmod -R a+rwx $UMOCKDEV_DIR

                su --shell /bin/sh nobody -c "su - '{username}' -c '{command}'"
                """,
            mode="a=rx",
        )

        playback_umockdev = self.fs.mktmp(
            rf"""
            #!/bin/bash

            LD_PRELOAD=/opt/random.so umockdev-run \
                --device '{device_path}' \
                --ioctl '/dev/hidraw1={ioctl_path}' \
                --script '/dev/hidraw1={script_path}' \
                -- '{run_su}'
            """,
            mode="a=rx",
        )

        result = self.host.conn.expect(
            rf"""
            # Disable debug output
            # exp_internal 0

            proc exitmsg {{ msg code }} {{
                # Close spawned program, if we are in the prompt
                catch close

                # Wait for the exit code
                lassign [wait] pid spawnid os_error_flag rc

                puts ""
                puts "expect result: $msg"
                puts "expect exit code: $code"
                puts "expect spawn exit code: $rc"
                exit $code
            }}

            # It takes some time to get authentication failure
            set timeout {DEFAULT_AUTHENTICATION_TIMEOUT}
            set prompt "\n.*\[#\$>\] $"
            set command "{command}"
            set auth_method "{auth_method}"

            spawn "{playback_umockdev}"

            # If the authentication method set without entering the PIN, it will directly ask
            # prompt, if we set prompting options in sssd.conf it will ask interactive and touch prompt.

            if {{ ($auth_method eq "{PasskeyAuthenticationUseCases.PASSKEY_NO_PIN_NO_PROMPTS}")
                || ($auth_method eq "{PasskeyAuthenticationUseCases.PASSKEY_PROMPTS_NO_PIN}") }}  {{
                expect {{
                    "{interactive_prompt}*" {{ send -- "\n" }}
                    timeout {{exitmsg "Unexpected output" 201 }}
                    eof {{exitmsg "Unexpected end of file" 202 }}
                }}
                # If prompt options are set
                if {{ ($auth_method eq "{PasskeyAuthenticationUseCases.PASSKEY_PROMPTS_NO_PIN}") }} {{
                    expect {{
                        "{touch_prompt}*" {{ send -- "\n" }}
                        timeout {{exitmsg "Unexpected output" 201 }}
                        eof {{exitmsg "Unexpected end of file" 202 }}
                    }}
                }}
            }}

            # If authentication method set with PIN, after interactive prompt always ask to Enter the PIN.
            # If PIN is correct with prompt options in sssd.conf it will ask interactive and touch prompt.
            # If we press Enter key for PIN, sssd will fallback to next auth method, here it will ask
            # for Password.

            if {{ ($auth_method eq "{PasskeyAuthenticationUseCases.PASSKEY_PIN}")
                || ($auth_method eq "{PasskeyAuthenticationUseCases.PASSKEY_PIN_AND_PROMPTS}")
                || ($auth_method eq "{PasskeyAuthenticationUseCases.PASSKEY_FALLBACK_TO_PASSWORD}")}} {{
                expect {{
                    "{interactive_prompt}*" {{ send -- "\n" }}
                    timeout {{exitmsg "Unexpected output" 201 }}
                    eof {{exitmsg "Unexpected end of file" 202 }}
                }}
                expect {{
                    "Enter PIN:*" {{send -- "{pin}\r"}}
                    timeout {{exitmsg "Unexpected output" 201}}
                    eof {{exitmsg "Unexpected end of file" 202}}
                }}
                if {{ ($auth_method eq "{PasskeyAuthenticationUseCases.PASSKEY_FALLBACK_TO_PASSWORD}") }} {{
                    expect {{
                        "Password:*" {{send -- "Secret123\r"}}
                        timeout {{exitmsg "Unexpected output" 201}}
                        eof {{exitmsg "Unexpected end of file" 202}}
                    }}
                }}
                if {{ ($auth_method eq "{PasskeyAuthenticationUseCases.PASSKEY_PIN_AND_PROMPTS}") }} {{
                    expect {{
                        "{touch_prompt}*" {{ send -- "\n" }}
                        timeout {{exitmsg "Unexpected output" 201 }}
                        eof {{exitmsg "Unexpected end of file" 202 }}
                    }}
                }}
            }}

            expect {{
                "Authentication failure" {{exitmsg "Authentication failure" 1}}
                eof {{exitmsg "Password authentication successful" 0}}
                timeout {{exitmsg "Unexpected output" 201}}
            }}

            exitmsg "Unexpected code path" 203
            """,
            verbose=False,
        )

        self.fs.restore("/usr/libexec/sssd/passkey_child")

        if result.rc > 200:
            raise ExpectScriptError(result.rc)

        expect_data = result.stdout_lines[-3:]

        # Get command exit code.
        cmdrc = int(expect_data[2].split(":")[1].strip())

        # Alter stdout, first line is spawned command, the last three are our expect output.
        stdout = "\n".join(result.stdout_lines[1:-3])

        return result.rc, cmdrc, stdout, result.stderr

    def umockdev_passkey(
        self,
        *,
        username: str,
        device: str,
        ioctl: str,
        script: str,
        pin: str | int | None = None,
        command: str = "exit 0",
    ) -> bool:
        """
        Call ``su - $username`` and authenticate the user with passkey.

        :param username: Username
        :type username: str
        :param pin: Passkey PIN.
        :type pin: str | int
        :param device: Path to local umockdev device file.
        :type device: str
        :param ioctl: Path to local umockdev ioctl file.
        :type ioctl: str
        :param script: Path to local umockdev script file
        :type script: str
        :return: Generated passkey mapping string.
        :rtype: str
        :param command: Command executed after user is authenticated, defaults to "exit 0"
        :type command: str
        :return: True if authentication was successful, False otherwise.
        :rtype: bool
        """
        rc, _, _, _ = self.umockdev_passkey_with_output(
            username=username, pin=pin, device=device, ioctl=ioctl, script=script, command=command
        )
        return rc == 0

    def vfido_passkey_with_output(
        self,
        *,
        username: str,
        pin: str | int | None,
        interactive_prompt: str = "Insert your passkey device, then press ENTER.",
        touch_prompt: str = "Please touch the device.",
        command: str = "exit 0",
        auth_method: PasskeyAuthenticationUseCases = PasskeyAuthenticationUseCases.PASSKEY_PIN,
    ) -> tuple[int, int, str, str]:
        """
        Call ``su - $username`` and authenticate the user with vfido passkey

        :param username: Username
        :type username: str
        :param pin: Passkey PIN, defaults to None
        :type pin: str | int | None
        :param interactive_prompt: Interactive prompt, defaults to "Insert your passkey device, then press ENTER."
        :type interactive_prompt: str
        :param touch_prompt: Touch prompt, defaults to "Please touch the device."
        :type touch_prompt: str
        :param command: Command executed after user is authenticated, defaults to "exit 0"
        :type command: str
        :param auth_method: Authentication method, defaults to PasskeyAuthenticationUseCases.PASSKEY_PIN
        :type auth_method: PasskeyAuthenticationUseCases
        :return: Tuple containing [return code, command code, stdout, stderr].
        :rtype: Tuple[int, int, str, str]
        """

        match auth_method:
            # SSSD currently always requests PIN prompt for PASSKEY_FALLBACK_TO_PASSWORD scenario,
            # even when the configuration doesn't require one. This may change in future SSSD versions.
            case (
                PasskeyAuthenticationUseCases.PASSKEY_PIN
                | PasskeyAuthenticationUseCases.PASSKEY_PIN_AND_PROMPTS
                | PasskeyAuthenticationUseCases.PASSKEY_FALLBACK_TO_PASSWORD
            ):
                if pin is None:
                    raise ValueError(f"PIN is required for {str(auth_method)}")
            case (
                PasskeyAuthenticationUseCases.PASSKEY_PROMPTS_NO_PIN
                | PasskeyAuthenticationUseCases.PASSKEY_NO_PIN_NO_PROMPTS
            ):
                if pin is not None:
                    raise ValueError(f"PIN is not required for {str(auth_method)}")

        run_su = self.fs.mktmp(
            rf"""
                #!/bin/bash
                set -ex
                su --shell /bin/sh nobody -c "su - '{username}' -c '{command}'"
                """,
            mode="a=rx",
        )

        result = self.host.conn.expect(
            rf"""
            # Disable debug output
            # exp_internal 0

            proc exitmsg {{ msg code }} {{
                # Close spawned program, if we are in the prompt
                catch close

                # Wait for the exit code
                lassign [wait] pid spawnid os_error_flag rc

                puts ""
                puts "expect result: $msg"
                puts "expect exit code: $code"
                puts "expect spawn exit code: $rc"
                exit $code
            }}

            # It takes some time to get authentication failure
            set timeout {DEFAULT_AUTHENTICATION_TIMEOUT}
            set prompt "\n.*\[#\$>\] $"
            set command "{command}"
            set auth_method "{auth_method}"

            spawn "{run_su}"
            set ID_su $spawn_id

            # Phase 1: all methods start with interactive prompt
            expect {{
                -i $ID_su -re "{interactive_prompt}*" {{ send -i $ID_su "\n" }}
                -i $ID_su timeout {{exitmsg "Unexpected output" 201 }}
                -i $ID_su eof {{exitmsg "Unexpected end of file" 202 }}
            }}

            # Phase 2: PIN-based methods need PIN prompt
            if {{ ($auth_method eq "{PasskeyAuthenticationUseCases.PASSKEY_PIN}")
                || ($auth_method eq "{PasskeyAuthenticationUseCases.PASSKEY_PIN_AND_PROMPTS}")
                || ($auth_method eq "{PasskeyAuthenticationUseCases.PASSKEY_FALLBACK_TO_PASSWORD}")}} {{
                expect {{
                    -i $ID_su -re "Enter PIN:*" {{send -i $ID_su "{pin}\r"}}
                    -i $ID_su timeout {{exitmsg "Unexpected output" 207}}
                    -i $ID_su eof {{exitmsg "Unexpected end of file" 208}}
                }}
            }}

            # Password fallback method needs password prompt
            if {{ ($auth_method eq "{PasskeyAuthenticationUseCases.PASSKEY_FALLBACK_TO_PASSWORD}") }} {{
                expect {{
                    -i $ID_su -re "Password:*" {{send -i $ID_su "Secret123\r"}}
                    -i $ID_su timeout {{exitmsg "Unexpected output" 209}}
                    -i $ID_su eof {{exitmsg "Unexpected end of file" 210}}
                }}
            }}

            # Phase 3: handle touch prompts (for methods that show them)
            if {{ ($auth_method eq "{PasskeyAuthenticationUseCases.PASSKEY_PROMPTS_NO_PIN}")
                || ($auth_method eq "{PasskeyAuthenticationUseCases.PASSKEY_PIN_AND_PROMPTS}") }} {{
                # Wait for touch prompt to appear and acknowledge it
                expect {{
                    -i $ID_su -re "{touch_prompt}*" {{
                        # Touch prompt appeared - send Enter to acknowledge it
                        send -i $ID_su "\n"
                    }}
                    -i $ID_su timeout {{exitmsg "Unexpected output" 203 }}
                    -i $ID_su eof {{exitmsg "Unexpected end of file" 204 }}
                }}
            }}

            # Phase 4: Device touch
            # IPA backend lookups can take longer than 2s, especially for
            # the 3rd+ user in sequential auth tests on fedora-43/rawhide.
            sleep 5
            spawn {test_venv_bin}/vfido_touch
            set ID_touch $spawn_id

            expect {{
                -i $ID_touch eof {{}}
                -i $ID_touch timeout {{}}
            }}

            # Phase 5: Wait for authentication completion
            expect {{
                -i $ID_su -re "Authentication failure" {{
                    exitmsg "Authentication failure" 1
                }}
                -i $ID_su eof {{
                    exitmsg "Passkey authentication successful" 0
                }}
                -i $ID_su timeout {{
                    exitmsg "Unexpected output" 213
                }}
            }}

            exitmsg "Unexpected code path" 220
            """,
            verbose=False,
        )

        if result.rc > 200:
            raise ExpectScriptError(result.rc)

        expect_data = result.stdout_lines[-3:]

        # Get command exit code.
        cmdrc = int(expect_data[2].split(":")[1].strip())

        # Alter stdout, first line is spawned command, the last three are our expect output.
        stdout = "\n".join(result.stdout_lines[1:-3])

        return result.rc, cmdrc, stdout, result.stderr

    def vfido_passkey(
        self,
        *,
        username: str,
        pin: str | int | None = None,
        command: str = "exit 0",
    ) -> bool:
        """
        Call ``su - $username`` and authenticate the user with passkey.

        :param username: Username
        :type username: str
        :param pin: Passkey PIN.
        :type pin: str | int | None
        :param command: Command executed after user is authenticated, defaults to "exit 0"
        :type command: str
        :return: True if authentication was successful, False otherwise.
        :rtype: bool
        """
        rc, _, _, _ = self.vfido_passkey_with_output(username=username, pin=pin, command=command)
        return rc == 0

    def smartcard_with_output(
        self, username: str, pin: str, *, num_certs: int = 1, cert_selection: int = 1
    ) -> ProcessResult:
        """
        Wait for the user to become resolvable then authenticate via ``su`` with the smart card PIN.

        :param username: Username.
        :type username: str
        :param pin: Smart card PIN.
        :type pin: str
        :param num_certs: Number of certificates that map to the user, defaults to 1.
        :type num_certs: int, optional
        :param cert_selection: Index of the certificate to select when multiple are present, defaults to 1.
        :type cert_selection: int, optional
        :return: Result of the ``su`` command.
        :rtype: ProcessResult
        """
        su_input = f"{cert_selection}\n{pin}" if num_certs > 1 else pin
        return self.host.conn.run(
            f"su - {username} -c 'su - {username} -c whoami'",
            input=su_input,
            raise_on_error=False,
        )

    def smartcard(self, username: str, pin: str, *, num_certs: int = 1, cert_selection: int = 1) -> bool:
        """
        Wait for the user to become resolvable then authenticate via ``su`` with the smart card PIN.

        :param username: Username.
        :type username: str
        :param pin: Smart card PIN.
        :type pin: str
        :param num_certs: Number of certificates that map to the user, defaults to 1.
        :type num_certs: int, optional
        :param cert_selection: Index of the certificate to select when multiple are present, defaults to 1.
        :type cert_selection: int, optional
        :return: True if authentication was successful, False otherwise.
        :rtype: bool
        """
        result = self.smartcard_with_output(username, pin, num_certs=num_certs, cert_selection=cert_selection)
        return result.rc == 0 and "PIN" in result.stderr and username in result.stdout

    def vlock_smartcard_with_output(self, username: str, pin: str, wrong_pin: str = "wrongpin") -> ProcessResult:
        """
        Log in as ``username`` via ``su -l``, lock the terminal with ``vlock``, enter a wrong PIN
        to confirm rejection, then enter the correct PIN to unlock the screen.

        :param username: Username.
        :type username: str
        :param pin: Correct smart card PIN.
        :type pin: str
        :param wrong_pin: Incorrect PIN entered first to verify it is rejected, defaults to "wrongpin".
        :type wrong_pin: str, optional
        :return: Result of the expect script.
        :rtype: ProcessResult
        """
        return self.host.conn.expect(
            rf"""
            proc exitmsg {{ msg code }} {{
                catch close
                lassign [wait] pid spawnid os_error_flag rc
                puts ""
                puts "expect result: $msg"
                puts "expect exit code: $code"
                puts "expect spawn exit code: $rc"
                exit $code
            }}

            set timeout {DEFAULT_AUTHENTICATION_TIMEOUT}
            spawn su -l {username}

            expect {{
                "$ " {{ }}
                timeout {{exitmsg "No shell prompt after su" 201}}
                eof {{exitmsg "Unexpected end of file after su" 202}}
            }}

            send "vlock\r"

            expect {{
                "PIN for" {{send "{wrong_pin}\r"}}
                timeout {{exitmsg "No PIN prompt from vlock" 201}}
                eof {{exitmsg "Unexpected end of file during vlock" 202}}
            }}

            expect {{
                "PIN for" {{send "{pin}\r"}}
                "$ " {{exitmsg "vlock unlocked with wrong PIN" 1}}
                timeout {{exitmsg "No re-prompt after wrong PIN" 201}}
                eof {{exitmsg "Unexpected end of file after wrong PIN" 202}}
            }}

            expect {{
                "$ " {{exitmsg "vlock unlock successful" 0}}
                timeout {{exitmsg "Timeout after vlock unlock" 201}}
                eof {{exitmsg "Unexpected end of file after vlock" 202}}
            }}

            exitmsg "Unexpected code path" 203
            """,
            verbose=False,
        )

    def vlock_smartcard(self, username: str, pin: str, wrong_pin: str = "wrongpin") -> bool:
        """
        Log in as ``username`` via ``su -l``, lock the terminal with ``vlock``, enter a wrong PIN
        to confirm rejection, then enter the correct PIN to unlock the screen.

        :param username: Username.
        :type username: str
        :param pin: Correct smart card PIN.
        :type pin: str
        :param wrong_pin: Incorrect PIN entered first to verify it is rejected, defaults to "wrongpin".
        :type wrong_pin: str, optional
        :return: True if the vlock unlock was successful, False otherwise.
        :rtype: bool
        """
        result = self.vlock_smartcard_with_output(username, pin, wrong_pin=wrong_pin)
        return result.rc == 0


class SSHAuthenticationUtils(MultihostUtility[MultihostHost]):
    """
    Methods for testing authentication and authorization via ssh.
    """

    def __init__(self, host: MultihostHost, fs: LinuxFileSystem) -> None:
        """
        :param host: Multihost host.
        :type host: MultihostHost
        :param fs: Linux File system.
        :type fs: LinuxFileSystem.
        """

        super().__init__(host)

        self.fs: LinuxFileSystem = fs

        self.opts = "-o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no"
        """SSH CLI options."""

        self.passwd: SSHPasswdUtils = SSHPasswdUtils(host)
        """
        Change password via SSH session using passwd command.
        """

    def password_with_output(
        self, username: str, password: str, hostname: str = "localhost"
    ) -> tuple[int, int, str, str]:
        """
        SSH to the remote host and authenticate the user with password and captures standard output and error.

        :param username: Username.
        :type username: str
        :param password: User password.
        :type password: str
        :param hostname: The hostname to connect to.
        :type hostname: str
        :return: Tuple containing [except return code, command exit code, stdout, stderr].
        :rtype: Tuple[int, int, str, str]
        """

        result = self.host.conn.expect_nobody(
            rf"""
            # Disable debug output
            exp_internal 0

            proc exitmsg {{ msg code }} {{
                # Close spawned program, if we are in the prompt
                catch close

                # Wait for the exit code
                lassign [wait] pid spawnid os_error_flag rc

                puts ""
                puts "expect result: $msg"
                puts "expect exit code: $code"
                puts "expect spawn exit code: $rc"
                exit $code
            }}

            # It takes some time to get authentication failure
            set timeout {DEFAULT_AUTHENTICATION_TIMEOUT}
            set prompt "\n.*\[#\$>\] $"
            log_user 1
            log_file /tmp/expect.log

            spawn ssh {self.opts} \
                -o PreferredAuthentications=password \
                -o NumberOfPasswordPrompts=1 \
                -l "{username}" "{hostname}"

            expect {{
                "password:" {{send "{password}\n"}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                -re $prompt {{exitmsg "Password authentication successful" 0}}
                "{username}@{hostname}: Permission denied" {{exitmsg "Authentication failure" 1}}
                "Connection closed by * port *" {{exitmsg "Connection closed" 2}}
                "Current Password:" {{exitmsg "Password change requested" 3 }}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            exitmsg "Unexpected code path" 203
            """,
            verbose=False,
        )

        if result.rc > 200:
            raise ExpectScriptError(result.rc)

        expect_data = result.stdout_lines[-3:]

        # Get command exit code.
        cmdrc = int(expect_data[2].split(":")[1].strip())

        # Alter stdout, first line is spawned command, the last three are our expect output.
        stdout = "\n".join(result.stdout_lines[1:-3])

        return result.rc, cmdrc, stdout, result.stderr

    def password(self, username: str, password: str, hostname: str = "localhost") -> bool:
        """
        SSH to the remote host and authenticate the user with password.

        :param username: Username.
        :type username: str
        :param password: User password.
        :type password: str
        :param hostname: The hostname to connect to.
        :type hostname: str
        :return: True if authentication was successful, False otherwise.
        :rtype: bool
        """
        rc, _, _, _ = self.password_with_output(username, password, hostname)
        return rc == 0

    def password_idp(
        self,
        username: str,
        password: str,
        hostname: str = "localhost",
        idp_provider: str | None = None,
        use_fully_qualified_names: str = "True",
    ) -> bool:
        """
        SSH to the remote host and authenticate the user with External IdP using OAuth device flow.

        This method initiates SSH authentication which triggers an OAuth device authorization grant flow.
        The SSH output will contain a verification URL with device code embedded. This method spawns the
        IdP login script to complete browser-based authentication, then completes the SSH login.

        :param username: Username.
        :type username: str
        :param password: IdP user password for browser authentication.
        :type password: str
        :param hostname: The hostname to connect to.
        :type hostname: str
        :param idp_provider: Optional IdP provider name ('keycloak' or 'entra_id'). Auto-detected if not specified.
        :type idp_provider: str | None
        :param use_fully_qualified_names: Option to use fully qualified user names. Defaults to True.
        :type use_fully_qualified_names: str
        :return: True if authentication was successful, False otherwise.
        :rtype: bool
        """
        # Determine IdP provider and script
        provider = _get_idp_provider_name(self.fs, idp_provider)
        script_name = f"idp_login_{provider}.py"

        idp_user = username
        sut_user = username

        if use_fully_qualified_names.lower() != "true":
            sut_user = username.split("@")[0]

        if provider == "keycloak":
            idp_user = username.split("@")[0]

        result = self.host.conn.expect_nobody(
            rf"""
            # Disable debug output
            exp_internal 0

            proc exitmsg {{ msg code }} {{
                # Close spawned program, if we are in the prompt
                catch close

                puts ""
                puts "expect result: $msg"
                puts "expect exit code: $code"
                exit $code
            }}

            # Longer timeout for device flow
            set timeout 120
            set prompt "\n.*\[#\$>\] $"
            log_user 1
            log_file /tmp/expect_idp_ssh.log

            # Spawn SSH process
            # Do not specify PreferredAuthentications to allow IdP device flow
            spawn ssh {self.opts} \
                -l "{sut_user}" "{hostname}"
            set ID_ssh $spawn_id

            # Capture device flow output (URL with device code embedded, wrapped in quotes)
            # Expected format: Authenticate at "https://...?user_code=CODE".
            expect {{
                -i $ID_ssh -re {{Authenticate at "(.+)"\.}} {{}}
                -i $ID_ssh -re {{Authenticate with PIN "(.+)" at "(.+)"\.}} {{}}
                -i $ID_ssh timeout {{exitmsg "No device flow output received" 201}}
                -i $ID_ssh eof {{exitmsg "Unexpected end of file before device flow" 202}}
            }}

            if {{ "{provider}" == "entra_id"}} {{
                set device_code $expect_out(1,string)
                puts "Device Code: $device_code"
                set verification_uri $expect_out(2,string)
                puts "Verification URI: $verification_uri"
            }} else {{
                set verification_uri $expect_out(1,string)
                puts "Verification URI: $verification_uri"
            }}

            # Spawn the IdP login script (provider-specific). The password is no
            # longer passed on the command line; it is sent over the script's
            # stdin below so it never appears in the SUT process listing.
            if {{"{provider}" == "entra_id"}} {{
                # EntraID requires the device code as a separate argument
                spawn {test_venv_bin}/{script_name} $verification_uri $device_code {idp_user}
            }} else {{
                # Keycloak and others use the uri + username format
                spawn {test_venv_bin}/{script_name} $verification_uri {idp_user}
            }}
            set ID_idp $spawn_id

            # Disable echo on the login script's pty so the password we send is
            # not echoed back into stdout / the expect log, then feed it on stdin.
            stty -echo < $spawn_out(slave,name)
            send -i $ID_idp -- "{password}\r"

            # Wait for IdP authentication to complete
            expect {{
                -i $ID_idp eof {{puts "IdP authentication complete"}}
                -i $ID_idp timeout {{exitmsg "IdP authentication timeout" 203}}
            }}

            # Get the exit code of the IdP script
            lassign [wait -i $ID_idp] pid spawnid os_error_flag idp_rc
            if {{$idp_rc != 0}} {{
                exitmsg "IdP authentication failed" 1
            }}

            # Wait for the OAuth server to process the authorization
            # The server needs time to propagate the authorization grant
            sleep 5

            # Send Enter to continue SSH after successful browser auth
            send -i $ID_ssh "\n"

            # Wait for SSH authentication result
            expect {{
                -i $ID_ssh -re $prompt {{exitmsg "SSH IdP authentication successful" 0}}
                -i $ID_ssh "Permission denied" {{exitmsg "Authentication failure" 1}}
                -i $ID_ssh "Connection closed" {{exitmsg "Connection closed" 2}}
                -i $ID_ssh timeout {{exitmsg "Unexpected output after device flow" 201}}
                -i $ID_ssh eof {{exitmsg "Unexpected end of file" 202}}
            }}

            exitmsg "Unexpected code path" 203
            """,
            verbose=False,
            # The expect script carries the IdP password (sent on the login
            # script's stdin), so suppress logging of the script to keep the
            # password out of the test logs.
            log_level=ProcessLogLevel.Error,
        )

        if result.rc > 200:
            raise ExpectScriptError(result.rc)

        expect_data = result.stdout_lines[-3:]
        cmdrc = int(expect_data[2].split(":")[1].strip())

        self.host.logger.info("================ IdP SU authentication output ===================")
        self.host.logger.info(f"STDOUT:\n{result.stdout}")
        self.host.logger.info("=================")
        self.host.logger.info(f"STDERR:\n{result.stderr}")
        self.host.logger.info("===================================================================")

        return cmdrc == 0

    def password_expired_with_output(
        self, username: str, password: str, new_password: str, hostname: str = "localhost"
    ) -> tuple[int, int, str, str]:
        """
        SSH to the remote host and authenticate the user with password, expect that the password
        is expired and change it to the new password and captures standard output and error.

        :param username: Username.
        :type username: str
        :param password: Old, expired user password.
        :type password: str
        :param new_password: New user password.
        :type new_password: str
        :param hostname: The hostname to connect to.
        :type hostname: str
        :return: Tuple containing [except return code, command exit code, stdout, stderr].
        :rtype: Tuple[int, int, str, str]
        """
        result = self.host.conn.expect_nobody(
            rf"""
            # Disable debug output
            exp_internal 0

            proc exitmsg {{ msg code }} {{
                # Close spawned program, if we are in the prompt
                catch close

                # Wait for the exit code
                lassign [wait] pid spawnid os_error_flag rc

                puts ""
                puts "expect result: $msg"
                puts "expect exit code: $code"
                puts "expect spawn exit code: $rc"
                exit $code
            }}

            # It takes some time to get authentication failure
            set timeout {DEFAULT_AUTHENTICATION_TIMEOUT}
            set prompt "\n.*\[#\$>\] $"
            log_user 1
            log_file /tmp/expect.log

            spawn ssh {self.opts} \
                -o PreferredAuthentications=password \
                -o NumberOfPasswordPrompts=1 \
                -l "{username}" "{hostname}"

            expect {{
                "password:" {{send "{password}\n"}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                "Current Password:" {{send "{password}\n"}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                "New password:" {{send "{new_password}\n"}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                "Retype new password:" {{send "{new_password}\n"}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                "password updated successfully" {{exitmsg "Password change was successful" 0}}
                "passwd: all authentication tokens updated successfully" {{exitmsg "Password change was successful" 0}}
                "Please make sure the password meets the complexity constraints." {{exitmsg "Complexity failure" 1}}
                "Password too short" {{exitmsg "Complexity failure" 1}}
                "Password is too short" {{exitmsg "Complexity failure" 1}}
                "Failed to update password" {{exitmsg "Password change failed" 1}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            exitmsg "Unexpected code path" 203
            """,
            verbose=False,
        )

        if result.rc > 200:
            raise ExpectScriptError(result.rc)

        expect_data = result.stdout_lines[-3:]

        # Get command exit code.
        cmdrc = int(expect_data[2].split(":")[1].strip())

        # Alter stdout, first line is spawned command, the last three are our expect output.
        stdout = "\n".join(result.stdout_lines[1:-3])

        return result.rc, cmdrc, stdout, result.stderr

    def password_expired(self, username: str, password: str, new_password: str, hostname: str = "localhost") -> bool:
        """
        SSH to the remote host and authenticate the user with password, expect
        that the password is expired and change it to the new password.

        :param username: Username.
        :type username: str
        :param password: Old, expired user password.
        :type password: str
        :param new_password: New user password.
        :type new_password: str
        :param hostname: The hostname to connect to.
        :type hostname: str
        :return: True if authentication and password change was successful, False otherwise.
        :rtype: bool
        """
        rc, _, _, _ = self.password_expired_with_output(username, password, new_password, hostname)
        return rc == 0


class SSHPasswdUtils(MultihostUtility[MultihostHost]):
    """
    Change password via SSH session using passwd command.

    SSHs as user, logs in, runs ``passwd`` interactively, and
    changes the password. Used when testing krb5_child
    "Initial authentication for change password".
    """

    def __init__(self, host: MultihostHost) -> None:
        """
        :param host: Multihost host.
        :type host: MultihostHost
        """
        super().__init__(host)

        self.opts = "-o UserKnownHostsFile=/dev/null -o StrictHostKeyChecking=no"

    def password_with_output(
        self,
        username: str,
        password: str,
        new_password: str,
        retyped: str | None = None,
        *,
        hostname: str = "localhost",
    ) -> tuple[int, int, str, str]:
        """
        SSH to host, run passwd, and change password.

        :param username: Username.
        :type username: str
        :param password: Current password.
        :type password: str
        :param new_password: New password.
        :type new_password: str
        :param retyped: Retyped new password (defaults to new_password).
        :type retyped: str | None, optional
        :param hostname: SSH target host, defaults to "localhost".
        :type hostname: str
        :return: Tuple containing [return code, command code, stdout, stderr].
        :rtype: Tuple[int, int, str, str]
        """
        if retyped is None:
            retyped = new_password

        result = self.host.conn.expect_nobody(
            rf"""
            exp_internal 0

            proc exitmsg {{ msg code }} {{
                catch close
                lassign [wait] pid spawnid os_error_flag rc

                puts ""
                puts "expect result: $msg"
                puts "expect exit code: $code"
                puts "expect spawn exit code: $rc"
                exit $code
            }}

            set timeout {DEFAULT_AUTHENTICATION_TIMEOUT}
            set prompt "\n.*\[#\$>\] $"

            spawn ssh {self.opts} \
                -o PreferredAuthentications=password \
                -o NumberOfPasswordPrompts=1 \
                -l "{username}" "{hostname}"

            expect {{
                "password:" {{send "{password}\n"}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                -re $prompt {{}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            send "passwd\r"

            expect {{
                -nocase "Current Password:" {{send "{password}\n"}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                -nocase "New password:" {{send "{new_password}\n"}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                -nocase "Retype new password:" {{send "{retyped}\n"}}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            expect {{
                -re "passwd: .+ updated successfully" {{
                    send "exit\r"
                    expect eof
                    exitmsg "Password change was successful" 0
                }}
                "Sorry, passwords do not match." {{
                    exitmsg "Passwords do not match" 1
                }}
                "Password change failed." {{
                    exitmsg "Password change failed" 1
                }}
                timeout {{exitmsg "Unexpected output" 201}}
                eof {{exitmsg "Unexpected end of file" 202}}
            }}

            exitmsg "Unexpected code path" 203
            """,
            verbose=False,
        )

        if result.rc > 200:
            raise ExpectScriptError(result.rc)

        expect_data = result.stdout_lines[-3:]

        # Get command exit code.
        cmdrc = int(expect_data[2].split(":")[1].strip())

        # Alter stdout, first line is spawned command,
        # the last three are our expect output.
        stdout = "\n".join(result.stdout_lines[1:-3])

        return result.rc, cmdrc, stdout, result.stderr

    def password(
        self,
        username: str,
        password: str,
        new_password: str,
        retyped: str | None = None,
        *,
        hostname: str = "localhost",
    ) -> bool:
        """
        SSH to host, run passwd, and change password.

        :param username: Username.
        :type username: str
        :param password: Current password.
        :type password: str
        :param new_password: New password.
        :type new_password: str
        :param retyped: Retyped new password (defaults to new_password).
        :type retyped: str | None, optional
        :param hostname: SSH target host, defaults to "localhost".
        :type hostname: str
        :return: True if password change succeeded, False otherwise.
        :rtype: bool
        """
        rc, _, _, _ = self.password_with_output(
            username,
            password,
            new_password,
            retyped,
            hostname=hostname,
        )
        return rc == 0


class SudoAuthenticationUtils(MultihostUtility[MultihostHost]):
    """
    Methods for testing authentication and authorization via sudo.
    """

    def run(self, username: str, password: str | None = None, *, command: str) -> bool:
        """
        Execute sudo command.

        :param username: Username that calls sudo.
        :type username: str
        :param password: User password, defaults to None
        :type password: str | None, optional
        :param command: Command to execute (make sure to properly escape any quotes).
        :type command: str
        :return: True if the command was successful, False if the command failed or the user can not run sudo.
        :rtype: bool
        """
        result = self.host.conn.run(
            f'su - "{username}" -c "sudo --stdin {command}"', input=password, raise_on_error=False
        )

        return result.rc == 0

    def run_advanced(
        self, username: str, password: str | None = None, *, parameters: list[str] | None = None, command: str
    ) -> ProcessResult:
        """
        Execute sudo command with parameters.

        :param username: Username that calls sudo.
        :type username: str
        :param password: User password, defaults to None
        :type password: str | None, optional
        :param parameters: List of parameters to sudo.
        :type parameters: list[str] | None
        :param command: Command to execute (make sure to properly escape any quotes).
        :type command: str
        :return: Command result.
        :rtype: ProcessResult
        """
        if parameters is None:
            parameters = []
        if password is not None:
            parameters.append("--stdin")
        if password is not None:
            result = self.host.conn.run(
                f'su - "{username}" -c "sudo {" ".join(parameters)} {command}"', input=password, raise_on_error=False
            )
        else:
            result = self.host.conn.run(
                f'su - "{username}" -c "sudo {" ".join(parameters)} {command}"', raise_on_error=False
            )

        return result

    def list(self, username: str, password: str | None = None, *, expected: list[str] | None = None) -> bool:
        """
        List commands that the user can run under sudo.

        :param username: Username that runs sudo.
        :type username: str
        :param password: User password, defaults to None
        :type password: str | None, optional
        :param expected: List of expected commands (formatted as sudo output), defaults to None
        :type expected: list[str] | None, optional
        :return: True if the user can run sudo and allowed commands match expected commands (if set), False otherwise.
        :rtype: bool
        """
        result = self.host.conn.run(f'su - "{username}" -c "sudo --stdin -l"', input=password, raise_on_error=False)
        if result.rc != 0:
            return False

        if expected is None:
            return True

        allowed = []
        for line in reversed(result.stdout_lines):
            if not line.startswith("    "):
                break
            allowed.append(line.strip())

        for line in expected:
            if line not in allowed:
                return False
            allowed.remove(line)

        if len(allowed) > 0:
            return False

        return True


class KerberosAuthenticationUtils(MultihostUtility[MultihostHost]):
    """
    Methods for testing Kerberos authentication and KCM.
    """

    def __init__(self, host: MultihostHost, fs: LinuxFileSystem | None = None, ssh: Connection | None = None) -> None:
        """
        :param host: Multihost host.
        :type host: MultihostHost
        :param fs: File system utils, created on demand if not given, defaults to None.
        :type fs: LinuxFileSystem | None, optional
        :param ssh: SSH client for the target user, defaults to None
        :type ssh: Connection | None, optional
        """
        super().__init__(host)

        self.__fs: LinuxFileSystem | None = fs

        self.conn: Connection = ssh if ssh is not None else host.conn
        """SSH client for the target user."""

    @property
    def fs(self) -> LinuxFileSystem:
        """
        File system utils.

        A file system object created on demand is not managed by the multihost
        framework, so files backed up through it are not restored automatically
        when the test is finished. Pass the file system object of a role to
        get the full backup and restore support.
        """
        if self.__fs is None:
            self.__fs = LinuxFileSystem(self.host)

        return self.__fs

    def kinit(
        self, principal: str, *, password: str, realm: str | None = None, args: list[str] | None = None
    ) -> ProcessResult:
        """
        Run ``kinit`` command.

        Principal can be without the realm part. The realm can be given in
        separate parameter ``realm``, in such case the principal name is
        constructed as ``$principal@$realm``. If the principal does not contain
        realm specification and ``realm`` parameter is not set then the default
        realm is used.

        :param principal: Kerberos principal.
        :type principal: str
        :param password: Principal's password.
        :type password: str
        :param realm: Kerberos realm that is appended to the principal (``$principal@$realm``), defaults to None
        :type realm: str | None, optional
        :param args: Additional parameters to ``klist``, defaults to None
        :type args: list[str] | None, optional
        :return: Command result.
        :rtype: ProcessResult
        """
        if args is None:
            args = []

        if realm is not None:
            principal = f"{principal}@{realm}"

        return self.conn.exec(["kinit", *args, principal], input=password)

    def kvno(self, principal: str, *, realm: str | None = None, args: list[str] | None = None) -> ProcessResult:
        """
        Run ``kvno`` command.

        Principal can be without the realm part. The realm can be given in
        separate parameter ``realm``, in such case the principal name is
        constructed as ``$principal@$realm``. If the principal does not contain
        realm specification and ``realm`` parameter is not set then the default
        realm is used.

        :param principal: Kerberos principal.
        :type principal: str
        :param realm: Kerberos realm that is appended to the principal (``$principal@$realm``), defaults to None
        :type realm: str | None, optional
        :param args: Additional parameters to ``klist``, defaults to None
        :type args: list[str] | None, optional
        :return: Command result.
        :rtype: ProcessResult
        """
        if args is None:
            args = []

        if realm is not None:
            principal = f"{principal}@{realm}"

        return self.conn.exec(["kvno", *args, principal])

    def klist(self, *, args: list[str] | None = None) -> ProcessResult:
        """
        Run ``klist`` command.

        :param args: Additional parameters to ``klist``, defaults to None
        :type args: list[str] | None, optional
        :return: Command result.
        :rtype: ProcessResult
        """
        if args is None:
            args = []

        return self.conn.exec(["klist", *args])

    def kswitch(self, principal: str, realm: str) -> ProcessResult:
        """
        Run ``kswitch -p principal@realm`` command.

        :param principal: Kerberos principal.
        :type principal: str
        :param realm: Kerberos realm that is appended to the principal (``$principal@$realm``)
        :type realm: str
        :return: Command result.
        :rtype: ProcessResult
        """
        if "@" not in principal:
            principal = f"{principal}@{realm}"

        return self.conn.exec(["kswitch", "-p", principal])

    def kdestroy(
        self, *, all: bool = False, ccache: str | None = None, principal: str | None = None, realm: str | None = None
    ) -> ProcessResult:
        """
        Run ``kdestroy`` command.

        Principal can be without the realm part. The realm can be given in
        separate parameter ``realm``, in such case the principal name is
        constructed as ``$principal@$realm``. If the principal does not contain
        realm specification and ``realm`` parameter is not set then the default
        realm is used.

        :param all: Destroy all ccaches (``kdestroy -A``), defaults to False
        :type all: bool, optional
        :param ccache: Destroy specific ccache (``kdestroy -c $cache``), defaults to None
        :type ccache: str | None, optional
        :param principal: Destroy ccache for given principal (``kdestroy -p $princ``), defaults to None
        :type principal: str | None, optional
        :param realm: Kerberos realm that is appended to the principal (``$principal@$realm``), defaults to None
        :type realm: str | None, optional
        :return: Command result.
        :rtype: ProcessResult
        """
        args = []

        if all:
            args.append("-A")

        if ccache is not None:
            args.append("-c")
            args.append(ccache)

        if realm is not None and principal is not None:
            principal = f"{principal}@{realm}"

        if principal is not None:
            args.append("-p")
            args.append(principal)

        return self.conn.exec(["kdestroy", *args])

    def has_tgt(self, principal: str | None, realm: str) -> bool:
        """
        Check that the user has obtained Kerberos Ticket Granting Ticket for
        given principle. If ``principal`` is ``None`` then primary principal is
        checked.

        :param principal: Expected principal for which the TGT was obtained (without the realm part).
        :type principal: str | None
        :param realm: Expected realm for which the TGT was obtained.
        :type realm: str
        :return: True if TGT is available, False otherwise.
        :rtype: bool
        """
        if principal is not None:
            result = self.klist()
            return f"krbtgt/{realm}@{realm}" in result.stdout

        principals = self.list_principals()
        tickets = principals.get(f"{principal}@{realm}", [])

        return "krbtgt/{realm}@{realm}" in tickets

    def user_has_tgt(self, username: str, realm: str) -> bool:
        """
        Check that the specified user has obtained Kerberos Ticket Granting Ticket for
        itself.  This is for use cases where SSH cannot be used to check for the ticket
        like with users that authenticate through Identity Providers via other means than
        SSH such as GDM logins.

        :param username: User to check for TGT default principal.
        :type username: str
        :param realm: Expected realm for which the TGT was obtained.
        :type realm: str
        :return: True if TGT is available, False otherwise.
        :rtype: bool
        """

        result = self.conn.run(f"su - {username} -c klist")
        return f"krbtgt/{realm}@{realm}" in result.stdout

    def has_primary_cache(self, principal: str, realm: str) -> bool:
        """
        Check that the ccache for given principal is the primary one.

        :param principal: Kerberos principal.
        :type principal: str
        :param realm: Kerberos realm that is appended to the principal (``$principal@$realm``)
        :type realm: str
        :return: True if the ccache for given principal is the primary one.
        :rtype: bool
        """
        result = self.conn.exec(["klist", "-l"], raise_on_error=False)
        if result.rc != 0:
            return False

        if len(result.stdout_lines) <= 2:
            return False

        primary = result.stdout_lines[2]

        return f"{principal}@{realm}" in primary

    def has_tickets(self, principal: str, realm: str, expected: list[str]) -> bool:
        """
        Check that the ccache contains all tickets from ``expected`` and nothing
        more.

        :param principal: Kerberos principal.
        :type principal: str
        :param realm: Kerberos realm that is appended to the principal
            (``$principal@$realm``)
        :type realm: str
        :param expected: List of tickets that must be present in the ccache.
        :type expected: list[str]
        :return: True if the ccache contains exactly ``expected`` tickets.
        :rtype: bool
        """
        ccaches = self.list_principals()
        principal = f"{principal}@{realm}"

        if principal not in ccaches:
            return False

        return ccaches[principal] == expected

    def cache_count(self) -> int:
        """
        Return number of existing credential caches (or number of principals)
        for active user (klist -l).

        :return: Number of existing ccaches.
        :rtype: int
        """
        result = self.conn.exec(["klist", "-l"], raise_on_error=False)
        if result.rc != 0:
            return 0

        if len(result.stdout_lines) <= 2:
            return 0

        return len(result.stdout_lines) - 2

    def list_principals(self, env: dict[str, Any] | None = None) -> dict[str, list[str]]:
        """
        List all principals that have existing credential cache.

        :param env: Additional environment variables passed to ``klist -A`` command, defaults to None
        :type env: dict[str, Any] | None, optional
        :return: Dictionary with principal as the key and list of available tickets as value.
        :rtype: dict[str, list[str]]
        """

        def __parse_output(result: ProcessResult) -> dict[str, list[str]]:
            ccache_principal: str | None = None
            ccache: dict[str, list[str]] = dict()

            for line in result.stdout_lines:
                if line.startswith("Default principal"):
                    ccache_principal = line.split()[-1]
                    ccache.setdefault(ccache_principal, [])
                    continue

                if ccache_principal is not None and "@" in line:
                    ticket = line.split()[-1]
                    ccache[ccache_principal].append(ticket)

            return ccache

        result = self.conn.exec(["klist", "-A"], env=env, raise_on_error=False)
        if result.rc != 0:
            return dict()

        return __parse_output(result)

    def list_ccaches(self) -> dict[str, str]:
        """
        List all available ccaches.

        :return: Dictionary with principal as the key and ccache name as value.
        :rtype: dict[str, str]
        """

        def __parse_output(result: ProcessResult) -> dict[str, str]:
            if len(result.stdout_lines) <= 2:
                return dict()

            ccaches: dict[str, str] = dict()
            for line in result.stdout_lines[2:]:
                principal, ccache = line.split(maxsplit=2)
                ccaches[principal] = ccache

            return ccaches

        result = self.conn.exec(["klist", "-l"], raise_on_error=False)
        if result.rc != 0:
            return dict()

        return __parse_output(result)

    def list_tgt_times(self, realm: str) -> tuple[datetime, datetime]:
        """
        Return start and expiration time of primary ccache TGT.

        :param realm: Expected realm for which the TGT was obtained.
        :type realm: str
        :return: (start time, expiration time) of the TGT
        :rtype: tuple[int, int]
        """
        tgt = f"krbtgt/{realm}@{realm}"
        result = self.klist()
        for line in result.stdout_lines:
            if tgt in line:
                sdate, stime, edate, etime, principal = line.split(maxsplit=5)

                start = None
                end = None

                # format may be different on different hosts
                for format in ["%m/%d/%y %H:%M:%S", "%m/%d/%Y %H:%M:%S"]:
                    try:
                        start = datetime.strptime(f"{sdate} {stime}", format)
                        end = datetime.strptime(f"{edate} {etime}", format)
                    except ValueError:
                        continue

                if start is None:
                    raise ValueError(f"Unable to parse datetime: {sdate} {stime}")

                if end is None:
                    raise ValueError(f"Unable to parse datetime: {edate} {etime}")

                return (start, end)

        raise Exception("TGT was not found")

    def ktutil_create_mixed_keytab(
        self,
        wrong_principal: str | list[str],
        valid_keytab: str | None,
        output_keytab: str,
        password: str = "Secret123",
        *,
        install_as: str | None = None,
        raise_on_error: bool = True,
    ) -> ProcessResult:
        """
        Create a keytab from password entries and optionally an existing one.

        The password entries hold keys that do not match the KDC, which makes
        the helper useful for testing which keytab entry SSSD selects.

        .. code-block:: python
            :caption: Example

            client.auth.kerberos().ktutil_create_mixed_keytab(
                wrong_principal="nfs/client.test@OTHER.TEST",
                valid_keytab="/etc/krb5.keytab",
                output_keytab="/tmp/mixed.keytab",
            )

        :param wrong_principal: Principal or principals to add, in the keytab entry order
        :param valid_keytab: Keytab to merge entries from, None to add no entries
        :param output_keytab: Path for the created keytab
        :param password: Password for the password entries, defaults to "Secret123"
        :param install_as: Install the created keytab at this path, the original
            one is restored when the test finishes, defaults to None
        :param raise_on_error: Raise on failure, defaults to True
        :return: Process result from expect
        """
        if isinstance(wrong_principal, str):
            wrong_principal = [wrong_principal]

        script = ["spawn ktutil", 'expect "ktutil:  "']
        for kvno, principal in enumerate(wrong_principal, start=3):
            script += [
                f'send "addent -password -p {principal} -k {kvno} -e aes256-cts-hmac-sha1-96\\r"',
                'expect "Password: *"',
                f'send "{password}\\r"',
                'expect "ktutil:  "',
            ]
        if valid_keytab is not None:
            script += [f'send "rkt {valid_keytab}\\r"', 'expect "ktutil:  "']
        script += [f'send "wkt {output_keytab}\\r"', 'expect "ktutil:  "', 'send "q\\r"', "expect eof"]

        result = self.host.conn.expect("\n".join(script), raise_on_error=raise_on_error)

        if install_as is not None:
            self.fs.backup(install_as)
            self.host.conn.run(
                f"cp {output_keytab} {install_as} && chmod 600 {install_as} "
                f"&& chown root:root {install_as} && restorecon -F {install_as}; "
                f"rm -f {output_keytab}",
                raise_on_error=False,
            )

        return result

    def ktutil_create_keytab(
        self,
        principal: str,
        output_keytab: str,
        password: str = "Secret123",
        enctype: str = "aes256-cts-hmac-sha1-96",
        kvno: int = 1,
        *,
        raise_on_error: bool = True,
    ) -> ProcessResult:
        """
        Create keytab with single password-based entry (BZ 1198478).

        Uses ktutil to add a principal with password and write to keytab file.
        Useful for dummy keytabs (principal in keytab but not on KDC).

        :param principal: Principal name (e.g. bla@EXAMPLE.COM)
        :param output_keytab: Path for the keytab output
        :param password: Password for addent -password, defaults to "Secret123"
        :param enctype: Encryption type (default: aes256-cts-hmac-sha1-96)
        :param kvno: Key version number, defaults to 1
        :param raise_on_error: Raise on failure, defaults to True
        :return: Process result from expect
        """
        return self.host.conn.expect(
            f"""
            spawn ktutil
            expect "ktutil:  "
            send "addent -password -p {principal} -k {kvno} -e {enctype}\\r"
            expect "Password: *"
            send "{password}\\r"
            expect "ktutil:  "
            send "wkt {output_keytab}\\r"
            expect "ktutil:  "
            send "q\\r"
            expect eof
            """,
            raise_on_error=raise_on_error,
        )

    def __enter__(self) -> KerberosAuthenticationUtils:
        """
        Connect to the host over ssh if not already connected.

        :return: Self..
        :rtype: HostKerberos
        """
        self.conn.connect()
        return self

    def __exit__(self, exception_type, exception_value, traceback) -> None:
        """
        Disconnect.
        """
        self.kdestroy(all=True)


class PasswdUtils(MultihostUtility[MultihostHost]):
    """
    Change authentication tokens with passwd tool.
    """

    def __init__(self, host: MultihostHost):
        super().__init__(host)

    def password(self, user: str, password: str, new_password: str, retyped: str | None = None) -> bool:
        """
        Changing password as a given user.

        @retyped is only used if the test needs to fail because the passwords don't match, otherwise it is redundant

        :param user: Username.
        :type user: str
        :param password: Current password of user.
        :type password: str
        :param new_password: New password of user.
        :type new_password: str
        :param retyped: Retyped new password of user.
        :type retyped: str | None, optional
        :raises ExpectScriptError: If EOF or timeout occured.
        :return: True if password change was successful, False otherwise.
        :rtype: bool
        """
        if retyped is None:
            retyped = new_password

        result = self.host.conn.expect(rf"""
            set timeout {DEFAULT_AUTHENTICATION_TIMEOUT}
            set prompt "\n.*\[#\$>\] $"

            spawn su - {user} -c passwd

            expect {{
                -nocase "Current Password: " {{send "{password}\n"}}
                timeout {{puts "expect result: Unexpected output"; exit 201}}
                eof {{puts "expect result: Unexpected end of file"; exit 202}}
            }}

            expect {{
                -nocase "New password:" {{send "{new_password}\n"}}
                "Password change failed. Server message: Old password not accepted." {{exit 1}}
                timeout {{puts "expect result: Unexpected output"; exit 201}}
                eof {{puts "expect result: Unexpected end of file"; exit 202}}
            }}

            expect {{
                -nocase "Retype new password:" {{send "{retyped}\n"}}
                timeout {{puts "expect result: Unexpected output"; exit 201}}
                eof {{puts "expect result: Unexpected end of file"; exit 202}}
            }}

            expect {{
                -re "passwd: .+ updated successfully." {{exit 0}}
                "Sorry, passwords do not match." {{exit 1}}
                "Password change failed." {{exit 1}}
                timeout {{puts "expect result: Unexpected output"; exit 201}}
                eof {{puts "expect result: Unexpected end of file"; exit 202}}
            }}

            puts "expect result: Unexpected code path"
            exit 203
            """)

        if result.rc > 200:
            raise ExpectScriptError(result.rc)

        return result.rc == 0
