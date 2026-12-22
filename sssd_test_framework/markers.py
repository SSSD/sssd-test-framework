"""Pytest fixtures."""

from __future__ import annotations

from functools import partial
from typing import Callable, Mapping

import pytest
from pytest_mh import MultihostItemData, Topology

from sssd_test_framework.topology import KnownTopology, KnownTopologyGroup

from .misc import RhelVersionKey, select_rhel_minimum, to_list_of_strings
from .roles.base import BaseRole


def pytest_configure(config: pytest.Config):
    """
    Pytest hook: register multihost plugin.
    """

    # register additional markers
    config.addinivalue_line(
        "markers",
        "builtwith(feature): Run test only if SSSD was built with given feature",
    )


def require_package_version(
    version: str,
    package: str = "sssd",
    *,
    distro_shortnames: tuple[str, ...] | list[str] | None = ("rhel",),
) -> Callable[..., bool]:
    """
    Build a condition for ``@pytest.mark.require``.

    Skips the test when the client's installed ``package`` is older than
    ``version``.

    By default the check applies only on RHEL (``distro_shortname == "rhel"``):
    downstream gating, nightlies, and signoff. Upstream PRCI on CentOS, Fedora,
    and other distros are not skipped. Pass ``distro_shortnames=None`` to
    compare on every distro.

    Example (from ``test_sudo__search_base_set_by_provider_no_warning``)::

        from sssd_test_framework.markers import require_package_version

        @pytest.mark.require(
            require_package_version("2.13.1-3", distro_shortnames=("rhel",)),
            "Needs sssd >= 2.13.1-3 on RHEL for ldap_sudo_search_base warning "
            "suppression (RHEL-248164 / gh-9030)",
        )
        def test_sudo__search_base_set_by_provider_no_warning(client, provider):
            ...

        # Gate on a non-sssd package when needed:
        # require_package_version("1.9.15", "sudo", distro_shortnames=("rhel",))
    """

    def _check(client) -> bool:
        return client.host.package_version_at_least(
            version,
            package=package,
            distro_shortnames=distro_shortnames,
        )

    return _check


def require_sssd_version(
    version: str,
    *,
    distro_shortnames: tuple[str, ...] | list[str] | None = ("rhel",),
) -> Callable[..., bool]:
    """
    Convenience wrapper for ``require_package_version(..., package="sssd")``.

    Prefer :func:`require_package_version` when gating on other packages.
    """
    return require_package_version(version, package="sssd", distro_shortnames=distro_shortnames)


def require_package_version_by_rhel(
    versions: Mapping[RhelVersionKey, str],
    package: str = "sssd",
    *,
    distro_shortnames: tuple[str, ...] | list[str] | None = ("rhel",),
    missing_stream: str = "run",
) -> Callable[..., bool]:
    """
    Build a ``@pytest.mark.require`` condition with a **per-RHEL-stream** floor.

    Use this when the same fix shipped as different NVRs on RHEL 7/8/9/10 (and
    optionally per minor). A single :func:`require_sssd_version` cannot express
    that.

    Example (CVE fix with different Fixed-in builds per major)::

        from sssd_test_framework.markers import require_sssd_version_by_rhel

        @pytest.mark.require(
            require_sssd_version_by_rhel({
                7: "1.16.5-10",
                8: "2.9.4-5",
                9: "2.9.9-3",
                10: "2.12.0-3",
                # optional z-stream override:
                (8, 4): "2.4.0-9",
            }),
            "Needs CVE fix NVR for this RHEL stream",
        )
        def test_example(client):
            ...

    On non-matching distros (CentOS upstream PRCI, Fedora, …) the check is
    skipped and the test runs, same as :func:`require_package_version`.

    :param versions: Map of RHEL major (``7``/``8``/``9``/``10``) or
        ``(major, minor)`` to the minimum package NVR for that stream.
    :param package: Package name (default: ``sssd``).
    :param distro_shortnames: Distros that enforce the gate (default: RHEL).
    :param missing_stream: When the host stream is not in ``versions``:
        ``\"run\"`` (default) lets the test run; ``\"skip\"`` fails the
        require check so the test is skipped.
    """
    if missing_stream not in ("run", "skip"):
        raise ValueError("missing_stream must be 'run' or 'skip'")

    def _check(client) -> bool:
        host = client.host
        if distro_shortnames is not None and host.distro_shortname not in distro_shortnames:
            return True

        minimum = select_rhel_minimum(versions, host.distro_major, host.distro_minor)
        if minimum is None:
            return missing_stream == "run"

        return host.package_version_at_least(
            minimum,
            package=package,
            distro_shortnames=None,  # already filtered to target distro above
        )

    return _check


def require_sssd_version_by_rhel(
    versions: Mapping[RhelVersionKey, str],
    *,
    distro_shortnames: tuple[str, ...] | list[str] | None = ("rhel",),
    missing_stream: str = "run",
) -> Callable[..., bool]:
    """
    Convenience wrapper for
    :func:`require_package_version_by_rhel` with ``package=\"sssd\"``.

    Keys are RHEL majors (``7``, ``8``, ``9``, ``10``) and optional
    ``(major, minor)`` overrides for z-streams.
    """
    return require_package_version_by_rhel(
        versions,
        package="sssd",
        distro_shortnames=distro_shortnames,
        missing_stream=missing_stream,
    )


def builtwith(item: pytest.Function, requirements: dict[str, str], **kwargs: BaseRole):
    def value_error(msg: str) -> ValueError:
        return ValueError(f"{item.nodeid}::{item.originalname}: @pytest.mark.builtwith: {msg}")

    errors: list[str] = []
    for role, features in requirements.items():
        if role not in kwargs:
            raise value_error(f"unknown fixture '{role}'")

        if not isinstance(kwargs[role], BaseRole):
            raise value_error(f"fixture '{role}' is not instance of BaseRole")

        obj = kwargs[role]
        for feature in to_list_of_strings(features):
            if feature not in obj.features:
                raise value_error(f"unknown feature '{feature}' in '{role}'")

            if not obj.features[feature]:
                errors.append(f'{role} does not support "{feature}"')

    if len(errors) == 1:
        return (False, errors[0])
    elif len(errors) > 1:
        return (False, str(errors))

    # All requirements were passed
    return True


@pytest.hookimpl(tryfirst=True)
def pytest_runtest_setup(item: pytest.Item) -> None:
    if not isinstance(item, pytest.Function):
        raise TypeError(f"Unexpected item type: {type(item)}")

    topology: list[Topology] = []
    mh_item_data: MultihostItemData | None = MultihostItemData.GetData(item)
    for mark in item.iter_markers("builtwith"):
        requirements: dict[str, str] = {}

        if len(mark.args) == 1 and not mark.kwargs:
            # @pytest.mark.builtwith("files-provider")
            #  -> check if "files-provider" is supported by client
            requirements["client"] = mark.args[0]
            topology = []
        elif not mark.args and mark.kwargs:
            # @pytest.mark.builtwith(client="passkey", ipa="passkey") ->
            # -> check if "passkey" is supported by both client and ipa
            requirements = dict(mark.kwargs)
            topology = []
        elif (
            len(mark.args) == 1
            and isinstance(mark.args[0], (Topology, KnownTopology, KnownTopologyGroup))
            and mark.kwargs
        ):
            # @pytest.mark.builtwith(KnownTopology.IPA, ipa="passkey") ->
            # -> check if "passkey" is supported by ipa only if the test runs on IPA topology
            requirements = dict(mark.kwargs)
            if isinstance(mark.args[0], Topology):
                topology = [mark.args[0]]
            elif isinstance(mark.args[0], KnownTopology):
                topology = [mark.args[0].value.topology]
            elif isinstance(mark.args[0], KnownTopologyGroup):
                topology = [x.value.topology for x in mark.args[0].value]
        else:
            raise ValueError(f"{item.nodeid}::{item.originalname}: invalid arguments for @pytest.mark.builtwith")

        if mh_item_data is None:
            raise ValueError(f"{item.nodeid}::{item.originalname}: multihost item data is not set")

        if mh_item_data.topology_mark is None:
            raise ValueError(f"{item.nodeid}::{item.originalname}: multihost topology mark is not set")

        if not topology or mh_item_data.topology_mark.topology in topology:
            item.add_marker(pytest.mark.require(partial(builtwith, item=item, requirements=requirements)))
