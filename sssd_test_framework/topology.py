"""SSSD predefined well-known topologies."""

from __future__ import annotations

from enum import unique
from typing import final

from pytest_mh import KnownTopologyBase, KnownTopologyGroupBase, Topology, TopologyDomain

from .config import SSSDTopologyMark
from .topology_controllers import (
    ADForestTopologyController,
    ADTopologyController,
    BigLDAPTopologyController,
    ClientTopologyController,
    GDMTopologyController,
    IPATopologyController,
    IPATrustADTopologyController,
    IPATrustSambaTopologyController,
    KeycloakTopologyController,
    LDAPKRB5TopologyController,
    LDAPTopologyController,
    MultiLDAPTopologyController,
    SambaTopologyController,
)

__all__ = [
    "KnownTopology",
    "KnownTopologyGroup",
]


@final
@unique
class KnownTopology(KnownTopologyBase):
    """
    Well-known topologies that can be given to ``pytest.mark.topology``
    directly. It is expected to use these values in favor of providing
    custom marker values.

    .. code-block:: python
        :caption: Example usage

        @pytest.mark.topology(KnownTopology.LDAP)
        def test_ldap(client: Client, ldap: LDAP):
            assert True
    """

    IdpClient = SSSDTopologyMark(
        name="idp_client",
        topology=Topology(TopologyDomain("sssd", client=1, keycloak=1)),
        controller=ClientTopologyController(),
        fixtures=dict(client="sssd.client[0]", provider="sssd.client[0]", keycloak="sssd.keycloak[0]"),
    )
    """
    .. topology-mark:: KnownTopology.IdpClient
    """

    BareClient = SSSDTopologyMark(
        name="bare_client",
        topology=Topology(TopologyDomain("sssd", client=1)),
        controller=ClientTopologyController(),
        fixtures=dict(client="sssd.client[0]", provider="sssd.client[0]"),
    )
    """
    .. topology-mark:: KnownTopology.BareClient
    """

    Client = SSSDTopologyMark(
        name="client",
        topology=Topology(TopologyDomain("sssd", client=1, kdc=1)),
        controller=ClientTopologyController(),
        fixtures=dict(client="sssd.client[0]", kdc="sssd.kdc[0]"),
    )
    """
    .. topology-mark:: KnownTopology.Client
    """

    GDM = SSSDTopologyMark(
        name="gdm",
        topology=Topology(TopologyDomain("sssd", client=1, ipa=1, keycloak=1)),
        controller=GDMTopologyController(),
        domains=dict(test="sssd.ipa[0]"),
        fixtures=dict(client="sssd.client[0]", ipa="sssd.ipa[0]", provider="sssd.ipa[0]", keycloak="sssd.keycloak[0]"),
    )
    """
    .. topology-mark:: KnownTopology.GDM
    """

    GDM_IPA = SSSDTopologyMark(
        name="gdm_ipa",
        topology=Topology(TopologyDomain("sssd", client=1, ipa=1)),
        controller=IPATopologyController(),
        fixtures=dict(client="sssd.client[0]", ipa="sssd.ipa[0]", provider="sssd.ipa[0]"),
    )
    """
    .. topology-mark:: KnownTopology.GDM_IPA
    """

    BareLDAP = SSSDTopologyMark(
        name="bare_ldap",
        topology=Topology(TopologyDomain("sssd", client=1, ldap=1)),
        controller=LDAPTopologyController(),
        domains=dict(test="sssd.ldap[0]"),
        fixtures=dict(client="sssd.client[0]", ldap="sssd.ldap[0]", provider="sssd.ldap[0]"),
    )
    """
    .. topology-mark:: KnownTopology.BareLDAP
    """

    LDAP = SSSDTopologyMark(
        name="ldap",
        topology=Topology(TopologyDomain("sssd", client=1, ldap=1, nfs=1, kdc=1)),
        controller=LDAPTopologyController(),
        domains=dict(test="sssd.ldap[0]"),
        fixtures=dict(
            client="sssd.client[0]", ldap="sssd.ldap[0]", provider="sssd.ldap[0]", nfs="sssd.nfs[0]", kdc="sssd.kdc[0]"
        ),
    )
    """
    Like :attr:`~sssd_test_framework.topology.KnownTopology.BareLDAP` plus NFS
    and a KDC.

    .. topology-mark:: KnownTopology.LDAP
    """

    LDAP_KRB5 = SSSDTopologyMark(
        name="ldap_krb5",
        topology=Topology(TopologyDomain("sssd", client=1, ldap=1, kdc=1)),
        controller=LDAPKRB5TopologyController(),
        domains=dict(test="sssd.ldap[0]"),
        fixtures=dict(client="sssd.client[0]", ldap="sssd.ldap[0]", provider="sssd.ldap[0]", kdc="sssd.kdc[0]"),
    )
    """
    Like :attr:`~sssd_test_framework.topology.KnownTopology.BareLDAP` plus a KDC
    (no NFS), the client image ships the host keytab for the SASL GSSAPI bind.

    .. topology-mark:: KnownTopology.LDAP_KRB5
    """

    BareIPA = SSSDTopologyMark(
        name="bareipa",
        topology=Topology(TopologyDomain("sssd", client=1, ipa=1)),
        controller=IPATopologyController(),
        domains=dict(test="sssd.ipa[0]"),
        fixtures=dict(client="sssd.client[0]", ipa="sssd.ipa[0]", provider="sssd.ipa[0]"),
    )
    """
    .. topology-mark:: KnownTopology.BareIPA
    """

    IPA = SSSDTopologyMark(
        name="ipa",
        topology=Topology(TopologyDomain("sssd", client=1, ipa=1, nfs=1)),
        controller=IPATopologyController(),
        domains=dict(test="sssd.ipa[0]"),
        fixtures=dict(client="sssd.client[0]", ipa="sssd.ipa[0]", provider="sssd.ipa[0]", nfs="sssd.nfs[0]"),
    )
    """
    .. topology-mark:: KnownTopology.IPA
    """

    BareAD = SSSDTopologyMark(
        name="bare_ad",
        topology=Topology(TopologyDomain("sssd", client=1, ad=1)),
        controller=ADTopologyController(),
        domains=dict(test="sssd.ad[0]"),
        fixtures=dict(client="sssd.client[0]", ad="sssd.ad[0]", provider="sssd.ad[0]"),
    )
    """
    .. topology-mark:: KnownTopology.BareAD
    """

    AD = SSSDTopologyMark(
        name="ad",
        topology=Topology(TopologyDomain("sssd", client=1, ad=1, nfs=1)),
        controller=ADTopologyController(),
        domains=dict(test="sssd.ad[0]"),
        fixtures=dict(client="sssd.client[0]", ad="sssd.ad[0]", provider="sssd.ad[0]", nfs="sssd.nfs[0]"),
    )
    """
    .. topology-mark:: KnownTopology.AD
    """

    ADForest = SSSDTopologyMark(
        name="ad-forest",
        topology=Topology(TopologyDomain("sssd", client=1, ad=3)),
        controller=ADForestTopologyController(),
        fixtures=dict(
            client="sssd.client[0]",
            ad="sssd.ad[0]",
            ad_child="sssd.ad[1]",
            ad_tree="sssd.ad[2]",
        ),
    )
    """
    AD forest with root, child, and tree domains (three ``ad`` hosts, ordered
    root → child → tree). Does not enroll the client or set ``provider`` /
    auto-import an SSSD domain — use ``join_ad_root``, ``join_ad_child``, or
    ``join_ad_tree`` and create objects / ``import_domain`` on that role.

    .. topology-mark:: KnownTopology.ADForest
    """

    Samba = SSSDTopologyMark(
        name="samba",
        topology=Topology(TopologyDomain("sssd", client=1, samba=1, nfs=1)),
        controller=SambaTopologyController(),
        domains={"test": "sssd.samba[0]"},
        fixtures=dict(client="sssd.client[0]", samba="sssd.samba[0]", provider="sssd.samba[0]", nfs="sssd.nfs[0]"),
    )
    """
    .. topology-mark:: KnownTopology.Samba
    """

    IPATrustAD = SSSDTopologyMark(
        name="ipa-trust-ad",
        topology=Topology(TopologyDomain("sssd", client=1, ipa=1, ad=1)),
        controller=IPATrustADTopologyController(),
        domains=dict(test="sssd.ipa[0]"),
        fixtures=dict(client="sssd.client[0]", ipa="sssd.ipa[0]", ad="sssd.ad[0]", trusted="sssd.ad[0]"),
    )
    """
    .. topology-mark:: KnownTopology.IPATrustAD
    """

    IPATrustSamba = SSSDTopologyMark(
        name="ipa-trust-samba",
        topology=Topology(TopologyDomain("sssd", client=1, ipa=1, samba=1)),
        controller=IPATrustSambaTopologyController(),
        domains=dict(test="sssd.ipa[0]"),
        fixtures=dict(client="sssd.client[0]", ipa="sssd.ipa[0]", samba="sssd.samba[0]", trusted="sssd.samba[0]"),
    )
    """
    .. topology-mark:: KnownTopology.IPATrustSamba
    """

    ALLREALMS = SSSDTopologyMark(
        name="allrealms",
        topology=Topology(TopologyDomain("sssd", client=1, samba=1, ipa=1, kdc=1)),
        controller=ClientTopologyController(),
        fixtures=dict(
            client="sssd.client[0]",
            samba="sssd.samba[0]",
            ipa="sssd.ipa[0]",
            kdc="sssd.kdc[0]",
        ),
    )
    """
    Client with Samba, IPA, and a standalone KDC — three distinct Kerberos realms.
    Runs once (not a topology group).

    .. topology-mark:: KnownTopology.ALLREALMS
    """

    Keycloak = SSSDTopologyMark(
        name="keycloak",
        topology=Topology(TopologyDomain("sssd", client=1, keycloak=1)),
        controller=KeycloakTopologyController(),
        domains=dict(test="sssd.keycloak[0]"),
        fixtures=dict(
            client="sssd.client[0]",
            keycloak="sssd.keycloak[0]",
        ),
    )
    """
    .. topology-mark:: KnownTopology.Keycloak
    """

    MultiLDAP = SSSDTopologyMark(
        name="multi-ldap",
        topology=Topology(TopologyDomain("sssd", client=1, ldap=1)),
        controller=MultiLDAPTopologyController(),
        domains=dict(test="sssd.ldap[0]"),
        fixtures=dict(client="sssd.client[0]", ldap="sssd.ldap[0]", provider="sssd.ldap[0]"),
    )
    """
    .. topology-mark:: KnownTopology.MultiLDAP
    """

    BigLDAP = SSSDTopologyMark(
        name="big-ldap",
        topology=Topology(TopologyDomain("sssd", client=1, ldap=1)),
        controller=BigLDAPTopologyController(),
        domains=dict(test="sssd.ldap[0]"),
        fixtures=dict(client="sssd.client[0]", ldap="sssd.ldap[0]", provider="sssd.ldap[0]"),
    )
    """
    .. topology-mark:: KnownTopology.BigLDAP
    """


class KnownTopologyGroup(KnownTopologyGroupBase):
    """
    Groups of well-known topologies that can be given to ``pytest.mark.topology``
    directly. It is expected to use these values in favor of providing
    custom marker values.

    The test is parametrized and runs multiple times, once per each topology.

    .. code-block:: python
        :caption: Example usage (runs on AD, IPA, LDAP and Samba topology)

        @pytest.mark.topology(KnownTopologyGroup.AnyProvider)
        def test_ldap(client: Client, provider: GenericProvider):
            assert True
    """

    AnyBareProvider = [KnownTopology.BareAD, KnownTopology.BareIPA, KnownTopology.BareLDAP, KnownTopology.BareClient]
    """
    .. topology-mark:: KnownTopologyGroup.AnyBareProvider
    """

    AnyProvider = [KnownTopology.AD, KnownTopology.IPA, KnownTopology.LDAP, KnownTopology.Samba]
    """
    .. topology-mark:: KnownTopologyGroup.AnyProvider
    """

    AnyAD = [KnownTopology.AD, KnownTopology.Samba]
    """
    .. topology-mark:: KnownTopologyGroup.AnyAD
    """

    AnyDC = [KnownTopology.AD, KnownTopology.Samba, KnownTopology.IPA]
    """
    ..topology-mark:: KnownTopologyGroup.AnyDC
    """

    IPATrust = [KnownTopology.IPATrustAD, KnownTopology.IPATrustSamba]
    """
    .. topology-mark:: KnownTopologyGroup.IPATrust
    """
