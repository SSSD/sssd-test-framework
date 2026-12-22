"""Miscellaneous functions."""

from __future__ import annotations

import textwrap
import time

import pytest

from sssd_test_framework.misc import (
    attrs_ad_parse,
    attrs_include_value,
    attrs_parse,
    attrs_to_hash,
    delimiter_parse,
    get_attr,
    ip_to_ptr,
    ip_version,
    parse_ldif,
    parse_package_version,
    retry,
    seconds_to_timespan,
    select_rhel_minimum,
    to_list,
    to_list_of_strings,
    to_list_without_none,
)


def test_attrs_parse__nofilter():
    lines = """
    param1: value1
    param2: value2
    param3: value3
    """
    lines = textwrap.dedent(lines).strip().split("\n")

    expected = {
        "param1": ["value1"],
        "param2": ["value2"],
        "param3": ["value3"],
    }

    assert attrs_parse(lines) == expected


def test_attrs_parse__filter():
    lines = """
    param1: value1
    param2: value2
    param3: value3
    param4: value4
    """
    lines = textwrap.dedent(lines).strip().split("\n")
    expected = {
        "param2": ["value2"],
        "param3": ["value3"],
    }

    assert attrs_parse(lines, ["param2", "param3"]) == expected


@pytest.mark.parametrize(
    "input,expected",
    [
        (
            ["cn: sudorules", "distinguishedName: objectSID=123,cn=id_m", " appings,cn=test,cn=sysdb"],
            {"cn": ["sudorules"], "distinguishedName": ["objectSID=123,cn=id_mappings,cn=test,cn=sysdb"]},
        ),
        (
            [
                "description: My teacher is a good ",
                " one but I do not like him",
                "  very much: he wears a dirty c",
                " oat.",
            ],
            {"description": ["My teacher is a good one but I do not like him very much: he wears a dirty coat."]},
        ),
        (
            ["cn: sudorules", "numbers: one,", "  two,", "  three"],
            {"cn": ["sudorules"], "numbers": ["one, two, three"]},
        ),
        (
            ["\r", "\r", "DistinguishedName: CN=user1,CN=Users,DC=ad-n97b,DC=test\r"],
            {"DistinguishedName": ["CN=user1,CN=Users,DC=ad-n97b,DC=test"]},
        ),
    ],
)
def test_attrs_parse__long_line(input, expected):
    assert attrs_parse(input) == expected


@pytest.mark.parametrize(
    "input,expected, delimiter",
    [
        (
            ["Unique ID: 5fe04e66-da53-4ac0-94f3-fd0cd5cefd6d", "Owner: user1"],
            {"Unique ID": "5fe04e66-da53-4ac0-94f3-fd0cd5cefd6d", "Owner": "user1"},
            ":",
        ),
        (
            ["Unique ID, 5fe04e66-da53-4ac0-94f3-fd0cd5cefd6d", "Owner, user1"],
            {"Unique ID": "5fe04e66-da53-4ac0-94f3-fd0cd5cefd6d", "Owner": "user1"},
            ",",
        ),
    ],
)
def test_delimiter_parse(input, expected, delimiter):
    assert delimiter_parse(input, delimiter=delimiter) == expected


@pytest.mark.parametrize(
    "input,expected",
    [
        (
            [
                "DistinguishedName : CN=username,CN=Users,DC=ad,DC=test",
                "Enabled           : True",
                "GivenName         : dummyfirstname",
                "Name              : username",
                "ObjectClass       : user",
                "SamAccountName    : username",
            ],
            {
                "DistinguishedName": ["CN=username,CN=Users,DC=ad,DC=test"],
                "Enabled": ["True"],
                "GivenName": ["dummyfirstname"],
                "Name": ["username"],
                "ObjectClass": ["user"],
                "SamAccountName": ["username"],
            },
        ),
    ],
)
def test_attrs_parse__strip_extra_white_space(input, expected):
    assert attrs_parse(input) == expected


@pytest.mark.parametrize(
    "value,include,expected",
    [
        ("value1", "value1", ["value1"]),
        (["value1"], "value1", ["value1"]),
        ("value1", "value2", ["value1", "value2"]),
        (["value1"], "value2", ["value1", "value2"]),
    ],
)
def test_attrs_include_value(value, include, expected):
    assert attrs_include_value(value, include) == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        (None, []),
        ([1], [1]),
        ([1, "a"], [1, "a"]),
        (1, [1]),
        ("a", ["a"]),
    ],
)
def test_to_list(value, expected):
    assert to_list(value) == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        (None, []),
        ([1], ["1"]),
        ([1, "a"], ["1", "a"]),
        (1, ["1"]),
        ("a", ["a"]),
    ],
)
def test_to_list_of_strings(value, expected):
    assert to_list_of_strings(value) == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        ([None], []),
        ([1], [1]),
        ([1, None], [1]),
        ([1, None, "a"], [1, "a"]),
    ],
)
def test_to_list_without_none(value, expected):
    assert to_list_without_none(value) == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        (
            """
            # record 1
            dn: cn=1
            cn: sssd
            config: 22

            # record 2
            dn: cn=2
            version: 22
            """,
            {
                "cn=1": {"dn": ["cn=1"], "cn": ["sssd"], "config": ["22"]},
                "cn=2": {"dn": ["cn=2"], "version": ["22"]},
            },
        ),
        (
            """
            # record 1
            dn: cn=1
            cn: 1
            debug: first

            # record 2
            debug: first
            dn: cn=2
            cn: 2
            debug: second
            """,
            {
                "cn=1": {"dn": ["cn=1"], "cn": ["1"], "debug": ["first"]},
                "cn=2": {"dn": ["cn=2"], "cn": ["2"], "debug": ["first", "second"]},
            },
        ),
        (
            """
            # record 1
            dn: cn=sssd
            cn: sssd
            cn: sssd

            # returned 1 records
            # 1 entries
            # 0 referrals
            """,
            {
                "cn=sssd": {"dn": ["cn=sssd"], "cn": ["sssd", "sssd"]},
            },
        ),
        (
            """
            # returned 0 records
            # 0 entries
            # 0 referrals
            """,
            {},
        ),
    ],
)
def test_parse_ldif(value, expected):
    value = textwrap.dedent(value).strip()
    assert parse_ldif(value) == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        (
            {"key1": "value1", "key2": "value2 value2.1", "key3": "value3", "key4": "value4, value4.1"},
            """@{"key1"="value1";"key2"="value2 value2.1";"key3"="value3";"key4"="value4, value4.1"}""",
        )
    ],
)
def test_attrs_to_hash(value, expected):
    assert attrs_to_hash(value) == expected


@pytest.mark.parametrize(
    "seconds",
    [
        (0, "00:00:00"),
        (9, "00:00:09"),
        (59, "00:00:59"),
        (60, "00:01:00"),
        (61, "00:01:01"),
        (119, "00:01:59"),
        (600, "00:10:00"),
        (601, "00:10:01"),
        (3600, "01:00:00"),
        (3601, "01:00:01"),
        (90061, "01.01:01:01"),
    ],
)
def test_seconds_to_timespan(seconds: tuple[int, str]):
    assert seconds_to_timespan(seconds[0]) == seconds[1]


@pytest.mark.parametrize(
    "value, expected, prefixlen",
    [
        ("192.168.1.0", "1.168.192.in-addr.arpa", None),
        ("10.20.30.40", "20.10.in-addr.arpa", 16),
        ("fe80::48b2:6cff:fefc:17ff", "0.0.0.0.0.0.0.0.0.0.0.0.0.8.e.f.ip6.arpa", None),
        ("2001:db8:abcd:1234::1", "4.3.2.1.d.c.b.a.8.b.d.0.1.0.0.2.ip6.arpa", None),
    ],
)
def test_ip_to_ptr(value, expected, prefixlen):
    assert ip_to_ptr(value, prefixlen) == expected


@pytest.mark.parametrize(
    "value,expected",
    [
        ("hostname", None),
        ("hostname.domain.com", None),
        ("192.168.1.1", 4),
        ("192.168.1.256", None),
        ("::1", 6),
        ("001:db8::", 6),
    ],
)
def test_ip_version(value, expected):
    assert ip_version(value) == expected


def test_retry__all_exceptions():
    rounds = []

    @retry(max_retries=5, delay=0)
    def test():
        if len(rounds) < 4:
            rounds.append(True)
            raise Exception("My exception")

        return len(rounds)

    assert test() == 4


def test_retry__single_exception__positive():
    rounds = []

    @retry(max_retries=5, delay=0, on=ValueError)
    def test():
        if len(rounds) < 4:
            rounds.append(True)
            raise ValueError("My exception")

        return len(rounds)

    assert test() == 4


def test_retry__single_exception__negative():
    rounds = []

    @retry(max_retries=5, delay=0, on=ValueError)
    def test():
        if len(rounds) < 4:
            rounds.append(True)
            raise KeyError("My exception")

        return len(rounds)

    with pytest.raises(KeyError):
        test()


def test_retry__multiple_exceptions__positive():
    rounds = []

    @retry(max_retries=5, delay=0, on=(ValueError, KeyError))
    def test():
        if len(rounds) < 2:
            rounds.append(True)
            raise KeyError("My exception")

        if len(rounds) < 4:
            rounds.append(True)
            raise ValueError("My exception")

        return len(rounds)

    assert test() == 4


def test_retry__multiple_exceptions__negative():
    rounds = []

    @retry(max_retries=5, delay=0, on=(TypeError, KeyError))
    def test():
        if len(rounds) < 2:
            rounds.append(True)
            raise KeyError("My exception")

        if len(rounds) < 4:
            rounds.append(True)
            raise ValueError("My exception")

        return len(rounds)

    with pytest.raises(ValueError):
        test()


def test_retry__delay():
    @retry(max_retries=5, delay=1)
    def test():
        raise ValueError("My exception")

    now = time.time()
    with pytest.raises(ValueError):
        test()

    assert time.time() - now >= 5


@pytest.fixture
def get_attr_sample_data():
    return {
        "uid": [1001],
        "enabled": [True],
        "groups": ["admins", "devops"],
        "usercertificate": ["CERTDATA"],
        "empty": [],
        "rawstring": ["hello"],
        "nested": {"level": {"deep": ["value"]}},
        "description": [None],
        "owner": None,
    }


@pytest.mark.parametrize(
    "key, expected, check_membership",
    [
        ("uid", 1001, None),
        ("enabled", True, None),
        ("groups", ["admins", "devops"], "admins"),
        ("nested.level.deep", "value", None),
        ("rawstring", "hello", None),
        ("description", None, None),
        ("owner", None, None),
        ("empty", "", None),
        ("missing", "some value", None),
        ("usercertificate", "CERTDATA", "CERTDATA"),
    ],
)
def test_get_attr(get_attr_sample_data, key, expected, check_membership):
    default_return_value = expected if expected is not None else None
    value = get_attr(get_attr_sample_data, key, default=default_return_value)

    assert value == expected
    if check_membership:
        values = value if isinstance(value, list) else [value]
        assert check_membership in values


@pytest.mark.parametrize(
    "value,expected",
    [
        (
            """
            DistinguishedName : CN=user1,CN=Users,DC=ad,DC=test
            Enabled           : True
            GivenName         : John
            Name              : user1
            SamAccountName    : user1
            """,
            {
                "DistinguishedName": ["CN=user1,CN=Users,DC=ad,DC=test"],
                "Enabled": ["True"],
                "GivenName": ["John"],
                "Name": ["user1"],
                "SamAccountName": ["user1"],
            },
        ),
    ],
)
def test_attrs_ad_parse(value, expected):
    value = textwrap.dedent(value).strip()
    assert attrs_ad_parse(value) == expected


@pytest.mark.parametrize(
    "version,expected",
    [
        (
            "2.13.1-3",
            {"major": 2, "minor": 13, "patch": 1, "prerelease": "", "update": 3, "release": ""},
        ),
        (
            "2.13.1-2.el10",
            {"major": 2, "minor": 13, "patch": 1, "prerelease": "", "update": 2, "release": "el10"},
        ),
        (
            "2.13.1-3.el10_3",
            {"major": 2, "minor": 13, "patch": 1, "prerelease": "", "update": 3, "release": "el10_3"},
        ),
        (
            "2.12.0-1",
            {"major": 2, "minor": 12, "patch": 0, "prerelease": "", "update": 1, "release": ""},
        ),
        (
            "2.9.9",
            {"major": 2, "minor": 9, "patch": 9, "prerelease": "", "update": 0, "release": ""},
        ),
    ],
)
def test_parse_package_version(version, expected):
    assert parse_package_version(version) == expected


def test_parse_package_version__invalid():
    with pytest.raises(ValueError, match="Invalid package version"):
        parse_package_version("not-a-version")


def _package_version_tuple(ver: dict) -> tuple:
    # Same ordering as BaseLinuxHost.compare_package_version.
    return (
        ver.get("major", 0),
        ver.get("minor", 0),
        ver.get("patch", 0),
        ver.get("prerelease", ""),
        ver.get("update", 0),
        ver.get("release", ""),
    )


@pytest.mark.parametrize(
    "installed,minimum,expected_ge",
    [
        # Feature landed in 2.12 must still pass on a newer 2.13 build.
        ("2.13.0", "2.12.0", True),
        ("2.12.5-1", "2.12.0", True),
        ("2.11.9", "2.12.0", False),
        ("2.13.1-4", "2.13.1-3", True),
        ("2.13.1-2", "2.13.1-3", False),
    ],
)
def test_package_version_ordering(installed, minimum, expected_ge):
    installed_t = _package_version_tuple(parse_package_version(installed))
    minimum_t = _package_version_tuple(parse_package_version(minimum))
    assert (installed_t >= minimum_t) is expected_ge


@pytest.mark.parametrize(
    "major,minor,expected",
    [
        (9, 9, "2.9.9-3"),  # major-only match
        (10, 3, "2.12.0-3"),
        (8, 4, "2.4.0-9"),  # exact (major, minor) wins over major
        (8, 10, "2.9.4-5"),  # falls back to major 8
        (7, 9, "1.16.5-10"),
        (11, 0, None),  # unmapped stream
    ],
)
def test_select_rhel_minimum(major, minor, expected):
    versions = {
        7: "1.16.5-10",
        8: "2.9.4-5",
        9: "2.9.9-3",
        10: "2.12.0-3",
        (8, 4): "2.4.0-9",
    }
    assert select_rhel_minimum(versions, major, minor) == expected


def test_require_sssd_version_by_rhel_logic__per_major():
    """Exercise the same lookup + compare path as require_sssd_version_by_rhel."""
    versions = {8: "2.9.4-5", 9: "2.9.9-3", 10: "2.12.0-3"}

    def meets(shortname, major, minor, installed):
        if shortname != "rhel":
            return True
        minimum = select_rhel_minimum(versions, major, minor)
        if minimum is None:
            return True
        installed_t = _package_version_tuple(parse_package_version(installed))
        minimum_t = _package_version_tuple(parse_package_version(minimum))
        return installed_t >= minimum_t

    assert meets("rhel", 9, 9, "2.9.9-3.el9") is True
    assert meets("rhel", 9, 9, "2.9.9-2.el9") is False
    assert meets("rhel", 10, 3, "2.13.1-2.el10") is True
    assert meets("rhel", 10, 2, "2.12.0-2.el10_2") is False
    assert meets("centos", 10, 0, "2.0.0") is True


def test_require_sssd_version_by_rhel_logic__minor_override_and_missing():
    versions = {8: "2.9.4-5", (8, 4): "2.4.0-9"}

    def meets(major, minor, installed, missing_stream="run"):
        minimum = select_rhel_minimum(versions, major, minor)
        if minimum is None:
            return missing_stream == "run"
        installed_t = _package_version_tuple(parse_package_version(installed))
        minimum_t = _package_version_tuple(parse_package_version(minimum))
        return installed_t >= minimum_t

    assert meets(8, 4, "2.4.0-9.el8_4.5") is True
    assert meets(8, 4, "2.4.0-8.el8_4") is False
    assert meets(11, 0, "1.0.0", missing_stream="run") is True
    assert meets(11, 0, "1.0.0", missing_stream="skip") is False
