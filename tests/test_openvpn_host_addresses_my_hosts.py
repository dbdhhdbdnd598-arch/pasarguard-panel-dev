"""My Hosts and an OpenVPN host. A reseller admin can hide, reorder and rename the shared hosts for their own
subscribers. Renaming changes the host's remark, which names its file in the zip; it never changes where the
host is reached, so the addresses, port and transport are served exactly as the owner saved them."""

import io
import re
import zipfile

from app.core.host_preferences import personalize_hosts
from app.models.subscription import SubscriptionInboundData, TCPTransportConfig, TLSConfig
from app.subscription.openvpn import OpenVPNConfiguration
from tests.test_openvpn_subscription import CA, TLS_CRYPT, _settings

REMOTE = re.compile(r"^remote (\S+) (\d+) (udp|tcp)$", re.MULTILINE)
ADDRESSES = ["198.51.100.1", "203.0.113.9"]


def _host(
    host_id: int, remark: str, *, addresses=None, network: str = "udp", port: int = 1194
) -> SubscriptionInboundData:
    return SubscriptionInboundData(
        id=host_id,
        remark=remark,
        inbound_tag=f"ovpn-{host_id}",
        protocol="openvpn",
        address=list(addresses or ADDRESSES),
        port=[port],
        network=network,
        tls_config=TLSConfig(tls="tls"),
        transport_config=TCPTransportConfig(path="", host=[]),
        openvpn_ca_cert=CA,
        openvpn_tls_crypt_key=TLS_CRYPT,
        openvpn_core_id=7,
    )


def _preferences(**hosts: dict) -> dict:
    return {"hosts": {str(host_id): entry for host_id, entry in hosts.items()}}


def _zip(hosts: list[SubscriptionInboundData]) -> dict[str, str]:
    conf = OpenVPNConfiguration(variant="all")
    for inbound in hosts:
        conf.add(inbound.remark, list(inbound.address), inbound, _settings())
    with zipfile.ZipFile(io.BytesIO(conf.render(core_names={7: "Amsterdam"}))) as archive:
        return {name: archive.read(name).decode() for name in archive.namelist()}


# --- what My Hosts changes, and what it does not ---


def test_a_renamed_host_keeps_its_addresses_port_and_transport():
    host = _host(1, "Netherlands")

    (personalized,) = personalize_hosts([host], _preferences(**{"1": {"remark": "Amsterdam-01"}}))

    assert personalized.remark == "Amsterdam-01"
    assert sorted(personalized.address) == sorted(ADDRESSES)
    assert personalized.port == [1194]
    assert personalized.network == "udp"
    assert personalized.openvpn_core_id == 7


def test_my_hosts_never_touches_the_address_even_when_the_preference_carries_one():
    """The preference schema has no address field; one smuggled in is ignored, so a reseller cannot point
    a subscriber at a server of their own."""
    host = _host(1, "Netherlands")

    (personalized,) = personalize_hosts([host], _preferences(**{"1": {"remark": "X", "address": ["evil.example"]}}))

    assert sorted(personalized.address) == sorted(ADDRESSES)


def test_a_hidden_host_is_not_served_and_the_others_keep_their_addresses():
    hosts = [_host(1, "Netherlands"), _host(2, "Germany", addresses=["192.0.2.9"])]

    personalized = personalize_hosts(hosts, _preferences(**{"1": {"enabled": False}}))

    assert [host.remark for host in personalized] == ["Germany"]
    assert list(personalized[0].address) == ["192.0.2.9"]


def test_a_reordered_host_is_served_in_that_order_with_the_same_remotes():
    hosts = [_host(1, "Netherlands"), _host(2, "Germany", addresses=["192.0.2.9"])]

    personalized = personalize_hosts(hosts, _preferences(**{"1": {"priority": 2}, "2": {"priority": 1}}))

    assert [host.id for host in personalized] == [2, 1]
    assert list(personalized[0].address) == ["192.0.2.9"]
    assert sorted(personalized[1].address) == sorted(ADDRESSES)


# --- what the user downloads ---


def test_the_zip_file_of_a_renamed_host_is_named_by_the_new_remark():
    (host,) = personalize_hosts([_host(1, "Netherlands")], _preferences(**{"1": {"remark": "AMS"}}))

    assert list(_zip([host])) == ["pg-42-openvpn-ams-udp.ovpn"]


def test_the_renamed_hosts_file_holds_the_same_remotes_as_the_shared_one():
    shared = _host(1, "Netherlands")
    (renamed,) = personalize_hosts([_host(1, "Netherlands")], _preferences(**{"1": {"remark": "AMS"}}))

    shared_files, renamed_files = _zip([shared]), _zip([renamed])

    # both of the host's addresses, sorted
    assert (
        REMOTE.findall(next(iter(shared_files.values())))
        == REMOTE.findall(next(iter(renamed_files.values())))
        == [("198.51.100.1", "1194", "udp"), ("203.0.113.9", "1194", "udp")]
    )


def test_a_host_with_several_addresses_gives_all_of_them_under_its_new_name():
    (host,) = personalize_hosts(
        [_host(1, "Netherlands", addresses=ADDRESSES)], _preferences(**{"1": {"remark": "AMS"}})
    )

    files = _zip([host])

    assert list(files) == ["pg-42-openvpn-ams-udp.ovpn"]
    assert REMOTE.findall(next(iter(files.values()))) == [
        ("198.51.100.1", "1194", "udp"),
        ("203.0.113.9", "1194", "udp"),
    ]


def test_a_tcp_host_keeps_its_transport_in_its_file_name_and_remotes():
    (host,) = personalize_hosts(
        [_host(1, "Netherlands", network="tcp", port=443)], _preferences(**{"1": {"remark": "AMS"}})
    )

    files = _zip([host])

    assert list(files) == ["pg-42-openvpn-ams-tcp.ovpn"]
    assert REMOTE.findall(next(iter(files.values()))) == [
        ("198.51.100.1", "443", "tcp"),
        ("203.0.113.9", "443", "tcp"),
    ]


def test_two_resellers_renaming_the_same_host_differ_only_in_the_file_name():
    host = _host(1, "Netherlands")
    (mine,) = personalize_hosts([host], _preferences(**{"1": {"remark": "Mine"}}))
    (theirs,) = personalize_hosts([host], _preferences(**{"1": {"remark": "Theirs"}}))

    mine_files, theirs_files = _zip([mine]), _zip([theirs])

    assert list(mine_files) == ["pg-42-openvpn-mine-udp.ovpn"]
    assert list(theirs_files) == ["pg-42-openvpn-theirs-udp.ovpn"]
    assert next(iter(mine_files.values())) == next(iter(theirs_files.values()))
    # The shared object is never modified by personalization.
    assert host.remark == "Netherlands"
