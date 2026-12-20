"""process_host is shared by every format; only an OpenVPN host may be handled differently. For every other
protocol the copy it returns is what it always was: one address picked from the host's, as a string, and one
port picked from the host's, as an int. The OpenVPN host alone keeps every address and its port as lists."""

import asyncio
import json

import pytest

from app.models.subscription import SubscriptionInboundData, TCPTransportConfig, TLSConfig
from app.subscription.share import process_host

ADDRESSES = ["198.51.100.1", "203.0.113.9", "192.0.2.5"]
SETTINGS = {"username": "u", "password": "p"}


def _inbound(protocol: str, network: str = "tcp") -> SubscriptionInboundData:
    return SubscriptionInboundData(
        remark="H",
        inbound_tag="tag",
        protocol=protocol,
        address=list(ADDRESSES),
        port=[443, 8443],
        network=network,
        tls_config=TLSConfig(),
        transport_config=TCPTransportConfig(path="", host=[]),
    )


def _process(inbound: SubscriptionInboundData):
    """process_host as the pipeline calls it: the user may use the inbound, and has settings for its protocol."""
    return asyncio.run(process_host(inbound, {}, [inbound.inbound_tag], {inbound.protocol: dict(SETTINGS)}, None))


def _run(protocol: str, network: str = "tcp"):
    return _process(_inbound(protocol, network))


@pytest.mark.parametrize("protocol", ["vless", "vmess", "trojan", "shadowsocks", "wireguard", "mtproto"])
def test_every_other_protocol_still_gets_one_address_and_one_port(protocol):
    copy, _ = _run(protocol)

    assert copy.address in ADDRESSES, "one address, as a string"
    assert copy.port in (443, 8443), "one port, as an int"


def test_every_other_protocol_spreads_requests_across_the_addresses():
    """The point of the pick for the other formats: over many renders every address is used."""
    seen = {_run("vless")[0].address for _ in range(60)}

    assert seen == set(ADDRESSES)


def test_an_openvpn_host_keeps_every_address_and_its_port():
    copy, _ = _run("openvpn", "udp")

    assert sorted(copy.address) == sorted(ADDRESSES)
    assert copy.port == [443, 8443]


def test_an_openvpn_host_with_a_port_is_kept_as_the_one_port():
    inbound = _inbound("openvpn", "udp")
    inbound.port = [1194]

    copy, _ = _process(inbound)

    assert copy.port == [1194]


def test_an_openvpn_host_keeps_its_endpoints_untouched():
    inbound = _inbound("openvpn", "udp")
    inbound.openvpn_endpoints = [{"address": "198.51.100.1", "port": 1194, "protocol": "udp"}]

    copy, _ = _process(inbound)

    assert copy.openvpn_endpoints == inbound.openvpn_endpoints


# --- the snapshot of prepared hosts that a multi-worker install keeps in NATS ---


def test_a_snapshot_taken_before_endpoints_existed_is_not_served():
    """A multi-worker install keeps its prepared hosts in NATS under a key named for the release's shape.
    A snapshot written by the previous release holds hosts without ``openvpn_endpoints``; loaded as it is,
    every host with endpoints would be served without them until it was edited again. The key is moved
    whenever what an unchanged host prepares to changes, so such a snapshot is never found."""
    from app.core.hosts import HostManager
    from app.models.subscription import SubscriptionInboundData

    assert HostManager.STATE_CACHE_KEY != "state_v9"

    # a snapshot written by the previous release: the same host, without the endpoints key
    old_snapshot = json.loads(_inbound("openvpn", "udp").model_dump_json())
    del old_snapshot["openvpn_endpoints"]
    host = SubscriptionInboundData.model_validate(old_snapshot)
    assert host.openvpn_endpoints is None  # what the previous release's snapshot becomes when loaded


def test_the_endpoints_survive_the_json_round_trip_through_the_snapshot():
    import json

    from app.models.subscription import SubscriptionInboundData

    inbound = _inbound("openvpn", "udp")
    inbound.openvpn_endpoints = [
        {"address": "198.51.100.1", "port": 1194, "protocol": "udp"},
        {"address": "vpn.example.net", "port": 443, "protocol": "tcp"},
    ]

    restored = SubscriptionInboundData.model_validate(json.loads(inbound.model_dump_json()))

    assert restored.openvpn_endpoints == inbound.openvpn_endpoints


def test_render_refuses_a_credential_that_would_break_the_config_like_the_public_functions_do():
    """``OpenVPNConfiguration.render`` used to check only that a password was present, so a NUL in it was
    written into the profile where ``openvpn_profile`` refuses it."""
    from app.subscription.openvpn import OpenVPNConfiguration
    from tests.test_openvpn_subscription import _inbound as openvpn_host

    conf = OpenVPNConfiguration("inline", "udp")
    conf.add("NL", ["198.51.100.1"], openvpn_host(), {"username": "u", "password": "a\x00b"})
    assert conf.remotes, "the host must reach the render, or this test proves nothing"

    with pytest.raises(ValueError):
        conf.render()
