"""process_host is shared by every format; only an OpenVPN host may be handled differently. For every other
protocol the copy it returns is what it always was: one address picked from the host's, as a string, and one
port picked from the host's, as an int. The OpenVPN host alone keeps every address and its port as lists."""

import asyncio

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
