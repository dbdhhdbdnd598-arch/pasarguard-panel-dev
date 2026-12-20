"""The OpenVPN endpoints an admin can give a host: each one {address, port, protocol}, written into the .ovpn
as its own <connection> block. The list is optional; a host without one keeps using its address and port."""

import pytest
from pydantic import ValidationError

from app.models.host import MAX_OPENVPN_ENDPOINTS, BaseHost, CreateHost, OpenVPNEndpoint

UDP = {"address": "198.51.100.1", "port": 1194, "protocol": "udp"}
TCP = {"address": "vpn.example.net", "port": 443, "protocol": "tcp"}


def _host(**fields) -> CreateHost:
    return CreateHost.model_validate({"remark": "NL", "address": ["198.51.100.1"], "priority": 1, **fields})


def test_a_host_without_endpoints_has_none():
    assert _host().openvpn_endpoints is None


def test_an_explicit_none_and_an_empty_list_both_mean_no_endpoints():
    assert _host(openvpn_endpoints=None).openvpn_endpoints is None
    assert _host(openvpn_endpoints=[]).openvpn_endpoints is None


def test_endpoints_are_kept_in_the_order_they_were_given():
    host = _host(openvpn_endpoints=[UDP, TCP])

    assert [endpoint.model_dump() for endpoint in host.openvpn_endpoints] == [UDP, TCP]


def test_the_endpoints_are_read_back_on_a_saved_host():
    """The column is JSON; what the database hands back is what the response and the subscription get."""
    host = BaseHost.model_validate(
        {"id": 1, "remark": "NL", "address": ["198.51.100.1"], "priority": 1, "openvpn_endpoints": [UDP]}
    )

    assert host.openvpn_endpoints[0].address == UDP["address"]
    assert host.openvpn_endpoints[0].port == 1194
    assert host.openvpn_endpoints[0].protocol == "udp"


@pytest.mark.parametrize(
    "address",
    [
        "",
        "  ",
        "a b",
        "a\tb",
        "a\nb",
        "a\rb",
        "a\x00b",
        "a#b",
        'a"b',
        "a\\b",
        "a<b",
        "a,b",
        "a/b",
        "a;b",
        "a$b",
        "a£b",
        "\na",
        "a\n",
    ],
)
def test_an_address_that_is_not_one_bare_token_is_refused(address):
    """A remote is written as one bare token (the renderer's own check); anything that could split it or open
    a quote, a comment or a directive is refused at save time rather than at render time."""
    with pytest.raises(ValidationError):
        _host(openvpn_endpoints=[{**UDP, "address": address}])


def test_an_ip_a_domain_and_an_ipv6_address_are_accepted():
    for address in ("198.51.100.1", "vpn.example.net", "2001:db8::1", "vpn-1.example-host.co"):
        assert _host(openvpn_endpoints=[{**UDP, "address": address}]).openvpn_endpoints[0].address == address


@pytest.mark.parametrize("port", [0, -1, 65536, 100000, True, "1194", 1194.5, None])
def test_a_port_outside_1_to_65535_or_not_an_int_is_refused(port):
    with pytest.raises(ValidationError):
        _host(openvpn_endpoints=[{**UDP, "port": port}])


@pytest.mark.parametrize("port", [1, 1194, 65535])
def test_the_port_bounds_are_accepted(port):
    assert _host(openvpn_endpoints=[{**UDP, "port": port}]).openvpn_endpoints[0].port == port


@pytest.mark.parametrize("protocol", ["UDP", "Tcp", "http", "udp6", "tcp6", "", None, 1, ["udp"]])
def test_the_protocol_must_be_exactly_udp_or_tcp(protocol):
    with pytest.raises(ValidationError):
        _host(openvpn_endpoints=[{**UDP, "protocol": protocol}])


def test_a_duplicate_endpoint_is_dropped_and_the_order_kept():
    host = _host(openvpn_endpoints=[UDP, TCP, UDP])

    assert [endpoint.model_dump() for endpoint in host.openvpn_endpoints] == [UDP, TCP]


def test_a_missing_field_is_refused():
    for field in ("address", "port", "protocol"):
        with pytest.raises(ValidationError):
            _host(openvpn_endpoints=[{key: value for key, value in UDP.items() if key != field}])


def test_the_list_is_capped():
    full = [{**UDP, "port": 1000 + index} for index in range(MAX_OPENVPN_ENDPOINTS)]

    assert len(_host(openvpn_endpoints=full).openvpn_endpoints) == MAX_OPENVPN_ENDPOINTS
    with pytest.raises(ValidationError):
        _host(openvpn_endpoints=[*full, TCP])


def test_an_endpoint_is_not_a_dict():
    with pytest.raises(ValidationError):
        _host(openvpn_endpoints=["198.51.100.1:1194:udp"])


def test_the_cap_is_32():
    assert MAX_OPENVPN_ENDPOINTS == 32


def test_an_endpoint_does_not_leak_into_the_hosts_other_fields():
    """The endpoints live beside the address and port, never in them."""
    host = _host(openvpn_endpoints=[TCP])

    assert host.address == {"198.51.100.1"}
    assert host.port is None
    assert set(OpenVPNEndpoint.model_fields) == {"address", "port", "protocol"}
