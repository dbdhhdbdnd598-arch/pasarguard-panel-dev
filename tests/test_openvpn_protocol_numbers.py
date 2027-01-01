"""The protocol enum's values are the node's protobuf ``Proxy`` field numbers, and must stay so.

MTProto keeps field 8 and OpenVPN takes 9. A reference fork once reused 8 for OpenVPN, which would make
every Telegram user decode as an OpenVPN user and break the proxy that real users depend on.
"""

import pytest
from PasarGuardNodeBridge.common import service_pb2 as service

from app.models.protocol import ProxyProtocol

_PROTOCOL_FIELDS = {
    ProxyProtocol.vmess: "vmess",
    ProxyProtocol.vless: "vless",
    ProxyProtocol.trojan: "trojan",
    ProxyProtocol.shadowsocks: "shadowsocks",
    ProxyProtocol.wireguard: "wireguard",
    ProxyProtocol.hysteria: "hysteria",
    ProxyProtocol.masque: "masque",
    ProxyProtocol.mtproto: "mtproto",
    ProxyProtocol.openvpn: "open_vpn",
}


def _proxy_field_number(name: str) -> int:
    return service.Proxy.DESCRIPTOR.fields_by_name[name].number


@pytest.mark.parametrize("protocol, field", list(_PROTOCOL_FIELDS.items()))
def test_each_protocol_value_is_its_proxy_field_number(protocol: ProxyProtocol, field: str):
    assert int(protocol) == _proxy_field_number(field)


def test_every_protocol_is_a_field_of_the_bridge_with_its_number():
    fields = {field.number: field.name for field in service.Proxy.DESCRIPTOR.fields}
    for protocol in ProxyProtocol:
        assert fields[int(protocol)], f"{protocol.name} has no Proxy field number {int(protocol)}"


def test_no_bridge_field_shares_a_number_with_a_protocol_under_another_name():
    """The official bridge carries Pro logins the panel does not offer. They sit on numbers of their own (from 10
    up, and 100), so none of them is ever read as one of ours, and none of ours is read as one of them."""
    # the bridge's name for each of ours: identical, except the one the node's proto spells open_vpn
    ours = {int(protocol): field for protocol, field in _PROTOCOL_FIELDS.items()}
    for field in service.Proxy.DESCRIPTOR.fields:
        assert field.name == ours.get(field.number, field.name), (field.name, field.number)
    assert [field.number for field in service.Proxy.DESCRIPTOR.fields if field.number < 10] == sorted(ours)


def test_mtproto_and_openvpn_keep_their_numbers_on_the_wire():
    assert int(ProxyProtocol.mtproto) == _proxy_field_number("mtproto") == 8
    assert int(ProxyProtocol.openvpn) == _proxy_field_number("open_vpn") == 9


def test_backend_type_numbers_are_unchanged():
    assert service.BackendType.XRAY == 0
    assert service.BackendType.WIREGUARD == 1
    assert service.BackendType.MTPROTO == 2
    assert service.BackendType.OPEN_VPN == 3
