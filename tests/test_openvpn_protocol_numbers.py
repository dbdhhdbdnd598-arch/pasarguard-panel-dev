"""The protocol enum's values are the node's protobuf ``Proxy`` field numbers, and must stay so.

MTProto keeps field 8 and OpenVPN takes 9. A reference fork once reused 8 for OpenVPN, which would make
every Telegram user decode as an OpenVPN user and break the proxy that real users depend on.
"""

import pytest
from PasarGuardNodeBridge.common import service_pb2 as service

from app.models.protocol import ProxyProtocol


def _proxy_field_number(name: str) -> int:
    return service.Proxy.DESCRIPTOR.fields_by_name[name].number


@pytest.mark.parametrize(
    "protocol, field",
    [
        (ProxyProtocol.vmess, "vmess"),
        (ProxyProtocol.vless, "vless"),
        (ProxyProtocol.trojan, "trojan"),
        (ProxyProtocol.shadowsocks, "shadowsocks"),
        (ProxyProtocol.wireguard, "wireguard"),
        (ProxyProtocol.hysteria, "hysteria"),
        (ProxyProtocol.masque, "masque"),
        (ProxyProtocol.mtproto, "mtproto"),
        (ProxyProtocol.openvpn, "open_vpn"),
    ],
)
def test_each_protocol_value_is_its_proxy_field_number(protocol: ProxyProtocol, field: str):
    assert int(protocol) == _proxy_field_number(field)


def test_the_enum_covers_exactly_the_fields_the_bridge_carries():
    assert {int(protocol) for protocol in ProxyProtocol} == {field.number for field in service.Proxy.DESCRIPTOR.fields}


def test_mtproto_and_openvpn_keep_their_numbers_on_the_wire():
    assert int(ProxyProtocol.mtproto) == _proxy_field_number("mtproto") == 8
    assert int(ProxyProtocol.openvpn) == _proxy_field_number("open_vpn") == 9


def test_backend_type_numbers_are_unchanged():
    assert service.BackendType.XRAY == 0
    assert service.BackendType.WIREGUARD == 1
    assert service.BackendType.MTPROTO == 2
    assert service.BackendType.OPEN_VPN == 3
