"""An OpenVPN host reaches a client with an address, a port and its instance's settings, and nothing secret."""

from unittest.mock import AsyncMock

import pytest

from app.core.hosts import _prepare_subscription_inbound_data
from app.core.openvpn import OpenVPNConfig, OpenVPNKeyStore, generate_openvpn_pki, seal_pki
from app.models.host import CreateHost
from app.models.subscription import SubscriptionInboundData

TAG = "ovpn-udp"
# Placeholders in the shape the host path forwards. The core class has already validated the real PKI;
# this module only checks that what it is given is carried to the client unchanged.
_CA_CERT = "-----BEGIN CERTIFICATE-----\nMIIB+zCCAaGgAwIBAgIUAQIDAQABMA0GCSqGSIb3DQEBCwUAMBAxEjAQBgNVBAMMCQAwHhcNMjAwMTAxMDAwMDAwWhcNMzAwMTAxMDAwMDAwWjAQMRIwEAYDVQQDDAlBMAAwDQYJKoZIhvcNAQELBQADgYABAQ\n-----END CERTIFICATE-----\n"
_TLS_CRYPT = (
    "-----BEGIN OpenVPN Static key V1-----\n" + ("0" * 32 + "\n") * 16 + "-----END OpenVPN Static key V1-----\n"
)


def _inbound(**overrides) -> dict:
    inbound = {
        "tag": TAG,
        "protocol": "openvpn",
        "network": "udp",
        "tls": "tls",
        "listen_port": 1194,
        "port": 1194,
        "cipher": "AES-256-GCM",
        "auth": "SHA256",
        "keepalive": "10 60",
        "tun_mtu": 0,
        "redirect_gateway": False,
        "dns_servers": ["1.1.1.1"],
        "max_clients": 0,
        "ca_cert": _CA_CERT,
        "tls_crypt_key": _TLS_CRYPT,
    }
    inbound.update(overrides)
    return inbound


def _host(**overrides) -> CreateHost:
    host = {
        "remark": "vpn.example.com",
        "address": ["198.51.100.7"],
        "inbound_tag": TAG,
        "port": 1194,
        "priority": 1,
    }
    host.update(overrides)
    return CreateHost.model_validate(host)


@pytest.fixture
def use_inbound(monkeypatch):
    def _use(inbound: dict) -> None:
        import app.core.hosts as hosts_module

        monkeypatch.setattr(hosts_module.core_manager, "get_inbound_by_tag", AsyncMock(return_value=inbound))
        return inbound

    return _use


async def _prepare(host: CreateHost) -> SubscriptionInboundData:
    return await _prepare_subscription_inbound_data(host)


@pytest.mark.asyncio
async def test_an_openvpn_host_gets_its_address_port_and_protocol(use_inbound):
    use_inbound(_inbound())

    data = await _prepare(_host())

    assert isinstance(data, SubscriptionInboundData)
    assert data.protocol == "openvpn"
    assert data.address == ["198.51.100.7"]
    assert data.port == [1194]
    assert data.network == "udp"


@pytest.mark.asyncio
async def test_the_instance_port_is_used_when_the_host_sets_none(use_inbound):
    use_inbound(_inbound())

    data = await _prepare(_host(port=None))

    assert data.port == [1194]


@pytest.mark.asyncio
async def test_a_host_port_overrides_the_instance_port(use_inbound):
    use_inbound(_inbound())

    data = await _prepare(_host(port=443))

    assert data.port == [443]


@pytest.mark.asyncio
async def test_the_client_settings_of_the_instance_are_carried_along(use_inbound):
    use_inbound(
        _inbound(
            cipher="CHACHA20-POLY1305",
            auth="SHA512",
            tun_mtu=1400,
            redirect_gateway=True,
            dns_servers=["1.1.1.1", "2606:4700:4700::1111"],
        )
    )

    data = await _prepare(_host())

    assert data.openvpn_cipher == "CHACHA20-POLY1305"
    assert data.openvpn_auth == "SHA512"
    assert data.openvpn_tun_mtu == 1400
    assert data.openvpn_redirect_gateway is True
    assert data.openvpn_dns_servers == ["1.1.1.1", "2606:4700:4700::1111"]
    assert data.openvpn_keepalive == "10 60"


@pytest.mark.asyncio
async def test_the_ca_and_tls_crypt_key_reach_the_client_and_no_private_key_does(use_inbound):
    inbound = _inbound()
    inbound["server_key"] = "sealed:must-never-be-here"
    use_inbound(inbound)

    data = await _prepare(_host())

    assert data.openvpn_ca_cert == _CA_CERT
    assert data.openvpn_tls_crypt_key == _TLS_CRYPT
    assert "server_key" not in data.model_dump() and not hasattr(data, "openvpn_server_key")
    assert "PRIVATE KEY" not in data.model_dump_json()


@pytest.mark.asyncio
async def test_a_host_without_an_address_falls_back_to_the_server_ip_variable(use_inbound):
    use_inbound(_inbound())

    data = await _prepare(_host(address=set()))

    assert data.address == ["{SERVER_IP}"]


@pytest.mark.asyncio
async def test_every_address_of_a_multi_address_host_is_kept(use_inbound):
    use_inbound(_inbound())

    data = await _prepare(_host(address=["198.51.100.7", "203.0.113.9"]))

    assert sorted(data.address) == ["198.51.100.7", "203.0.113.9"]


@pytest.mark.asyncio
async def test_the_tag_is_kept_so_groups_and_users_match_the_node(use_inbound):
    use_inbound(_inbound())

    data = await _prepare(_host())

    assert data.inbound_tag == TAG


@pytest.mark.asyncio
async def test_an_openvpn_host_needs_no_sni_or_transport_settings(use_inbound):
    use_inbound(_inbound())

    data = await _prepare(_host(sni={"ignored.example"}, host={"ignored.example"}, path="/ignored"))

    # The tunnel is TLS against the panel's CA; none of a host's xray-style overrides reach the client.
    assert data.tls_config.tls == "tls"
    assert data.tls_config.sni == [] and data.tls_config.allowinsecure is False
    assert data.transport_config.host == [] and data.transport_config.path == ""


@pytest.mark.asyncio
async def test_status_filter_and_priority_are_preserved(use_inbound):
    use_inbound(_inbound())

    data = await _prepare(_host(priority=7, status=["active"]))

    assert data.priority == 7 and data.status == ["active"]


@pytest.mark.asyncio
async def test_a_tcp_instance_gives_a_tcp_host(use_inbound):
    use_inbound(_inbound(tag="ovpn-tcp", network="tcp", port=443, listen_port=443))

    data = await _prepare(_host(inbound_tag="ovpn-tcp", port=None))

    assert data.network == "tcp" and data.port == [443]


def test_an_inbound_produced_by_the_core_class_is_accepted_by_the_host_path():
    core = OpenVPNConfig(
        {
            "instances": [{"tag": TAG, "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"}],
            "pki": seal_pki(generate_openvpn_pki(), OpenVPNKeyStore("a" * 64)),
        }
    )
    inbound = core.inbounds_by_tag[TAG]

    assert inbound["protocol"] == "openvpn"
    assert set(inbound) >= {"listen_port", "port", "cipher", "auth", "ca_cert", "tls_crypt_key", "network"}
    assert "server_key" not in inbound
