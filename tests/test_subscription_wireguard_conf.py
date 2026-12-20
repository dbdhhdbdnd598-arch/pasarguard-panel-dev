import io
import json
import zipfile
from urllib.parse import parse_qs, urlsplit

from app.models.subscription import SubscriptionInboundData, TCPTransportConfig, TLSConfig
from app.subscription.links import StandardLinks
from app.subscription.singbox import SingBoxConfiguration
from app.subscription.wireguard import WireGuardConfiguration

INTERFACE_KEYS_EVERY_OFFICIAL_CLIENT_ACCEPTS = {"privatekey", "listenport", "address", "dns", "mtu"}
PEER_KEYS_EVERY_OFFICIAL_CLIENT_ACCEPTS = {"publickey", "presharedkey", "allowedips", "endpoint", "persistentkeepalive"}


def _inbound(**overrides) -> SubscriptionInboundData:
    fields = {
        "remark": "wg-warp",
        "inbound_tag": "wg-warp-inbound",
        "protocol": "wireguard",
        "address": "edge.example.com",
        "port": 51820,
        "network": "udp",
        "tls_config": TLSConfig(tls=None),
        "transport_config": TCPTransportConfig(),
        "wireguard_public_key": "server-pub",
        "wireguard_pre_shared_key": "shared-psk",
        "wireguard_allowed_ips": ["0.0.0.0/0", "::/0"],
        "wireguard_keepalive": 25,
        "wireguard_mtu": 1280,
        "wireguard_reserved": "1,2,3",
        "wireguard_dns": ["1.1.1.1"],
        "priority": 0,
    }
    fields.update(overrides)
    return SubscriptionInboundData(**fields)


def _settings() -> dict:
    return {"private_key": "client-priv", "peer_ips": ["10.0.0.2/32"]}


def _conf_files(inbound: SubscriptionInboundData) -> dict[str, str]:
    conf = WireGuardConfiguration()
    conf.add("wg-warp", "edge.example.com", inbound, _settings())
    with zipfile.ZipFile(io.BytesIO(conf.render())) as archive:
        return {name: archive.read(name).decode() for name in archive.namelist()}


def _sections(text: str) -> dict[str, dict[str, str]]:
    sections: dict[str, dict[str, str]] = {}
    current = None
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        if line.startswith("[") and line.endswith("]"):
            current = sections.setdefault(line[1:-1].lower(), {})
            continue
        key, _, value = line.partition("=")
        current[key.strip().lower()] = value.strip()
    return sections


def test_the_conf_file_carries_only_keys_every_official_wireguard_client_accepts():
    files = _conf_files(_inbound())
    assert len(files) == 1
    sections = _sections(next(iter(files.values())))
    assert set(sections) == {"interface", "peer"}
    assert set(sections["interface"]) <= INTERFACE_KEYS_EVERY_OFFICIAL_CLIENT_ACCEPTS, sections["interface"]
    assert set(sections["peer"]) <= PEER_KEYS_EVERY_OFFICIAL_CLIENT_ACCEPTS, sections["peer"]
    assert "reserved" not in next(iter(files.values())).lower()


def test_the_conf_file_keeps_every_standard_setting_of_a_reserved_host():
    sections = _sections(next(iter(_conf_files(_inbound()).values())))
    assert sections["interface"] == {
        "privatekey": "client-priv",
        "address": "10.0.0.2/32",
        "mtu": "1280",
        "dns": "1.1.1.1",
    }
    assert sections["peer"] == {
        "publickey": "server-pub",
        "allowedips": "0.0.0.0/0, ::/0",
        "endpoint": "edge.example.com:51820",
        "presharedkey": "shared-psk",
        "persistentkeepalive": "25",
    }


def test_formats_that_understand_reserved_still_carry_it():
    links = StandardLinks()
    links.add("wg-warp", "edge.example.com", _inbound(), _settings())
    uri = links.render().strip().splitlines()[0]
    assert uri.startswith("wireguard://")
    assert parse_qs(urlsplit(uri).query)["reserved"] == ["1,2,3"]

    singbox = SingBoxConfiguration()
    singbox.add("wg-warp", "edge.example.com", _inbound(), _settings())
    endpoint = json.loads(singbox.render())["endpoints"][0]
    assert endpoint["peers"][0]["reserved"] == [1, 2, 3]


# --- one host's .conf by the host's id: the subscription page links each host alone (mini-phase 20) ---


def _conf_files_with_ids(*inbounds: SubscriptionInboundData) -> tuple[WireGuardConfiguration, dict[int, str]]:
    conf = WireGuardConfiguration()
    for inbound in inbounds:
        conf.add(inbound.remark, inbound.address, inbound, _settings())
    return conf, conf.host_configs()


def test_a_hosts_own_conf_is_the_file_the_zip_holds_for_it():
    """The page links each host's .conf by id; what that link serves must be the very file the zip holds
    for the host, to the byte."""
    netherlands = _inbound(id=50, remark="Netherlands")
    germany = _inbound(id=51, remark="Germany", address="185.0.0.1")
    conf, by_id = _conf_files_with_ids(netherlands, germany)

    with zipfile.ZipFile(io.BytesIO(conf.render())) as archive:
        zipped = {name: archive.read(name).decode() for name in archive.namelist()}

    assert sorted(by_id) == [50, 51]
    assert set(by_id.values()) == set(zipped.values())
    assert "Endpoint = edge.example.com:51820" in by_id[50]
    assert "Endpoint = 185.0.0.1:51820" in by_id[51]
    assert conf.host_config(50) == by_id[50]
    assert conf.host_config(999) == ""


def test_a_host_with_no_id_is_not_reachable_alone_but_is_still_in_the_zip():
    no_id = _inbound(remark="NoId")
    conf, by_id = _conf_files_with_ids(no_id)

    assert by_id == {}
    with zipfile.ZipFile(io.BytesIO(conf.render())) as archive:
        assert archive.namelist() == ["NoId.conf"]


def test_two_hosts_with_the_same_remark_are_two_ids_with_their_own_file():
    first = _inbound(id=7, remark="Edge", address="198.51.100.1")
    second = _inbound(id=8, remark="Edge", address="198.51.100.2")
    _, by_id = _conf_files_with_ids(first, second)

    assert sorted(by_id) == [7, 8]
    assert "Endpoint = 198.51.100.1:51820" in by_id[7]
    assert "Endpoint = 198.51.100.2:51820" in by_id[8]
