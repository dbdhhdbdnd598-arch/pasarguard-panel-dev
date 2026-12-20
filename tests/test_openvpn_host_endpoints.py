"""One OpenVPN host, several ways to reach it. A host with ``openvpn_endpoints`` writes every endpoint as its
own <connection> block; a host without them writes every address of ``address``, never a random one of them."""

import hashlib
import io
import re
import zipfile

from app.subscription.openvpn import ALL_VARIANT, SPLIT_VARIANT, OpenVPNConfiguration
from tests.test_openvpn_per_core import OTHER_CA, OTHER_TLS
from tests.test_openvpn_subscription import CA, TLS_CRYPT, _inbound, _settings

UDP_ENDPOINT = {"address": "198.51.100.1", "port": 1194, "protocol": "udp"}
TCP_ENDPOINT = {"address": "198.51.100.2", "port": 443, "protocol": "tcp"}
DNS_ENDPOINT = {"address": "vpn.example.net", "port": 53, "protocol": "udp"}
ENDPOINTS = [UDP_ENDPOINT, TCP_ENDPOINT, DNS_ENDPOINT]

REMOTE = re.compile(r"^remote (\S+) (\d+) (udp|tcp)$", re.MULTILINE)
BLOCK = re.compile(r"^<connection>\n(.*?)^</connection>$", re.MULTILINE | re.DOTALL)


def _host(
    *,
    tag: str = "ovpn-udp",
    network: str = "udp",
    port: int | list[int] = 1194,
    addresses: list[str] | None = None,
    endpoints: list[dict] | None = None,
    remark: str = "Netherlands",
    core_id: int = 7,
    ca: str = CA,
    tls: str = TLS_CRYPT,
):
    """A host as the pipeline hands it to OpenVPNConfiguration: every address still on it, endpoints beside."""
    inbound = _inbound(
        tag=tag,
        network=network,
        port=port,
        address=addresses or ["198.51.100.1"],
        remark=remark,
        ca_cert=ca,
        tls_crypt_key=tls,
    )
    inbound.openvpn_core_id = core_id
    inbound.openvpn_endpoints = endpoints
    return inbound


def _conf(variant: str = "inline", protocol: str = "udp", core_id: int | None = None) -> OpenVPNConfiguration:
    return OpenVPNConfiguration(variant, protocol, core_id)


def _add(conf: OpenVPNConfiguration, *hosts, settings: dict | None = None) -> OpenVPNConfiguration:
    """Add each host the way process_inbounds_and_tags does: every address of the host, as a list."""
    for inbound in hosts:
        conf.add(inbound.remark, list(inbound.address), inbound, _settings() if settings is None else settings)
    return conf


def _profile(*hosts, protocol: str = "udp", core_id: int | None = None) -> str:
    return _add(_conf(protocol=protocol, core_id=core_id), *hosts).render().decode()


def _zip(*hosts, variant: str = ALL_VARIANT, protocol: str = "udp") -> dict[str, str]:
    conf = _add(_conf(variant, protocol), *hosts)
    with zipfile.ZipFile(io.BytesIO(conf.render(core_names={7: "Amsterdam"}))) as archive:
        assert archive.testzip() is None
        return {name: archive.read(name).decode() for name in archive.namelist()}


def _remotes(profile: str) -> list[tuple[str, str, str]]:
    return REMOTE.findall(profile)


# --- the bug: a host with several addresses wrote one of them, picked at random ---


def test_a_host_with_several_addresses_writes_every_one_of_them():
    """Before: random.choice picked one address per request, so a two-address host gave a .ovpn that could
    only ever reach one of its two servers, and a different one on the next request."""
    host = _host(addresses=["203.0.113.9", "198.51.100.1"])

    assert _remotes(_profile(host)) == [("198.51.100.1", "1194", "udp"), ("203.0.113.9", "1194", "udp")]


def test_the_addresses_are_in_a_stable_sorted_order():
    host = _host(addresses=["203.0.113.9", "198.51.100.1", "192.0.2.5"])

    assert _profile(host) == _profile(host)
    assert [address for address, _, _ in _remotes(_profile(host))] == ["192.0.2.5", "198.51.100.1", "203.0.113.9"]


def test_one_address_gives_exactly_one_connection_block_as_before():
    profile = _profile(_host())

    assert profile.count("<connection>") == 1
    assert _remotes(profile) == [("198.51.100.1", "1194", "udp")]


def test_a_host_with_no_address_still_renders_the_server_ip_placeholder():
    assert _remotes(_profile(_host(addresses=["{SERVER_IP}"]))) == [("{SERVER_IP}", "1194", "udp")]


def test_the_host_port_is_used_for_every_address_and_the_instance_port_when_the_host_has_none():
    """The host's port (an int) wins; without one the instance's listen port (a one-item list) is used."""
    host_port = _host(port=443, addresses=["198.51.100.1", "203.0.113.9"])
    instance_port = _host(port=[1194], addresses=["198.51.100.1", "203.0.113.9"])

    assert _remotes(_profile(host_port)) == [("198.51.100.1", "443", "udp"), ("203.0.113.9", "443", "udp")]
    assert _remotes(_profile(instance_port)) == [("198.51.100.1", "1194", "udp"), ("203.0.113.9", "1194", "udp")]


def test_every_address_of_a_simple_host_in_the_same_file_is_under_the_hosts_own_transport():
    tcp_host = _host(network="tcp", port=443, addresses=["198.51.100.7", "198.51.100.8"])

    assert _remotes(_profile(tcp_host, protocol="tcp")) == [
        ("198.51.100.7", "443", "tcp"),
        ("198.51.100.8", "443", "tcp"),
    ]


# --- a host with endpoints: every endpoint is a connection block ---


def test_every_endpoint_becomes_a_connection_block_and_the_simple_address_is_not_written():
    host = _host(addresses=["203.0.113.1"], endpoints=ENDPOINTS)

    profile = _profile(host)

    assert _remotes(profile) == [
        ("198.51.100.1", "1194", "udp"),
        ("198.51.100.2", "443", "tcp"),
        ("vpn.example.net", "53", "udp"),
    ]
    assert "203.0.113.1" not in profile


def test_every_connection_block_declares_its_own_proto_so_udp_and_tcp_sit_side_by_side():
    profile = _profile(_host(endpoints=ENDPOINTS))

    assert BLOCK.findall(profile) == [
        "remote 198.51.100.1 1194 udp\nproto udp\n",
        "remote 198.51.100.2 443 tcp\nproto tcp\n",
        "remote vpn.example.net 53 udp\nproto udp\n",
    ]


def test_the_file_opens_with_proto_udp_and_the_tcp_block_carries_its_own():
    """The file's proto stays udp, what OpenVPN 2.x expects of the first block; tcp is declared inside its block."""
    profile = _profile(_host(endpoints=ENDPOINTS))

    assert re.search(r"^proto udp$", profile, re.MULTILINE)
    assert profile.index("proto tcp") > profile.index("<connection>")


def test_the_endpoints_are_written_in_the_order_they_were_saved_in():
    host = _host(endpoints=[DNS_ENDPOINT, TCP_ENDPOINT, UDP_ENDPOINT])

    assert [address for address, _, _ in _remotes(_profile(host))] == [
        "vpn.example.net",
        "198.51.100.2",
        "198.51.100.1",
    ]


def test_the_pki_comes_once_before_the_connection_blocks_then_the_credentials():
    profile = _profile(_host(endpoints=ENDPOINTS))

    assert profile.count("<ca>") == 1 and profile.count("<tls-crypt>") == 1
    assert f"<ca>\n{CA}</ca>" in profile and f"<tls-crypt>\n{TLS_CRYPT}</tls-crypt>" in profile
    assert profile.index("</tls-crypt>") < profile.index("<connection>") < profile.index("<auth-user-pass>")


def test_an_empty_endpoints_list_means_the_addresses_are_used():
    host = _host(addresses=["198.51.100.1", "203.0.113.9"], endpoints=[])

    assert _remotes(_profile(host)) == [("198.51.100.1", "1194", "udp"), ("203.0.113.9", "1194", "udp")]


def test_a_host_whose_endpoint_the_renderer_refuses_is_left_out_and_the_others_are_kept():
    """One bad remote would make OpenVPN refuse the whole file, so the host is dropped, not the file."""
    broken = _host(endpoints=[{"address": "bad address", "port": 1194, "protocol": "udp"}], remark="Broken")
    good = _host(addresses=["203.0.113.5"], remark="Good")

    assert _remotes(_profile(broken, good)) == [("203.0.113.5", "1194", "udp")]


def test_a_host_without_endpoints_renders_exactly_as_one_whose_list_is_none():
    assert _profile(_host(endpoints=[])) == _profile(_host(endpoints=None))
    assert _profile(_host(endpoints=None)) == _profile(_host())


def test_a_host_with_one_endpoint_renders_the_same_file_as_a_simple_host_with_that_address():
    """One endpoint is the simple case written the long way round; nothing else about the file differs."""
    via_endpoints = _host(endpoints=[{"address": "198.51.100.1", "port": 1194, "protocol": "udp"}])

    assert _profile(via_endpoints) == _profile(_host())


# --- two hosts ---


def test_two_hosts_each_give_their_own_connections_in_one_file():
    netherlands = _host(endpoints=[UDP_ENDPOINT], remark="Netherlands")
    germany = _host(endpoints=[{"address": "198.51.100.9", "port": 443, "protocol": "tcp"}], remark="Germany")

    assert _remotes(_profile(netherlands, germany)) == [("198.51.100.1", "1194", "udp"), ("198.51.100.9", "443", "tcp")]


def test_two_hosts_of_one_core_share_one_pki_in_the_one_file_profile():
    profile = _profile(_host(endpoints=[UDP_ENDPOINT]), _host(endpoints=[TCP_ENDPOINT], remark="Germany"))

    assert profile.count("<ca>") == 1 and profile.count("<tls-crypt>") == 1


# --- /openvpn-tcp: only the tcp endpoints ---


def test_the_tcp_profile_holds_only_the_tcp_endpoints_of_a_host():
    assert _remotes(_profile(_host(endpoints=ENDPOINTS), protocol="tcp")) == [("198.51.100.2", "443", "tcp")]


def test_the_tcp_profile_leaves_out_a_host_that_has_no_tcp_endpoint():
    udp_only = _host(endpoints=[UDP_ENDPOINT], remark="UdpOnly")
    mixed = _host(endpoints=ENDPOINTS, remark="Mixed")

    tcp = _profile(udp_only, mixed, protocol="tcp")

    assert _remotes(tcp) == [("198.51.100.2", "443", "tcp")]
    assert "198.51.100.1" not in tcp


def test_the_default_profile_holds_every_endpoint_of_a_mixed_host_udp_and_tcp():
    """The default route is what a user imports from the URL or the bare link: it must carry all of the
    host's endpoints, not only the udp ones, or a tcp-only endpoint would never be reached."""
    profile = _profile(_host(endpoints=ENDPOINTS))

    assert _remotes(profile) == [
        ("198.51.100.1", "1194", "udp"),
        ("198.51.100.2", "443", "tcp"),
        ("vpn.example.net", "53", "udp"),
    ]
    assert re.search(r"^proto udp$", profile, re.MULTILINE)


def test_never_a_udp_remote_in_a_tcp_profile():
    assert {proto for _, _, proto in _remotes(_profile(_host(endpoints=ENDPOINTS), protocol="tcp"))} == {"tcp"}


def test_a_simple_host_is_in_the_tcp_profile_only_when_its_instance_is_tcp():
    tcp_host = _host(network="tcp", port=443, addresses=["198.51.100.7"], remark="TcpHost")
    udp_host = _host(network="udp", remark="UdpHost")

    assert _remotes(_profile(tcp_host, udp_host, protocol="tcp")) == [("198.51.100.7", "443", "tcp")]


def test_a_simple_tcp_only_user_gets_an_empty_default_profile_so_the_bare_link_falls_through_to_tcp():
    """A simple host is taken over the route's transport, as before: the udp route of a tcp-only user is
    empty (404), which is what makes the bare link try the tcp route and hand out the file that connects."""
    assert _profile(_host(network="tcp", port=443, remark="TcpOnly")) == ""
    assert _remotes(_profile(_host(network="tcp", port=443, remark="TcpOnly"), protocol="tcp")) == [
        ("198.51.100.1", "443", "tcp")
    ]


def test_a_host_with_only_tcp_endpoints_is_on_the_default_route_with_them():
    """A host with endpoints is on the default route whatever transports they use: a user importing from
    the URL gets every way to reach it, and does not need to know about the -tcp route."""
    host = _host(endpoints=[TCP_ENDPOINT])

    assert _remotes(_profile(host)) == [("198.51.100.2", "443", "tcp")]


# --- ?core=: every endpoint of that core's hosts, one file ---


def test_a_cores_file_holds_every_endpoint_of_its_hosts():
    netherlands = _host(endpoints=[UDP_ENDPOINT, TCP_ENDPOINT], remark="Netherlands")
    germany = _host(endpoints=[{"address": "198.51.100.9", "port": 1194, "protocol": "udp"}], remark="Germany")

    assert _remotes(_profile(netherlands, germany, core_id=7)) == [
        ("198.51.100.1", "1194", "udp"),
        ("198.51.100.2", "443", "tcp"),
        ("198.51.100.9", "1194", "udp"),
    ]


def test_a_cores_file_holds_every_address_of_a_simple_host():
    host = _host(addresses=["203.0.113.9", "198.51.100.1"])

    assert _remotes(_profile(host, core_id=7)) == [("198.51.100.1", "1194", "udp"), ("203.0.113.9", "1194", "udp")]


def test_a_cores_file_never_carries_another_cores_host():
    mine = _host(endpoints=[UDP_ENDPOINT], remark="Mine")
    theirs = _host(endpoints=[UDP_ENDPOINT], remark="Theirs", core_id=9, ca=OTHER_CA, tls=OTHER_TLS)

    assert _remotes(_profile(mine, theirs, core_id=7)) == [("198.51.100.1", "1194", "udp")]


# --- ?variant=split: one file per transport, with every endpoint of that transport ---


def _split(*hosts) -> dict[str, str]:
    return _zip(*hosts, variant=SPLIT_VARIANT)


def test_the_split_zip_puts_every_udp_endpoint_in_the_udp_file_and_every_tcp_one_in_the_tcp_file():
    files = _split(_host(endpoints=ENDPOINTS))

    assert _remotes(files["openvpn-udp.ovpn"]) == [("198.51.100.1", "1194", "udp"), ("vpn.example.net", "53", "udp")]
    assert _remotes(files["openvpn-tcp.ovpn"]) == [("198.51.100.2", "443", "tcp")]


def test_the_split_zip_has_no_tcp_file_for_a_host_with_no_tcp_endpoint():
    assert sorted(_split(_host(endpoints=[UDP_ENDPOINT]))) == ["openvpn-udp.auth.txt", "openvpn-udp.ovpn"]


def test_the_split_zip_holds_every_address_of_a_simple_host():
    files = _split(_host(addresses=["203.0.113.9", "198.51.100.1"]))

    assert _remotes(files["openvpn-udp.ovpn"]) == [("198.51.100.1", "1194", "udp"), ("203.0.113.9", "1194", "udp")]


def test_the_split_zip_of_a_one_address_host_is_byte_identical_to_the_first_release():
    """The golden hashes of the split variant, built with exactly the fixture they were recorded from, must
    still hold: a host without endpoints changes nothing, to the byte."""
    from tests.test_openvpn_subscription import TestSplitVariantStaysAsItWas

    conf = _conf(variant=SPLIT_VARIANT)
    conf.add("NL", "198.51.100.7", _inbound(), _settings())
    conf.add(
        "DE",
        "203.0.113.9",
        _inbound(tag="ovpn-tcp", network="tcp", port=443, remark="DE", address="203.0.113.9"),
        _settings(),
    )
    with zipfile.ZipFile(io.BytesIO(conf.render())) as archive:
        files = {name: archive.read(name) for name in archive.namelist()}

    assert set(files) == set(TestSplitVariantStaysAsItWas.GOLDEN)
    for name, digest in TestSplitVariantStaysAsItWas.GOLDEN.items():
        assert hashlib.sha256(files[name]).hexdigest() == digest, name


# --- the zip of every server: one file per host, all of that host's connections ---


def test_the_zip_holds_one_file_per_host_with_all_of_its_connections():
    netherlands = _host(endpoints=ENDPOINTS, remark="Netherlands")
    germany = _host(endpoints=[{"address": "198.51.100.9", "port": 1194, "protocol": "udp"}], remark="Germany")

    files = _zip(netherlands, germany)

    assert sorted(files) == ["pg-42-openvpn-germany.ovpn", "pg-42-openvpn-netherlands.ovpn"]
    assert _remotes(files["pg-42-openvpn-netherlands.ovpn"]) == [
        ("198.51.100.1", "1194", "udp"),
        ("198.51.100.2", "443", "tcp"),
        ("vpn.example.net", "53", "udp"),
    ]
    assert _remotes(files["pg-42-openvpn-germany.ovpn"]) == [("198.51.100.9", "1194", "udp")]


def test_a_simple_host_with_several_addresses_gives_one_zip_file_with_all_of_them_under_its_usual_name():
    files = _zip(_host(addresses=["203.0.113.9", "198.51.100.1", "192.0.2.5"], remark="Netherlands"))

    assert list(files) == ["pg-42-openvpn-netherlands-udp.ovpn"]
    assert _remotes(files["pg-42-openvpn-netherlands-udp.ovpn"]) == [
        ("192.0.2.5", "1194", "udp"),
        ("198.51.100.1", "1194", "udp"),
        ("203.0.113.9", "1194", "udp"),
    ]


def test_each_zip_file_carries_its_own_cores_pki_and_never_another():
    amsterdam = _host(endpoints=[UDP_ENDPOINT], remark="Amsterdam")
    tehran = _host(endpoints=[UDP_ENDPOINT], remark="Tehran", core_id=9, ca=OTHER_CA, tls=OTHER_TLS)

    files = _zip(amsterdam, tehran)

    assert (
        CA.strip() in files["pg-42-openvpn-amsterdam.ovpn"]
        and OTHER_CA.strip() not in files["pg-42-openvpn-amsterdam.ovpn"]
    )
    assert (
        OTHER_CA.strip() in files["pg-42-openvpn-tehran.ovpn"] and CA.strip() not in files["pg-42-openvpn-tehran.ovpn"]
    )


def test_each_zip_file_ends_with_the_users_credentials_inline():
    files = _zip(_host(endpoints=ENDPOINTS))

    assert files["pg-42-openvpn-netherlands.ovpn"].endswith(
        "<auth-user-pass>\npg-42\nS3cret-OpenVPN-Pass\n</auth-user-pass>\n"
    )


def test_two_hosts_named_alike_on_one_transport_are_told_apart_by_tag():
    first = _host(tag="nl-a", endpoints=[UDP_ENDPOINT], remark="Edge")
    second = _host(tag="nl-b", endpoints=[{"address": "198.51.100.2", "port": 1194, "protocol": "udp"}], remark="Edge")

    assert sorted(_zip(first, second)) == ["pg-42-openvpn-edge-nl-a.ovpn", "pg-42-openvpn-edge-nl-b.ovpn"]


def test_two_hosts_with_endpoints_named_alike_are_told_apart_by_tag_whatever_their_transports():
    """A host with endpoints is named by the host alone, so two such hosts named alike would collide whether
    or not their endpoints share a transport: both take their tag."""
    udp = _host(tag="nl-udp", endpoints=[UDP_ENDPOINT], remark="Netherlands")
    tcp = _host(tag="nl-tcp", network="tcp", port=443, endpoints=[TCP_ENDPOINT], remark="Netherlands")

    assert sorted(_zip(udp, tcp)) == ["pg-42-openvpn-netherlands-nl-tcp.ovpn", "pg-42-openvpn-netherlands-nl-udp.ovpn"]


def test_a_simple_host_and_a_host_with_endpoints_named_alike_never_collide():
    """The simple host keeps its transport in the name; the other has none, so the two names differ."""
    simple = _host(tag="nl-udp", remark="Netherlands")
    with_endpoints = _host(tag="nl-b", endpoints=[UDP_ENDPOINT, TCP_ENDPOINT], remark="Netherlands")

    assert sorted(_zip(simple, with_endpoints)) == [
        "pg-42-openvpn-netherlands-udp.ovpn",
        "pg-42-openvpn-netherlands.ovpn",
    ]


def test_a_simple_host_keeps_todays_zip_file_name_to_the_letter():
    assert list(_zip(_host(addresses=["198.51.100.1"], remark="Netherlands"))) == ["pg-42-openvpn-netherlands-udp.ovpn"]


def test_the_zip_is_one_file_per_host_however_many_addresses_it_has():
    assert len(_zip(_host(addresses=["203.0.113.9", "198.51.100.1", "192.0.2.5"]))) == 1


def test_the_zip_of_a_user_without_credentials_is_empty():
    conf = _add(_conf(ALL_VARIANT), _host(endpoints=ENDPOINTS), settings={})

    assert conf.render() == b""


# --- stability and the cache key ---


def test_the_tcp_and_udp_profiles_of_a_mixed_host_never_share_a_cache_entry():
    host = _host(endpoints=ENDPOINTS)

    assert _profile(host, protocol="udp") != _profile(host, protocol="tcp")


def test_editing_a_hosts_endpoints_changes_the_next_render():
    """The endpoints travel on the cached host, so an edit is seen as soon as the host cache refreshes."""
    host = _host(endpoints=[UDP_ENDPOINT])
    before = _profile(host)

    host.openvpn_endpoints = ENDPOINTS

    assert _remotes(before) == [("198.51.100.1", "1194", "udp")]
    assert _remotes(_profile(host)) == [
        ("198.51.100.1", "1194", "udp"),
        ("198.51.100.2", "443", "tcp"),
        ("vpn.example.net", "53", "udp"),
    ]


# --- two hosts that share everything a name is built from ---


def test_two_hosts_named_alike_on_one_inbound_never_share_a_zip_file():
    """Two hosts can sit on the same inbound with different endpoints and the same remark: stem, transport
    and tag are then all equal, so the tag cannot tell them apart. The host's id does, and both files are
    in the zip. Before: the second file overwrote the first and one host was silently missing."""
    first = _host(tag="ovpn-udp", endpoints=[UDP_ENDPOINT], remark="Netherlands")
    first.id = 1
    second = _host(
        tag="ovpn-udp", endpoints=[{"address": "198.51.100.9", "port": 1194, "protocol": "udp"}], remark="Netherlands"
    )
    second.id = 2

    files = _zip(first, second)

    assert len(files) == 2
    by_remote = {remote[0]: name for name, body in files.items() for remote in _remotes(body)}
    # The tag is tried first and is the same for both, so the id is appended after it.
    assert by_remote == {
        "198.51.100.1": "pg-42-openvpn-netherlands-ovpn-udp-1.ovpn",
        "198.51.100.9": "pg-42-openvpn-netherlands-ovpn-udp-2.ovpn",
    }
    assert len(set(files)) == 2


def test_two_simple_hosts_named_alike_on_one_inbound_never_share_a_zip_file():
    first = _host(tag="ovpn-udp", remark="Netherlands", addresses=["198.51.100.1"])
    first.id = 1
    second = _host(tag="ovpn-udp", remark="Netherlands", addresses=["198.51.100.9"])
    second.id = 2

    files = _zip(first, second)

    assert sorted(files) == [
        "pg-42-openvpn-netherlands-ovpn-udp-1-udp.ovpn",
        "pg-42-openvpn-netherlands-ovpn-udp-2-udp.ovpn",
    ]
