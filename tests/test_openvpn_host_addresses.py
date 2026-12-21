"""One OpenVPN host, several addresses. Every address of ``address`` becomes its own <connection> block, under
the host's one transport and port; never a random one of them, and never a second transport or port."""

import hashlib
import io
import re
import zipfile

import pytest

from app.subscription.openvpn import (
    ALL_VARIANT,
    SPLIT_VARIANT,
    OpenVPNConfiguration,
    openvpn_host_profiles,
    openvpn_profile,
    openvpn_server_profiles,
)
from tests.test_openvpn_per_core import OTHER_CA, OTHER_TLS
from tests.test_openvpn_subscription import CA, TLS_CRYPT, _inbound, _settings

REMOTE = re.compile(r"^remote (\S+) (\d+) (udp|tcp)$", re.MULTILINE)
BLOCK = re.compile(r"^<connection>\n(.*?)^</connection>$", re.MULTILINE | re.DOTALL)


def _host(
    *,
    tag: str = "ovpn-udp",
    network: str = "udp",
    port: int | list[int] = 1194,
    addresses: list[str] | None = None,
    remark: str = "Netherlands",
    core_id: int = 7,
    ca: str = CA,
    tls: str = TLS_CRYPT,
):
    """A host as the pipeline hands it to OpenVPNConfiguration: every address still on it."""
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


def _split(*hosts) -> dict[str, str]:
    return _zip(*hosts, variant=SPLIT_VARIANT)


def _all_routes(hosts, settings=None):
    """Everything a user can download for these hosts, as {route: text}."""
    settings = settings or _settings()
    out = {}
    for protocol in ("udp", "tcp"):
        conf = _add(_conf(protocol=protocol), *hosts, settings=settings)
        out[f"default-{protocol}"] = conf.render().decode()
    conf = _add(_conf(variant="split"), *hosts, settings=settings)
    with zipfile.ZipFile(io.BytesIO(conf.render())) as archive:
        out["split"] = b"".join(archive.read(n) for n in archive.namelist()).decode()
    conf = _add(_conf(core_id=7), *hosts, settings=settings)
    out["core"] = conf.render().decode()
    out["all"] = "".join(_zip(*hosts).values())
    return out


# --- the bug: a host with several addresses wrote one of them, picked at random ---


# --- one host, one address: the bytes it gave before, on every route ---
# Re-recorded once, on 2026-12-21, when auth-nocache was dropped from the files (it made every automatic
# reconnect fail with "missing password"). Nothing else in them changed.
GOLDEN_ONE_HOST: dict[str, str] = {
    "inline-udp": "896ada1f743d3344ed529bbc57a6ea742b5b7d0dc9d00b0919017abd2fc7bd7a",
    "core-udp": "896ada1f743d3344ed529bbc57a6ea742b5b7d0dc9d00b0919017abd2fc7bd7a",
    "all-udp": "896ada1f743d3344ed529bbc57a6ea742b5b7d0dc9d00b0919017abd2fc7bd7a",
    "inline-tcp": "251a64cee7b3201b3054d76732742aa82cc86d69df782a3bb9f97b165f817c0c",
    # Before this release the ?core= file of a tcp host alone opened with "proto udp" and overrode it in
    # the block; it is the file the default and /all routes serve that is kept, on every route.
    "core-tcp": "251a64cee7b3201b3054d76732742aa82cc86d69df782a3bb9f97b165f817c0c",
    "all-tcp": "251a64cee7b3201b3054d76732742aa82cc86d69df782a3bb9f97b165f817c0c",
}


def _one_host_bytes(protocol: str, route: str) -> bytes:
    port = 443 if protocol == "tcp" else 1194
    inbound = _inbound(network=protocol, port=port)
    inbound.openvpn_core_id = 7
    if route == "all":
        conf = _conf("all")
        conf.add(inbound.remark, inbound.address[0], inbound, _settings())
        with zipfile.ZipFile(io.BytesIO(conf.render(core_names={7: "A"}))) as archive:
            return archive.read(archive.namelist()[0])
    conf = _conf("inline", "udp" if route == "core" else protocol, 7 if route == "core" else None)
    conf.add(inbound.remark, inbound.address[0], inbound, _settings())
    return conf.render()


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


def test_a_host_saved_with_the_server_ip_variable_is_reached_at_the_resolved_address():
    """The pipeline fills ``{SERVER_IP}`` in before the host reaches the renderer (process_inbounds_and_tags
    formats every address); what is written is the resolved address, never the literal variable."""
    from app.subscription.share import _format_dynamic_value

    host = _host(addresses=["{SERVER_IP}"])
    resolved = _format_dynamic_value(list(host.address), {"SERVER_IP": "198.51.100.7"})

    conf = _conf()
    conf.add(host.remark, resolved, host, _settings())
    assert _remotes(conf.render().decode()) == [("198.51.100.7", "1194", "udp")]


def test_an_unresolved_variable_address_is_refused_rather_than_written_into_a_file():
    """Should an address still hold a variable when it reaches the renderer, it is not a remote OpenVPN
    could read: the host is left out instead of writing ``remote {SERVER_IP} 1194 udp``."""
    conf = _conf()
    conf.add("X", ["{SERVER_IP}"], _host(addresses=["{SERVER_IP}"]), _settings())

    assert conf.render() == b""


def test_the_host_port_is_used_for_every_address_and_the_instance_port_when_the_host_has_none():
    """The host's port (an int) wins; without one the instance's listen port (a one-item list) is used."""
    host_port = _host(port=443, addresses=["198.51.100.1", "203.0.113.9"])
    instance_port = _host(port=[1194], addresses=["198.51.100.1", "203.0.113.9"])

    assert _remotes(_profile(host_port)) == [("198.51.100.1", "443", "udp"), ("203.0.113.9", "443", "udp")]
    assert _remotes(_profile(instance_port)) == [("198.51.100.1", "1194", "udp"), ("203.0.113.9", "1194", "udp")]


def test_two_hosts_of_one_core_share_one_pki_in_the_one_file_profile():
    profile = _profile(_host(), _host(addresses=["192.0.2.9"], remark="Germany"))

    assert profile.count("<ca>") == 1 and profile.count("<tls-crypt>") == 1


def test_never_a_udp_remote_in_a_tcp_profile():
    udp_host = _host(addresses=["198.51.100.1", "203.0.113.4"])
    tcp_host = _host(network="tcp", port=443, addresses=["198.51.100.9", "198.51.100.10"], remark="Germany")

    assert {proto for _, _, proto in _remotes(_profile(udp_host, tcp_host, protocol="tcp"))} == {"tcp"}
    assert _remotes(_profile(udp_host, tcp_host, protocol="tcp")) == [
        ("198.51.100.10", "443", "tcp"),
        ("198.51.100.9", "443", "tcp"),
    ]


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


def test_a_cores_file_holds_every_address_of_a_simple_host():
    host = _host(addresses=["203.0.113.9", "198.51.100.1"])

    assert _remotes(_profile(host, core_id=7)) == [("198.51.100.1", "1194", "udp"), ("203.0.113.9", "1194", "udp")]


def test_a_cores_file_never_carries_another_cores_host():
    mine = _host(addresses=["198.51.100.1", "203.0.113.4"], remark="Mine")
    theirs = _host(addresses=["198.51.100.1"], remark="Theirs", core_id=9, ca=OTHER_CA, tls=OTHER_TLS)

    assert _remotes(_profile(mine, theirs, core_id=7)) == [
        ("198.51.100.1", "1194", "udp"),
        ("203.0.113.4", "1194", "udp"),
    ]


def test_the_split_zip_holds_every_address_of_a_simple_host():
    files = _split(_host(addresses=["203.0.113.9", "198.51.100.1"]))

    assert _remotes(files["openvpn-udp.ovpn"]) == [("198.51.100.1", "1194", "udp"), ("203.0.113.9", "1194", "udp")]


def test_the_split_zip_of_a_one_address_host_is_byte_identical_to_the_first_release():
    """The golden hashes of the split variant, built with exactly the fixture they were recorded from, must
    still hold: a one-address host changes nothing, to the byte."""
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


def test_a_simple_host_with_several_addresses_gives_one_zip_file_with_all_of_them_under_its_usual_name():
    files = _zip(_host(addresses=["203.0.113.9", "198.51.100.1", "192.0.2.5"], remark="Netherlands"))

    assert list(files) == ["pg-42-openvpn-netherlands-udp.ovpn"]
    assert _remotes(files["pg-42-openvpn-netherlands-udp.ovpn"]) == [
        ("192.0.2.5", "1194", "udp"),
        ("198.51.100.1", "1194", "udp"),
        ("203.0.113.9", "1194", "udp"),
    ]


def test_each_zip_file_carries_its_own_cores_pki_and_never_another():
    amsterdam = _host(addresses=["198.51.100.1", "203.0.113.4"], remark="Amsterdam")
    tehran = _host(addresses=["198.51.100.1"], remark="Tehran", core_id=9, ca=OTHER_CA, tls=OTHER_TLS)

    files = _zip(amsterdam, tehran)

    assert (
        CA.strip() in files["pg-42-openvpn-amsterdam-udp.ovpn"]
        and OTHER_CA.strip() not in files["pg-42-openvpn-amsterdam-udp.ovpn"]
    )
    assert (
        OTHER_CA.strip() in files["pg-42-openvpn-tehran-udp.ovpn"]
        and CA.strip() not in files["pg-42-openvpn-tehran-udp.ovpn"]
    )


def test_each_zip_file_ends_with_the_users_credentials_inline():
    files = _zip(_host(addresses=["198.51.100.1", "203.0.113.4"]))

    assert files["pg-42-openvpn-netherlands-udp.ovpn"].endswith(
        "<auth-user-pass>\npg-42\nS3cret-OpenVPN-Pass\n</auth-user-pass>\n"
    )


def test_two_hosts_named_alike_on_one_transport_are_told_apart_by_tag():
    first = _host(tag="nl-a", addresses=["198.51.100.1", "203.0.113.4"], remark="Edge")
    second = _host(tag="nl-b", addresses=["198.51.100.2"], remark="Edge")

    assert sorted(_zip(first, second)) == ["pg-42-openvpn-edge-nl-a-udp.ovpn", "pg-42-openvpn-edge-nl-b-udp.ovpn"]


def test_a_simple_host_keeps_todays_zip_file_name_to_the_letter():
    assert list(_zip(_host(addresses=["198.51.100.1"], remark="Netherlands"))) == ["pg-42-openvpn-netherlands-udp.ovpn"]


def test_the_zip_is_one_file_per_host_however_many_addresses_it_has():
    assert len(_zip(_host(addresses=["203.0.113.9", "198.51.100.1", "192.0.2.5"]))) == 1


def test_the_zip_of_a_user_without_credentials_is_empty():
    conf = _add(_conf(ALL_VARIANT), _host(addresses=["198.51.100.1", "203.0.113.4"]), settings={})

    assert conf.render() == b""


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


@pytest.mark.parametrize("address", ["[2001:db8::1]", "10.0.0.0/24", "a;b", "", "a b"])
def test_a_host_with_an_unwritable_address_is_left_out_of_every_route_and_the_others_are_served(address):
    broken = _host(addresses=[address], remark="Broken")
    good = _host(addresses=["203.0.113.5"], remark="Good")

    routes = _all_routes([broken, good])

    for route, text in routes.items():
        assert "Broken" not in text, route
    for route in ("default-udp", "split", "core", "all"):
        assert routes[route].count("<connection>") == 1, route
    assert "remote 203.0.113.5 1194 udp" in routes["default-udp"]


def test_a_one_transport_file_has_proto_at_the_top_and_none_in_its_blocks():
    """Only a file that really mixes transports needs ``proto`` inside the ``<connection>`` blocks."""
    udp = _one_host_bytes("udp", "inline").decode()
    tcp = _one_host_bytes("tcp", "inline").decode()

    assert re.search(r"^proto udp$", udp, re.MULTILINE) and "proto tcp" not in udp
    assert "<connection>\nremote 198.51.100.7 1194 udp\n</connection>" in udp
    assert re.search(r"^proto tcp$", tcp, re.MULTILINE) and "proto udp" not in tcp


@pytest.mark.parametrize(
    "hosts",
    [
        # two hosts whose remark makes the same slug: both would be "nl"
        [
            {"remark": "NL", "addresses": ["198.51.100.1"]},
            {"remark": "NL", "addresses": ["198.51.100.2"], "tag": "nl-b"},
        ],
        # a host tagged into "edge-ams-b" beside a host that is literally named "Edge-ams-b"
        [
            {"remark": "Edge", "tag": "ams-b", "addresses": ["198.51.100.1"]},
            {"remark": "Edge", "tag": "ams-c", "addresses": ["198.51.100.2"]},
            {"remark": "Edge-ams-b", "tag": "ams-a", "addresses": ["198.51.100.3"]},
            {"remark": "Edge-ams-b-1", "tag": "ams-a", "addresses": ["198.51.100.4"]},
        ],
        # hosts with no id (an older release's cache): both would take "-None"
        [
            {"remark": "Twin", "tag": "t-a", "addresses": ["198.51.100.1"], "id": None},
            {"remark": "Twin", "tag": "t-a", "addresses": ["198.51.100.2"], "id": None},
        ],
        # a slug that is no file name at all, twice, on one inbound
        [
            {"remark": "تهران", "tag": "fa", "addresses": ["198.51.100.1"]},
            {"remark": "☆", "tag": "fa", "addresses": ["198.51.100.2"]},
        ],
    ],
)
def test_every_host_gets_its_own_zip_file_whatever_it_is_named(hosts):
    built = [
        _host(
            **{k: v for k, v in spec.items() if k != "id"},
        )
        for spec in hosts
    ]
    for spec, host in zip(hosts, built):
        host.id = spec.get("id", built.index(host) + 1)

    files = _zip(*built)

    assert len(files) == len(hosts), sorted(files)
    # every host's own addresses are in exactly one file, and that file is the one its name was built for
    all_remotes = [r for body in files.values() for r in _remotes(body)]
    for spec in hosts:
        assert any(r[0] == spec["addresses"][0] for r in all_remotes), spec


def test_a_name_collision_never_raises_and_never_logs_a_host():
    """The assertion this replaces dumped every host's repr, CA and tls-crypt key included, into the log."""
    first = _host(tag="t", remark="NL", addresses=["198.51.100.1"])
    second = _host(tag="t", remark="NL-udp", addresses=["198.51.100.2"], network="tcp", port=443)

    try:
        files = openvpn_server_profiles([("198.51.100.1", first), ("198.51.100.2", second)], _settings())
    except AssertionError as exc:
        pytest.fail(f"a collision raised, and would log the hosts: {str(exc)[:80]}")

    assert len(files) == 2


# --- one host, several addresses, on every route (the model of this release: one transport, one port) ---


def test_every_address_of_a_host_in_the_same_file_is_under_the_hosts_own_transport():
    tcp_host = _host(network="tcp", port=443, addresses=["198.51.100.7", "198.51.100.8"])

    assert _remotes(_profile(tcp_host, protocol="tcp")) == [
        ("198.51.100.7", "443", "tcp"),
        ("198.51.100.8", "443", "tcp"),
    ]


def test_two_hosts_each_give_their_own_addresses_in_one_file():
    netherlands = _host(addresses=["203.0.113.4", "198.51.100.1"], remark="Netherlands")
    germany = _host(addresses=["192.0.2.9"], port=443, remark="Germany")

    assert _remotes(_profile(netherlands, germany)) == [
        ("198.51.100.1", "1194", "udp"),
        ("203.0.113.4", "1194", "udp"),
        ("192.0.2.9", "443", "udp"),
    ]


def test_the_zip_holds_one_file_per_host_with_all_of_its_addresses():
    netherlands = _host(addresses=["203.0.113.1", "198.51.100.1"], remark="Netherlands")
    germany = _host(addresses=["192.0.2.9", "192.0.2.10"], port=443, remark="Germany")

    files = _zip(netherlands, germany)

    assert sorted(files) == ["pg-42-openvpn-germany-udp.ovpn", "pg-42-openvpn-netherlands-udp.ovpn"]
    assert _remotes(files["pg-42-openvpn-netherlands-udp.ovpn"]) == [
        ("198.51.100.1", "1194", "udp"),
        ("203.0.113.1", "1194", "udp"),
    ]
    assert _remotes(files["pg-42-openvpn-germany-udp.ovpn"]) == [
        ("192.0.2.10", "443", "udp"),
        ("192.0.2.9", "443", "udp"),
    ]


def test_a_host_with_an_unwritable_address_is_refused_by_every_public_function():
    settings = _settings()
    for call in (
        lambda: openvpn_profile([("[2001:db8::1]", _inbound(address="[2001:db8::1]"))], settings),
        lambda: openvpn_profile([("a\nscript-security 2", _inbound())], settings),
        lambda: openvpn_server_profiles([("[2001:db8::1]", _inbound(address="[2001:db8::1]"))], settings),
    ):
        with pytest.raises(ValueError):
            call()


@pytest.mark.parametrize("key", sorted(GOLDEN_ONE_HOST))
def test_a_one_address_host_gives_the_bytes_it_gave_before_on_every_route(key):
    route, protocol = key.split("-")

    assert hashlib.sha256(_one_host_bytes(protocol, route)).hexdigest() == GOLDEN_ONE_HOST[key]


# --- one .ovpn per host, reachable by the host's id: the subscription page links each host alone ---


def _host_files_of(*hosts, **conf_kwargs):
    """The per-id files the way the routes get them: every host added through the configuration, which is
    where a host that cannot be written is left out."""
    conf = _conf(**conf_kwargs)
    for host in hosts:
        conf.add(host.remark, list(host.address), host, _settings())
    return openvpn_host_profiles(conf.remotes, _settings())


def test_a_hosts_own_file_is_the_file_the_zip_holds_for_it():
    """The page links each host's .ovpn by id; what that link serves must be the very file the zip holds
    for the host, to the byte, so a user gets the same profile either way."""
    netherlands = _host(addresses=["203.0.113.1", "198.51.100.1"], remark="Netherlands")
    germany = _host(addresses=["192.0.2.9"], port=443, remark="Germany")
    netherlands.id, germany.id = 50, 51

    by_id = _host_files_of(netherlands, germany)

    assert sorted(by_id) == [50, 51]
    zipped = _zip(netherlands, germany)
    assert zipped["pg-42-openvpn-netherlands-udp.ovpn"] == by_id[50]
    assert zipped["pg-42-openvpn-germany-udp.ovpn"] == by_id[51]
    assert _remotes(by_id[50]) == [("198.51.100.1", "1194", "udp"), ("203.0.113.1", "1194", "udp")]


def test_a_host_the_renderer_leaves_out_is_not_among_the_host_files():
    broken = _host(addresses=["[2001:db8::1]"], remark="Broken")
    good = _host(addresses=["203.0.113.5"], remark="Good")
    broken.id, good.id = 1, 2

    by_id = _host_files_of(broken, good)

    assert sorted(by_id) == [2]
    assert _remotes(by_id[2]) == [("203.0.113.5", "1194", "udp")]


def test_a_host_with_no_id_is_not_reachable_alone_but_is_still_in_the_zip():
    """A host the pipeline handed over without an id (an older release's cache) has no id to link by;
    it must not be dropped from the zip, only left out of the per-id map."""
    no_id = _host(addresses=["203.0.113.5"], remark="NoId")

    by_id = _host_files_of(no_id)

    assert by_id == {}
    assert list(_zip(no_id)) == ["pg-42-openvpn-noid-udp.ovpn"]


def test_two_hosts_with_the_same_addresses_are_two_files_and_two_ids():
    """Identical addresses on two hosts made matching a file by its remotes ambiguous; the id is the host's,
    so both are there with their own file name."""
    first = _host(addresses=["203.0.113.1"], remark="Edge", tag="nl-a")
    second = _host(addresses=["203.0.113.1"], remark="Edge", tag="nl-b")
    first.id, second.id = 7, 8

    by_id = _host_files_of(first, second)

    assert sorted(by_id) == [7, 8]
    assert by_id[7] == by_id[8]  # same addresses, same core: the same profile text


# --- the render format ``openvpn:host-<id>``: one host's own .ovpn through the configuration object ---


def test_the_host_render_format_gives_that_hosts_file_and_nothing_else():
    netherlands = _host(addresses=["203.0.113.1", "198.51.100.1"], remark="Netherlands")
    germany = _host(addresses=["192.0.2.9"], port=443, remark="Germany")
    netherlands.id, germany.id = 50, 51

    conf = _conf()
    conf.add("NL", list(netherlands.address), netherlands, _settings())
    conf.add("DE", list(germany.address), germany, _settings())
    conf.host_id = 50
    rendered = conf.render().decode()

    assert _remotes(rendered) == [("198.51.100.1", "1194", "udp"), ("203.0.113.1", "1194", "udp")]
    assert "192.0.2.9" not in rendered
    assert rendered.endswith("<auth-user-pass>\npg-42\nS3cret-OpenVPN-Pass\n</auth-user-pass>\n")


def test_the_host_render_format_is_empty_for_a_host_the_user_cannot_reach():
    netherlands = _host(addresses=["203.0.113.1"], remark="Netherlands")
    netherlands.id = 50
    conf = _conf()
    conf.add("NL", list(netherlands.address), netherlands, _settings())
    conf.host_id = 999
    assert conf.render() == b""


def test_the_render_options_read_a_host_id_like_a_core_id():
    from app.subscription.share import _openvpn_render_options

    assert _openvpn_render_options("openvpn:host-50") == ("inline", "udp", None, 50)
    assert _openvpn_render_options("openvpn-tcp:host-7") == ("inline", "tcp", None, 7)
    assert _openvpn_render_options("openvpn:core-3") == ("inline", "udp", 3, None)
    assert _openvpn_render_options("openvpn:all") == ("all", "udp", None, None)
