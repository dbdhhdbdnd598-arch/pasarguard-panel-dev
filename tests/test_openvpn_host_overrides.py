"""What an admin may set on one OpenVPN host, beside its addresses: the client's own behaviour. The server's
settings (cipher, auth, the server's MTU) stay on the inbound, because the server runs them and the file
must agree with it; what a host overrides is what only the client does."""

import re

import pytest
from pydantic import ValidationError

from app.models.host import BaseHost as HostMutation, OpenVPNHostOverrides
from tests.test_openvpn_host_addresses import _conf, _host, _profile, _settings

LINE = re.compile(r"^([a-z-]+)(?: (\S+))?$", re.MULTILINE)


def _lines(profile: str) -> dict[str, str | None]:
    """Every directive outside the inline blocks, as {name: value}; a flag has None for its value.

    Only the file's own directives: inside <connection> a directive belongs to that one connection, and
    OpenVPN takes some options only there (see ``_connection_override_lines``).
    """
    out: dict[str, str | None] = {}
    skip = False
    for line in profile.splitlines():
        if line.startswith("</"):
            skip = False
        elif line.startswith("<"):
            skip = True
        elif not skip and line.strip():
            m = re.fullmatch(r"([a-z-]+)(?: (\S+))?", line.strip())
            assert m, line
            out[m.group(1)] = m.group(2)
    return out


def _block_directives(profile: str) -> dict[str, list[str]]:
    """The directives inside the <connection> blocks, as {name: [values]}."""
    out: dict[str, list[str]] = {}
    for block in re.findall(r"^<connection>\n(.*?)^</connection>$", profile, re.MULTILINE | re.DOTALL):
        for line in block.splitlines():
            name, _, rest = line.strip().partition(" ")
            out.setdefault(name, []).append(rest or None)
    return out


_HOST_KWARGS = ("tag", "network", "port", "addresses", "remark", "core_id", "ca", "tls")


def _expand_remotes(host):
    from app.subscription.openvpn import _expand

    return _expand([(next(iter(host.address)), host)])


def _block_remotes(profile: str) -> list[str]:
    return [
        f"remote {a} {p} {proto}" for a, p, proto in re.findall(r"^remote (\S+) (\d+) (\S+)$", profile, re.MULTILINE)
    ]


def _host_with(*args, **kwargs):
    """A host with the given overrides set on it, the way the pipeline would hand it over: the overrides
    are validated by the host model and the host's own transport, when it chose one, is already its
    ``network`` (that is what ``process_host`` does). The keyword arguments the host itself takes (``tag``,
    ``network``, ``port``, ``addresses``, ``remark``...) go to the host; every other one is an override."""
    host_kwargs = {k: v for k, v in kwargs.items() if k in _HOST_KWARGS}
    overrides = {k: v for k, v in kwargs.items() if k not in _HOST_KWARGS}
    host = _host(*args, **host_kwargs)
    host.openvpn_overrides = OpenVPNHostOverrides(**overrides).model_dump(exclude_none=True)
    if "protocol" in host.openvpn_overrides:
        host.network = host.openvpn_overrides["protocol"]
    return host


# --- the model: every field optional, every value checked ---


def test_every_override_is_optional_and_an_empty_object_is_none():
    assert HostMutation(remark="a", priority=1, openvpn_overrides={}).openvpn_overrides is None
    assert HostMutation(remark="a", priority=1).openvpn_overrides is None


@pytest.mark.parametrize(
    "field, bad",
    [
        ("tun_mtu", 0),
        ("tun_mtu", 70000),
        ("mssfix", 0),
        ("mssfix", 70000),
        ("reneg_sec", -1),
        ("connect_retry", 0),
        ("connect_timeout", 0),
        ("ping_restart", 0),
        ("remote_random", "yes"),
        ("float", 1),
    ],
)
def test_a_value_openvpn_would_refuse_is_refused_when_the_host_is_saved(field, bad):
    with pytest.raises(ValidationError):
        HostMutation(remark="a", priority=1, openvpn_overrides={field: bad})


def test_the_saved_overrides_read_back_as_they_were_saved():
    saved = HostMutation(
        remark="a",
        priority=1,
        openvpn_overrides={"tun_mtu": 1400, "mssfix": 1360, "float": True, "remote_random": True},
    )

    stored = saved.model_dump()["openvpn_overrides"]
    assert stored["tun_mtu"] == 1400 and stored["mssfix"] == 1360
    assert stored["float"] is True and stored["remote_random"] is True
    assert stored["persist_tun"] is False and stored["reneg_sec"] is None


# --- the file: an unset override writes nothing, a set one writes its line ---


def test_a_host_without_overrides_writes_the_file_it_wrote_before():
    lines = _lines(_profile(_host_with()))

    for name in (
        "tun-mtu",
        "mssfix",
        "reneg-sec",
        "connect-retry",
        "connect-timeout",
        "ping-restart",
        "float",
        "remote-random",
        "persist-tun",
        "persist-key",
        "route-nopull",
    ):
        assert name not in lines, name


def test_a_set_override_is_written_as_its_directive_where_openvpn_takes_it():
    """Read off the binary: tun-mtu, mssfix, connect-retry and connect-timeout are per connection, and
    outside a <connection> block the last two are ignored; reneg-sec and ping-restart are refused inside one."""
    profile = _profile(
        _host_with(tun_mtu=1400, mssfix=1360, reneg_sec=7200, connect_retry=5, connect_timeout=30, ping_restart=60)
    )
    lines, block = _lines(profile), _block_directives(profile)

    assert block["tun-mtu"] == ["1400"]
    assert block["mssfix"] == ["1360"]
    assert block["connect-retry"] == ["5"]
    assert block["connect-timeout"] == ["30"]
    assert lines["reneg-sec"] == "7200"
    assert lines["ping-restart"] == "60"
    assert "tun-mtu" not in lines and "reneg-sec" not in block


def test_a_flag_override_is_written_as_a_bare_directive_where_openvpn_takes_it():
    profile = _profile(
        _host_with(float=True, remote_random=True, persist_tun=True, persist_key=True, route_nopull=True)
    )
    lines, block = _lines(profile), _block_directives(profile)

    assert block["float"] == [None]
    for name in ("remote-random", "persist-tun", "persist-key", "route-nopull"):
        assert lines[name] is None, name
    assert "remote-random" not in block


def test_a_flag_set_to_false_writes_nothing():
    lines = _lines(_profile(_host_with(float=False, remote_random=False)))

    assert "float" not in lines and "remote-random" not in lines


def test_an_override_on_the_host_wins_over_the_inbounds_mtu_and_an_unset_one_keeps_it():
    inbound_mtu = _host()
    inbound_mtu.openvpn_tun_mtu = 1500

    assert _lines(_profile(inbound_mtu))["tun-mtu"] == "1500"
    overridden = _host_with(tun_mtu=1400)
    overridden.openvpn_tun_mtu = 1500
    profile = _profile(overridden)
    assert _block_directives(profile)["tun-mtu"] == ["1400"] and "tun-mtu" not in _lines(profile)


def test_every_override_reaches_every_route_the_same_way():
    host = _host_with(tun_mtu=1400, float=True)

    inline = _profile(host)
    conf = _conf(variant="all")
    conf.add(host.remark, list(host.address), host, _settings())
    import io
    import zipfile

    with zipfile.ZipFile(io.BytesIO(conf.render())) as archive:
        zipped = archive.read(archive.namelist()[0]).decode()

    for text in (inline, zipped):
        assert re.search(r"^tun-mtu 1400$", text, re.MULTILINE) and re.search(r"^float$", text, re.MULTILINE)


def test_the_overrides_of_one_host_are_not_written_into_another_hosts_file():
    mine = _host_with(remark="Mine", tun_mtu=1400, float=True)
    theirs = _host(addresses=["203.0.113.9"], remark="Theirs")

    import io
    import zipfile

    conf = _conf(variant="all")
    conf.add(mine.remark, list(mine.address), mine, _settings())
    conf.add(theirs.remark, list(theirs.address), theirs, _settings())
    with zipfile.ZipFile(io.BytesIO(conf.render())) as archive:
        files = {name: archive.read(name).decode() for name in archive.namelist()}

    (mine_file,) = [name for name in files if "-mine-" in name]
    (theirs_file,) = [name for name in files if "-theirs-" in name]
    assert "tun-mtu" not in _lines(files[theirs_file])
    assert "tun-mtu 1400" in files[mine_file] and re.search(r"^float$", files[mine_file], re.MULTILINE)
    assert "tun-mtu 1400" not in files[theirs_file] and not re.search(r"^float$", files[theirs_file], re.MULTILINE)


# --- the host's transport: the owner's rule. A host is as free as an Xray host: the admin may set anything,
# --- right or wrong; the panel writes it and never refuses it. ---


def test_the_transport_is_the_inbounds_unless_the_host_sets_its_own():
    udp_inbound = _host_with(network="udp")
    assert {proto for _, _, proto, _ in _expand_remotes(udp_inbound)} == {"udp"}

    tcp_on_udp_inbound = _host_with(network="udp", protocol="tcp")
    assert {proto for _, _, proto, _ in _expand_remotes(tcp_on_udp_inbound)} == {"tcp"}


def test_the_hosts_own_transport_decides_which_route_it_is_on():
    """A host on the udp inbound whose admin chose tcp is served on the -tcp route, not on the default one."""
    tcp_on_udp_inbound = _host_with(network="udp", protocol="tcp", remark="NL")

    assert "remote" not in _profile(tcp_on_udp_inbound)  # default route is udp: this host is not on it
    tcp = _profile(tcp_on_udp_inbound, protocol="tcp")
    assert _block_remotes(tcp) == ["remote 198.51.100.1 1194 tcp"]


def test_the_hosts_own_transport_names_its_zip_file_and_its_proto_line():
    tcp_on_udp_inbound = _host_with(network="udp", protocol="tcp", remark="NL")

    conf = _conf(variant="all")
    conf.add("NL", list(tcp_on_udp_inbound.address), tcp_on_udp_inbound, _settings())
    import io
    import zipfile

    with zipfile.ZipFile(io.BytesIO(conf.render())) as archive:
        (name,) = archive.namelist()
        body = archive.read(name).decode()

    assert name == "pg-42-openvpn-nl-tcp.ovpn"
    assert re.search(r"^proto tcp$", body, re.MULTILINE)


def test_a_transport_the_panel_cannot_write_is_refused_when_the_host_is_saved():
    with pytest.raises(ValidationError):
        HostMutation(remark="a", priority=1, openvpn_overrides={"protocol": "http"})
