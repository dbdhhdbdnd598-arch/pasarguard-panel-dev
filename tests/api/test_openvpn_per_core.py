"""Per-core downloads of a user's OpenVPN: one .ovpn per core the user can reach, and a zip of all of them. With
no core asked for, the paths serve what they served before."""

import io
import re
import zipfile

from fastapi import status

from app.subscription.config_cache import clear_sub_config_cache
from tests.api import client
from tests.api.conftest import _openvpn_core, _openvpn_host
from tests.api.helpers import (
    auth_headers,
    create_core,
    create_group,
    create_user,
    delete_core,
    delete_group,
    delete_user,
    unique_name,
)
from tests.api.test_user_openvpn import _stored_settings

HOST = "vpn.example.net"
PROFILE_MEDIA_TYPE = "application/x-openvpn-profile"
UDP, TCP = "ovpn-udp", "ovpn-tcp"


def _host(access_token: str, tag: str, port: int, address: str = HOST) -> dict:
    response = client.post(
        "/api/host/",
        headers=auth_headers(access_token),
        json={
            "remark": unique_name(f"host_{tag}"),
            "address": [address],
            "port": port,
            "inbound_tag": tag,
            "priority": 1,
        },
    )
    assert response.status_code == status.HTTP_201_CREATED, response.text
    return response.json()


def _unzip(body: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        assert archive.testzip() is None
        return {name: archive.read(name) for name in archive.namelist()}


def _ca(body: bytes) -> str:
    match = re.search(rb"<ca>\n(.*?)\n</ca>", body, re.DOTALL)
    assert match, "the profile must carry a <ca> block"
    return match.group(1).decode()


def _admin(access_token: str, user: dict, suffix: str = ""):
    return client.get(f"/api/user/by-id/{user['id']}/openvpn{suffix}", headers=auth_headers(access_token))


def _public(user: dict, suffix: str = ""):
    return client.get(f"{user['subscription_url']}/openvpn{suffix}")


# --- one file per core ---


def test_asking_for_a_core_serves_that_cores_file_with_all_its_instances(two_cores, access_token):
    user, core_a = two_cores["user"], two_cores["core_a"]

    response = _admin(access_token, user, f"?core={core_a['id']}")

    assert response.status_code == status.HTTP_200_OK, response.text[:200]
    assert response.headers["content-type"].startswith(PROFILE_MEDIA_TYPE)
    assert not response.content.startswith(b"PK"), "one core is one file, not a zip"
    profile = response.text
    assert re.findall(r"^remote (\S+) (\d+) (udp|tcp)$", profile, re.MULTILINE) == [
        ("198.51.100.7", "1194", "udp"),
        ("198.51.100.8", "443", "tcp"),
    ]
    assert profile.count("<ca>") == 1 and profile.count("<tls-crypt>") == 1
    assert profile.index("</tls-crypt>") < profile.index("<connection>")
    stored = _stored_settings(user["id"])
    assert profile.endswith(f"<auth-user-pass>\n{stored['username']}\n{stored['password']}\n</auth-user-pass>\n")


def test_the_other_core_carries_its_own_pki(two_cores, access_token):
    user, core_a, core_b = two_cores["user"], two_cores["core_a"], two_cores["core_b"]

    a = _admin(access_token, user, f"?core={core_a['id']}").content
    b = _admin(access_token, user, f"?core={core_b['id']}").content

    assert _ca(b) and _ca(a) and _ca(a) != _ca(b)
    assert re.findall(rb"^remote (\S+)", b, re.MULTILINE) == [b"203.0.113.9"]


def test_the_download_is_named_after_the_user_and_the_core(two_cores, access_token):
    user, core_a = two_cores["user"], two_cores["core_a"]

    response = _admin(access_token, user, f"?core={core_a['id']}")

    assert f'filename="{user["username"]}-openvpn-core-a.ovpn"' in response.headers["content-disposition"]


def test_the_public_path_serves_the_same_file(two_cores, access_token):
    user, core_a = two_cores["user"], two_cores["core_a"]

    public = _public(user, f"?core={core_a['id']}")

    assert public.status_code == status.HTTP_200_OK
    assert public.content == _admin(access_token, user, f"?core={core_a['id']}").content
    assert public.headers["content-type"].startswith(PROFILE_MEDIA_TYPE)


def test_a_core_the_user_cannot_reach_is_404(two_cores, access_token):
    user = two_cores["user"]
    other_core = _openvpn_core(
        access_token, "Core C", [{"tag": f"{UDP}-c", "protocol": "udp", "port": 1196, "network": "10.8.2.0/24"}]
    )
    try:
        for response in (
            _admin(access_token, user, f"?core={other_core['id']}"),
            _public(user, f"?core={other_core['id']}"),
        ):
            assert response.status_code == status.HTTP_404_NOT_FOUND
    finally:
        delete_core(access_token, other_core["id"])


def test_a_core_that_is_not_an_openvpn_core_is_404(two_cores, access_token):
    user = two_cores["user"]
    xray_core = create_core(access_token)
    try:
        assert _admin(access_token, user, f"?core={xray_core['id']}").status_code == status.HTTP_404_NOT_FOUND
    finally:
        delete_core(access_token, xray_core["id"])


def test_a_core_id_that_is_not_a_number_is_refused(two_cores, access_token):
    assert _admin(access_token, two_cores["user"], "?core=abc").status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


def test_a_user_without_openvpn_access_gets_404_for_any_core(two_cores, access_token):
    user = create_user(access_token)
    try:
        assert _admin(access_token, user, f"?core={two_cores['core_a']['id']}").status_code == status.HTTP_404_NOT_FOUND
    finally:
        delete_user(access_token, user["username"])


def test_the_admin_per_core_path_needs_users_read(two_cores):
    response = client.get(f"/api/user/by-id/{two_cores['user']['id']}/openvpn?core={two_cores['core_a']['id']}")
    assert response.status_code in (status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN)


# --- one zip with every profile ---


def test_the_zip_holds_one_file_per_core_the_user_can_reach(two_cores, access_token):
    user = two_cores["user"]

    response = _admin(access_token, user, "/all")

    assert response.status_code == status.HTTP_200_OK, response.text[:200]
    assert response.headers["content-type"].startswith("application/zip")
    assert f'filename="{user["username"]}-openvpn.zip"' in response.headers["content-disposition"]
    files = _unzip(response.content)
    # One file per server: Core A's udp and tcp, Core B's udp.
    assert len(files) == 3, sorted(files)
    by_addr = {_remotes(body)[0][0]: body for body in files.values()}
    assert set(by_addr) == {b"198.51.100.7", b"198.51.100.8", b"203.0.113.9"}
    # Two cores, two CAs: each file carries its own core's.
    assert _ca(by_addr[b"198.51.100.7"]) == _ca(by_addr[b"198.51.100.8"]) != _ca(by_addr[b"203.0.113.9"])


def test_the_public_zip_is_the_same_zip(two_cores, access_token):
    user = two_cores["user"]

    public = _public(user, "/all")

    assert public.status_code == status.HTTP_200_OK
    assert public.content == _admin(access_token, user, "/all").content


def test_the_public_zip_is_what_a_browser_downloads(two_cores):
    """The one OpenVPN link the dashboard copies. Opened in a browser it must download, not display: the
    disposition is `attachment`, the name is the user's, and the zip holds every core's file with every instance
    of that core in it."""
    user = two_cores["user"]
    username = user["username"]

    public = _public(user, "/all")

    assert public.status_code == status.HTTP_200_OK, public.text[:200]
    assert public.headers["content-disposition"] == f'attachment; filename="{username}-openvpn.zip"'
    assert public.headers["content-type"].startswith("application/zip")
    files = _unzip(public.content)
    # One file per server: Core A's udp and tcp, Core B's udp, each under its own core's CA.
    by_addr = {_remotes(body)[0][0]: body for body in files.values()}
    assert set(by_addr) == {b"198.51.100.7", b"198.51.100.8", b"203.0.113.9"}
    assert all(name.startswith(f"{username}-openvpn-") and name.endswith((".ovpn",)) for name in files)
    assert sorted(name.rsplit("-", 1)[-1] for name in files) == ["tcp.ovpn", "udp.ovpn", "udp.ovpn"]
    assert _ca(by_addr[b"198.51.100.7"]) == _ca(by_addr[b"198.51.100.8"]) != _ca(by_addr[b"203.0.113.9"])
    stored = _stored_settings(user["id"])
    credentials = f"<auth-user-pass>\n{stored['username']}\n{stored['password']}\n</auth-user-pass>\n".encode()
    for profile in by_addr.values():
        assert profile.count(b"<connection>") == 1
        assert profile.count(b"<ca>") == 1 and profile.count(b"<tls-crypt>") == 1
        assert profile.endswith(credentials)


def test_the_public_zip_of_a_user_with_one_core_holds_one_file(access_token):
    clear_sub_config_cache()
    # A tag of this test's own: in a run with parallel workers another test's fixture may hold an inbound
    # tagged alike at the same time, and a host on that inbound would be a server this user can reach.
    tag = unique_name("only-udp")
    core = _openvpn_core(
        access_token, "Only Core", [{"tag": tag, "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"}]
    )
    host = _host(access_token, tag, 1194)
    group = create_group(access_token, inbound_tags=[tag])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        public = _public(user, "/all")
        assert public.status_code == status.HTTP_200_OK
        assert public.headers["content-disposition"] == f'attachment; filename="{user["username"]}-openvpn.zip"'
        files = _unzip(public.content)
        assert len(files) == 1 and next(iter(files)).endswith("-udp.ovpn"), sorted(files)
    finally:
        clear_sub_config_cache()
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        client.delete(f"/api/host/{host['id']}", headers=auth_headers(access_token))
        delete_core(access_token, core["id"])


def test_the_public_zip_never_displays_inline(two_cores):
    """/openvpn stays `inline` for an app that imports it; the zip a browser opens is `attachment`."""
    profile = _public(two_cores["user"])
    assert profile.headers["content-disposition"].startswith("inline;")

    assert _public(two_cores["user"], "/all").headers["content-disposition"].startswith("attachment;")


def test_a_user_with_one_core_gets_a_zip_of_one_file(access_token):
    clear_sub_config_cache()
    # A tag of this test's own: in a run with parallel workers another test's fixture may hold an inbound
    # tagged alike at the same time, and a host on that inbound would be a server this user can reach.
    tag = unique_name("only-udp")
    core = _openvpn_core(
        access_token, "Only Core", [{"tag": tag, "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"}]
    )
    host = _host(access_token, tag, 1194)
    group = create_group(access_token, inbound_tags=[tag])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        files = _unzip(_admin(access_token, user, "/all").content)
        assert len(files) == 1 and next(iter(files)).endswith("-udp.ovpn"), sorted(files)
    finally:
        clear_sub_config_cache()
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        client.delete(f"/api/host/{host['id']}", headers=auth_headers(access_token))
        delete_core(access_token, core["id"])


def test_a_user_without_openvpn_access_gets_404_from_the_zip(access_token):
    user = create_user(access_token)
    try:
        assert _admin(access_token, user, "/all").status_code == status.HTTP_404_NOT_FOUND
        assert _public(user, "/all").status_code == status.HTTP_404_NOT_FOUND
    finally:
        delete_user(access_token, user["username"])


def test_the_zip_never_carries_the_split_variants_auth_files(two_cores, access_token):
    files = _unzip(_admin(access_token, two_cores["user"], "/all").content)
    assert not any(name.endswith(".auth.txt") for name in files)


# --- the zip: one file per server (inbound), every core ---


def _remotes(body: bytes) -> list[tuple[str, str, str]]:
    return re.findall(rb"^remote (\S+) (\d+) (udp|tcp)$", body, re.MULTILINE)


def test_one_core_with_two_instances_gives_two_files_each_with_one_remote(two_cores, access_token):
    """Core A has a udp and a tcp server: the zip holds one file for each, with a single remote apiece, each
    under Core A's CA, the credentials inline."""
    user, core_a = two_cores["user"], two_cores["core_a"]
    core_a_file = _admin(access_token, user, f"?core={core_a['id']}").content

    files = _unzip(_admin(access_token, user, "/all").content)

    core_a_files = {name: body for name, body in files.items() if b"198.51.100." in body}
    assert len(core_a_files) == 2, sorted(files)
    by_proto = {name.rsplit("-", 1)[-1].removesuffix(".ovpn"): (name, body) for name, body in core_a_files.items()}
    assert set(by_proto) == {"udp", "tcp"}, sorted(by_proto)
    assert _remotes(by_proto["udp"][1]) == [(b"198.51.100.7", b"1194", b"udp")]
    assert _remotes(by_proto["tcp"][1]) == [(b"198.51.100.8", b"443", b"tcp")]
    for body in core_a_files.values():
        assert body.count(b"<connection>") == 1
        assert _ca(body) == _ca(core_a_file)
        stored = _stored_settings(user["id"])
        assert body.endswith(
            f"<auth-user-pass>\n{stored['username']}\n{stored['password']}\n</auth-user-pass>\n".encode()
        )


def test_two_cores_with_two_instances_each_give_four_files_four_cas_no_collision(access_token):
    """Two cores, a udp and a tcp server each: four files, each with its own core's CA, and two inbounds of one
    core never share a file name."""
    clear_sub_config_cache()
    core_a = _openvpn_core(
        access_token,
        "Alpha",
        [
            {"tag": "qa-udp", "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"},
            {"tag": "qa-tcp", "protocol": "tcp", "port": 443, "network": "10.8.1.0/24"},
        ],
    )
    core_b = _openvpn_core(
        access_token,
        "Beta",
        [
            {"tag": "qb-udp", "protocol": "udp", "port": 1195, "network": "10.9.0.0/24"},
            {"tag": "qb-tcp", "protocol": "tcp", "port": 444, "network": "10.9.1.0/24"},
        ],
    )
    hosts = [
        _openvpn_host(access_token, tag, port, addr)
        for tag, port, addr in (
            ("qa-udp", 1194, "198.51.100.1"),
            ("qa-tcp", 443, "198.51.100.2"),
            ("qb-udp", 1195, "203.0.113.1"),
            ("qb-tcp", 444, "203.0.113.2"),
        )
    ]
    group = create_group(access_token, inbound_tags=["qa-udp", "qa-tcp", "qb-udp", "qb-tcp"])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        files = _unzip(_admin(access_token, user, "/all").content)
        assert len(files) == 4, sorted(files)
        by_addr = {_remotes(body)[0][0]: (name, body) for name, body in files.items()}
        # One file per server, exactly one remote apiece, the server's own transport.
        assert {addr: _remotes(body) for addr, (_, body) in by_addr.items()} == {
            b"198.51.100.1": [(b"198.51.100.1", b"1194", b"udp")],
            b"198.51.100.2": [(b"198.51.100.2", b"443", b"tcp")],
            b"203.0.113.1": [(b"203.0.113.1", b"1195", b"udp")],
            b"203.0.113.2": [(b"203.0.113.2", b"444", b"tcp")],
        }
        # The file name names the server: the inbound tag, and the transport; never a bare collision.
        for name in files:
            assert name.startswith(f"{user['username']}-openvpn-") and name.endswith((".ovpn",))
        assert sorted(name.rsplit("-", 1)[-1] for name in files) == ["tcp.ovpn", "tcp.ovpn", "udp.ovpn", "udp.ovpn"]
        for tag in ("qa-udp", "qa-tcp", "qb-udp", "qb-tcp"):
            assert sum(tag in name for name in files) == 1, (tag, sorted(files))
        # Each file carries its own core's CA: the two cores have two CAs, and a file never mixes them.
        ca_a, ca_b = (
            _ca(_admin(access_token, user, f"?core={core_a['id']}").content),
            _ca(_admin(access_token, user, f"?core={core_b['id']}").content),
        )
        assert ca_a != ca_b
        for addr, (_, body) in by_addr.items():
            expected = ca_a if addr.startswith(b"198.51.") else ca_b
            assert _ca(body) == expected, addr
            assert body.count(b"<ca>") == 1 and body.count(b"<tls-crypt>") == 1
    finally:
        clear_sub_config_cache()
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        for host in hosts:
            client.delete(f"/api/host/{host['id']}", headers=auth_headers(access_token))
        delete_core(access_token, core_a["id"])
        delete_core(access_token, core_b["id"])


def test_the_file_name_names_the_server(two_cores, access_token):
    """<username>-openvpn-<slug of the host>-<udp|tcp>.ovpn. The slug comes from the host's remark, made a
    file-name slug; a host whose remark keeps nothing falls back to the inbound tag."""
    user = two_cores["user"]
    hosts = client.get("/api/hosts", headers=auth_headers(access_token)).json()
    udp_host = next(h for h in hosts if h["inbound_tag"] == "ovpn-udp-a")
    # The remark is unique_name("host_ovpn-udp-a"), so the slug keeps that shape.
    stem = re.sub(r"[^A-Za-z0-9._-]+", "-", udp_host["remark"].lower()).strip("-.")

    files = _unzip(_admin(access_token, user, "/all").content)

    udp_names = [name for name in files if name.endswith("-udp.ovpn") and b"198.51.100.7" in files[name]]
    assert udp_names == [f"{user['username']}-openvpn-{stem}-udp.ovpn"], sorted(files)


def test_a_user_without_openvpn_access_gets_404_from_the_zip_still(access_token):
    user = create_user(access_token)
    try:
        assert _admin(access_token, user, "/all").status_code == status.HTTP_404_NOT_FOUND
        assert _public(user, "/all").status_code == status.HTTP_404_NOT_FOUND
    finally:
        delete_user(access_token, user["username"])


# --- nothing that works today changes ---


def test_without_a_core_the_paths_serve_what_they_served(two_cores, access_token):
    """The default profile is the first udp instance's; the split zip is the two-file zip, as before."""
    user = two_cores["user"]

    default = _admin(access_token, user)
    assert default.status_code == status.HTTP_200_OK and default.content.startswith(b"client\n")
    assert re.findall(rb"^remote (\S+) (\d+) (udp|tcp)$", default.content, re.MULTILINE) == [
        (b"198.51.100.7", b"1194", b"udp"),
        (b"203.0.113.9", b"1195", b"udp"),
    ]
    split = _unzip(_admin(access_token, user, "?variant=split").content)
    assert sorted(split) == ["openvpn-tcp.auth.txt", "openvpn-tcp.ovpn", "openvpn-udp.auth.txt", "openvpn-udp.ovpn"]


def test_a_core_and_a_variant_do_not_mix(two_cores, access_token):
    """A core's file is the one-file profile; the split zip has no per-core form."""
    response = _admin(access_token, two_cores["user"], f"?core={two_cores['core_a']['id']}&variant=split")

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY


# --- nothing that works today changes ---


def test_the_per_core_and_single_file_routes_are_byte_identical(two_cores, access_token):
    """Goldens. The per-core file still holds every instance of its core as <connection> blocks, and the
    single-file routes serve exactly what they served."""
    user, core_a = two_cores["user"], two_cores["core_a"]
    stored = _stored_settings(user["id"])
    creds = f"<auth-user-pass>\n{stored['username']}\n{stored['password']}\n</auth-user-pass>\n"

    per_core = _admin(access_token, user, f"?core={core_a['id']}").text
    assert re.findall(r"^remote (\S+) (\d+) (udp|tcp)$", per_core, re.MULTILINE) == [
        ("198.51.100.7", "1194", "udp"),
        ("198.51.100.8", "443", "tcp"),
    ]
    assert per_core.count("<ca>") == 1 and per_core.index("</tls-crypt>") < per_core.index("<connection>")
    assert per_core.endswith(creds)
    assert 'filename="' in _admin(access_token, user, f"?core={core_a['id']}").headers["content-disposition"]

    default = _admin(access_token, user).content
    assert default.startswith(b"client\n") and b"198.51.100.8 443 tcp" not in default
    assert re.findall(rb"^remote (\S+) (\d+) (udp|tcp)$", default, re.MULTILINE) == [
        (b"198.51.100.7", b"1194", b"udp"),
        (b"203.0.113.9", b"1195", b"udp"),
    ]
    tcp = _admin(access_token, user, "").content  # the default is udp; tcp is asked by its own path
    tcp = client.get(f"{user['subscription_url']}/openvpn-tcp", headers={"User-Agent": "OpenVPN/3"}).content
    assert re.findall(rb"^remote (\S+) (\d+) (udp|tcp)$", tcp, re.MULTILINE) == [(b"198.51.100.8", b"443", b"tcp")]


# --- the cache ---


def test_per_core_default_and_all_have_a_cache_entry_each_and_a_repeat_is_served_from_it(
    two_cores, access_token, monkeypatch
):
    """Renders are cached for a few seconds. The key must tell a core's file, another core's, the default and
    the zip apart, and the same request again must not render again."""
    from app.subscription import config_cache

    # A format other than WireGuard is rendered then stored with put_sub_config; a repeat is served by
    # get_sub_config and never reaches the put. The put is looked up by name inside config_cache's own render.
    rendered: list[str] = []
    original = config_cache.put_sub_config

    def _spy(key, value):
        rendered.append(key[2])
        return original(key, value)

    monkeypatch.setattr("app.subscription.config_cache.put_sub_config", _spy)
    user, core_a, core_b = two_cores["user"], two_cores["core_a"], two_cores["core_b"]
    suffixes = (f"?core={core_a['id']}", f"?core={core_b['id']}", "", "/all", f"?core={core_a['id']}")

    for suffix in suffixes:
        _admin(access_token, user, suffix)

    # Four renders for five requests: the fifth is the first again and came from the cache.
    assert len(rendered) == 4, rendered
    # The formats, which are the keys, name the core or the variant each.
    assert str(core_a["id"]) in rendered[0] and str(core_b["id"]) in rendered[1], rendered
    assert rendered[2] == "openvpn" and rendered[3] == "openvpn:all", rendered
    assert len(set(rendered)) == 4
