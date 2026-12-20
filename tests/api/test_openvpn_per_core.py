"""Per-core downloads of a user's OpenVPN: one .ovpn per core the user can reach, and a zip of all of them. With
no core asked for, the paths serve what they served before."""

import io
import re
import zipfile

from fastapi import status

from app.subscription.config_cache import clear_sub_config_cache
from tests.api import client
from tests.api.conftest import _openvpn_core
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
    username = user["username"]
    assert sorted(files) == [f"{username}-openvpn-core-a.ovpn", f"{username}-openvpn-core-b.ovpn"]
    # Two cores, two CAs: each file carries its own.
    assert _ca(files[f"{username}-openvpn-core-a.ovpn"]) != _ca(files[f"{username}-openvpn-core-b.ovpn"])
    assert b"198.51.100.8 443 tcp" in files[f"{username}-openvpn-core-a.ovpn"]
    assert b"203.0.113.9" not in files[f"{username}-openvpn-core-a.ovpn"]
    assert b"203.0.113.9" in files[f"{username}-openvpn-core-b.ovpn"]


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
    assert sorted(files) == [f"{username}-openvpn-core-a.ovpn", f"{username}-openvpn-core-b.ovpn"]
    a, b = files[f"{username}-openvpn-core-a.ovpn"], files[f"{username}-openvpn-core-b.ovpn"]
    # Each file holds all of its own core's instances, and only those: the two cores have two CAs.
    assert re.findall(rb"^remote (\S+) (\d+) (udp|tcp)$", a, re.MULTILINE) == [
        (b"198.51.100.7", b"1194", b"udp"),
        (b"198.51.100.8", b"443", b"tcp"),
    ]
    assert re.findall(rb"^remote (\S+) (\d+) (udp|tcp)$", b, re.MULTILINE) == [(b"203.0.113.9", b"1195", b"udp")]
    assert _ca(a) != _ca(b)
    stored = _stored_settings(user["id"])
    credentials = f"<auth-user-pass>\n{stored['username']}\n{stored['password']}\n</auth-user-pass>\n".encode()
    for profile in (a, b):
        assert profile.count(b"<ca>") == 1 and profile.count(b"<tls-crypt>") == 1
        assert profile.endswith(credentials)


def test_the_public_zip_of_a_user_with_one_core_holds_one_file(access_token):
    clear_sub_config_cache()
    core = _openvpn_core(
        access_token, "Only Core", [{"tag": UDP, "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"}]
    )
    host = _host(access_token, UDP, 1194)
    group = create_group(access_token, inbound_tags=[UDP])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        public = _public(user, "/all")
        assert public.status_code == status.HTTP_200_OK
        assert public.headers["content-disposition"] == f'attachment; filename="{user["username"]}-openvpn.zip"'
        assert list(_unzip(public.content)) == [f"{user['username']}-openvpn-only-core.ovpn"]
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
    core = _openvpn_core(
        access_token, "Only Core", [{"tag": UDP, "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"}]
    )
    host = _host(access_token, UDP, 1194)
    group = create_group(access_token, inbound_tags=[UDP])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        files = _unzip(_admin(access_token, user, "/all").content)
        assert list(files) == [f"{user['username']}-openvpn-only-core.ovpn"]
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


# --- the cache ---


def test_per_core_default_and_all_have_a_cache_entry_each_and_a_repeat_is_served_from_it(
    two_cores, access_token, monkeypatch
):
    """Renders are cached for a few seconds. The key must tell a core's file, another core's, the default and
    the zip apart, and the same request again must not render again."""
    from app.subscription import config_cache

    # A format other than WireGuard is rendered then stored with put_sub_config; a repeat is served by
    # get_sub_config and never reaches the put.
    rendered: list[str] = []
    original = config_cache.put_sub_config

    def _spy(key, value):
        rendered.append(key[2])
        return original(key, value)

    monkeypatch.setattr("app.subscription.share.put_sub_config", _spy)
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


# --- the admin's user response names the cores, for the dashboard's menu ---


def test_the_user_response_names_each_core_the_user_can_reach(two_cores, access_token):
    user, core_a, core_b = two_cores["user"], two_cores["core_a"], two_cores["core_b"]

    shown = client.get(f"/api/user/by-id/{user['id']}", headers=auth_headers(access_token)).json()

    assert {(c["id"], c["name"]) for c in shown["openvpn_cores"]} == {
        (core_a["id"], "Core A"),
        (core_b["id"], "Core B"),
    }


def test_a_core_the_user_cannot_reach_is_not_named(two_cores, access_token):
    user = two_cores["user"]
    other = _openvpn_core(
        access_token, "Core C", [{"tag": "ovpn-udp-c", "protocol": "udp", "port": 1196, "network": "10.8.2.0/24"}]
    )
    try:
        shown = client.get(f"/api/user/by-id/{user['id']}", headers=auth_headers(access_token)).json()
        assert {c["id"] for c in shown["openvpn_cores"]} == {two_cores["core_a"]["id"], two_cores["core_b"]["id"]}
    finally:
        delete_core(access_token, other["id"])


def test_a_user_without_openvpn_credentials_names_no_core(access_token):
    user = create_user(access_token)
    try:
        shown = client.get(f"/api/user/by-id/{user['id']}", headers=auth_headers(access_token)).json()
        assert shown["openvpn_cores"] == []
    finally:
        delete_user(access_token, user["username"])


def test_the_listing_names_the_cores_too(two_cores, access_token):
    user = two_cores["user"]
    listing = client.get("/api/users", headers=auth_headers(access_token)).json()["users"]
    shown = next(item for item in listing if item["id"] == user["id"])
    assert {c["name"] for c in shown["openvpn_cores"]} == {"Core A", "Core B"}
