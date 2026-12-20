"""A user's OpenVPN subscription: by default one .ovpn with the credentials inline, importable from the URL by
OpenVPN 3 / OpenVPN Connect and OpenVPN 2.6+; the two-file zip stays as `?variant=split` for OpenVPN 2.4/2.5."""

import asyncio
import io
import re
import zipfile

import pytest
from fastapi import status

from app.models.settings import ConfigFormat
from app.subscription.config_cache import clear_sub_config_cache
from tests.api import TestSession, client
from tests.api.helpers import (
    auth_headers,
    create_group,
    create_user,
    delete_core,
    delete_group,
    delete_user,
    unique_name,
)
from tests.api.test_user_openvpn import _create_openvpn_core, _stored_settings

HOST = "vpn.example.net"
PORT = 1194
TAG = "ovpn-udp"
TCP_TAG = "ovpn-tcp"
TCP_PORT = 443
PROFILE_MEDIA_TYPE = "application/x-openvpn-profile"


@pytest.fixture
def openvpn_setup(access_token):
    headers = auth_headers(access_token)
    clear_sub_config_cache()
    core = _create_openvpn_core(access_token)
    response = client.post(
        "/api/host",
        headers=headers,
        json={"remark": unique_name("ovpn_host"), "address": [HOST], "port": PORT, "inbound_tag": TAG, "priority": 1},
    )
    assert response.status_code == status.HTTP_201_CREATED, response.text
    host = response.json()
    group = create_group(access_token, inbound_tags=[TAG])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        yield user, group
    finally:
        clear_sub_config_cache()
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        client.delete(f"/api/host/{host['id']}", headers=headers)
        delete_core(access_token, core["id"])


@pytest.fixture
def openvpn_tcp_setup(access_token):
    """A core with a udp and a tcp instance, one host each, and a user who may use both."""
    headers = auth_headers(access_token)
    clear_sub_config_cache()
    core = _create_openvpn_core_with_tcp(access_token)
    hosts = []
    for tag, port in ((TAG, PORT), (TCP_TAG, TCP_PORT)):
        response = client.post(
            "/api/host",
            headers=headers,
            json={
                "remark": unique_name(f"ovpn_host_{tag}"),
                "address": [HOST],
                "port": port,
                "inbound_tag": tag,
                "priority": 1,
            },
        )
        assert response.status_code == status.HTTP_201_CREATED, response.text
        hosts.append(response.json())
    group = create_group(access_token, inbound_tags=[TAG, TCP_TAG])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        yield user, group
    finally:
        clear_sub_config_cache()
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        for host in hosts:
            client.delete(f"/api/host/{host['id']}", headers=headers)
        delete_core(access_token, core["id"])


def _create_openvpn_core_with_tcp(access_token: str) -> dict:
    from tests.api.helpers import create_core

    return create_core(
        access_token,
        name=unique_name("openvpn"),
        config={
            "instances": [
                {"tag": TAG, "protocol": "udp", "port": PORT, "network": "10.8.0.0/24"},
                {"tag": TCP_TAG, "protocol": "tcp", "port": TCP_PORT, "network": "10.9.0.0/24"},
            ],
            "pki": "generate",
        },
        type="openvpn",
    )


def _fetch(user: dict, client_type: str = "openvpn", query: str = "") -> tuple[int, dict, bytes]:
    response = client.get(f"{user['subscription_url']}/{client_type}{query}")
    return response.status_code, dict(response.headers), response.content


def _unzip(body: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def _inline_credentials(ovpn: str) -> str:
    match = re.search(r"^<auth-user-pass>\n(.*?)\n</auth-user-pass>$", ovpn, re.MULTILINE | re.DOTALL)
    assert match, "the profile must end with an inline <auth-user-pass> block"
    return match.group(1)


def test_openvpn_is_a_config_format():
    assert ConfigFormat.openvpn == "openvpn"


# --- the default: one file, the credentials inline ---


def test_the_default_is_one_ovpn_file_with_the_credentials_inline(openvpn_setup):
    user, _ = openvpn_setup
    stored = _stored_settings(user["id"])

    code, headers, body = _fetch(user)

    assert code == status.HTTP_200_OK
    assert headers["content-type"].startswith(PROFILE_MEDIA_TYPE)
    assert body[:2] != b"PK", "the default must not be the zip"
    assert "Content-Disposition" not in headers or "attachment" not in headers["Content-Disposition"]
    assert _inline_credentials(body.decode()) == f"{stored['username']}\n{stored['password']}"


def test_the_default_profile_targets_the_host_and_port(openvpn_setup):
    user, _ = openvpn_setup

    _, _, body = _fetch(user)
    ovpn = body.decode()

    assert re.search(rf"^remote {re.escape(HOST)} {PORT} udp$", ovpn, re.MULTILINE)
    assert re.search(r"^proto udp$", ovpn, re.MULTILINE)
    assert "<ca>" in ovpn and "<tls-crypt>" in ovpn
    assert "PRIVATE KEY" not in ovpn
    # OpenVPN ignores an option that follows a <connection> block for the remotes inside it.
    assert ovpn.index("</tls-crypt>") < ovpn.index("<connection>")


def test_a_browser_user_agent_gets_the_profile_from_the_url_not_the_subscription_page(openvpn_setup):
    """OpenVPN Connect fetches the URL with a plain HTTP client; nothing must force a download or swap in HTML."""
    user, _ = openvpn_setup

    response = client.get(
        f"{user['subscription_url']}/openvpn", headers={"Accept": "*/*", "User-Agent": "OpenVPN-Connect/3"}
    )

    assert response.status_code == status.HTTP_200_OK
    assert response.headers["content-type"].startswith(PROFILE_MEDIA_TYPE)
    assert response.text.endswith("</auth-user-pass>\n")


def test_the_default_profile_is_served_to_the_admin_as_the_same_file(openvpn_setup, access_token):
    user, _ = openvpn_setup
    stored = _stored_settings(user["id"])

    response = client.get(f"/api/user/by-id/{user['id']}/openvpn", headers=auth_headers(access_token))

    assert response.status_code == status.HTTP_200_OK, response.text
    assert response.headers["content-type"].startswith(PROFILE_MEDIA_TYPE)
    assert "attachment" not in response.headers.get("content-disposition", "")
    assert _inline_credentials(response.text) == f"{stored['username']}\n{stored['password']}"


def test_a_user_without_openvpn_access_gets_404_on_the_default(access_token):
    user = create_user(access_token)
    try:
        code, _, _ = _fetch(user)
        assert code == status.HTTP_404_NOT_FOUND
    finally:
        delete_user(access_token, user["username"])


def test_a_user_without_openvpn_access_gets_404_on_the_split_variant_and_from_the_admin_route(access_token):
    user = create_user(access_token)
    try:
        assert _fetch(user, query="?variant=split")[0] == status.HTTP_404_NOT_FOUND
        for query in ("", "?variant=split"):
            response = client.get(f"/api/user/by-id/{user['id']}/openvpn{query}", headers=auth_headers(access_token))
            assert response.status_code == status.HTTP_404_NOT_FOUND
    finally:
        delete_user(access_token, user["username"])


def test_the_admin_route_needs_the_users_read_permission(openvpn_setup):
    user, _ = openvpn_setup
    response = client.get(f"/api/user/by-id/{user['id']}/openvpn")
    assert response.status_code in (status.HTTP_401_UNAUTHORIZED, status.HTTP_403_FORBIDDEN)


# --- the split variant: the two-file zip, as before ---


def test_the_split_variant_is_the_zip_of_two_files(openvpn_setup):
    user, _ = openvpn_setup
    stored = _stored_settings(user["id"])

    code, headers, body = _fetch(user, query="?variant=split")

    assert code == status.HTTP_200_OK
    assert headers["content-type"].startswith("application/zip")
    assert body[:2] == b"PK"
    files = _unzip(body)
    assert set(files) == {"openvpn-udp.ovpn", "openvpn-udp.auth.txt"}
    assert files["openvpn-udp.auth.txt"] == f"{stored['username']}\n{stored['password']}\n".encode()
    assert "<auth-user-pass>" not in files["openvpn-udp.ovpn"].decode()


def test_the_split_variant_is_served_to_the_admin_as_the_zip(openvpn_setup, access_token):
    user, _ = openvpn_setup

    response = client.get(f"/api/user/by-id/{user['id']}/openvpn?variant=split", headers=auth_headers(access_token))

    assert response.status_code == status.HTTP_200_OK, response.text
    assert response.headers["content-type"].startswith("application/zip")
    assert response.content[:2] == b"PK"


def test_the_admin_split_download_is_an_attachment_named_after_the_user(openvpn_setup, access_token):
    user, _ = openvpn_setup

    response = client.get(f"/api/user/by-id/{user['id']}/openvpn?variant=split", headers=auth_headers(access_token))

    assert f'attachment; filename="{user["username"]}-openvpn.zip"' in response.headers["content-disposition"]


def test_an_unknown_variant_is_refused(openvpn_setup):
    user, _ = openvpn_setup

    code, _, _ = _fetch(user, query="?variant=whatever")

    assert code == status.HTTP_422_UNPROCESSABLE_ENTITY


# --- a tcp instance ---


def test_the_tcp_profile_is_served_on_its_own_path(openvpn_tcp_setup):
    user, _ = openvpn_tcp_setup

    code, headers, body = _fetch(user, client_type="openvpn-tcp")

    assert code == status.HTTP_200_OK, body[:200]
    assert headers["content-type"].startswith(PROFILE_MEDIA_TYPE)
    assert re.search(rf"^remote {re.escape(HOST)} {TCP_PORT} tcp$", body.decode(), re.MULTILINE)
    assert re.search(r"^proto tcp$", body.decode(), re.MULTILINE)


def test_with_a_tcp_instance_the_default_is_still_the_udp_profile(openvpn_tcp_setup):
    user, _ = openvpn_tcp_setup

    _, _, body = _fetch(user)

    assert re.search(r"^proto udp$", body.decode(), re.MULTILINE)
    assert re.search(r"^remote .* tcp$", body.decode(), re.MULTILINE) is None


def test_the_tcp_split_variant_is_the_same_zip_of_both_transports(openvpn_tcp_setup):
    """The split zip is one archive whatever path serves it: it cannot be fetched by URL anyway, so its
    shape does not depend on the transport in the path."""
    user, _ = openvpn_tcp_setup

    code, _, body = _fetch(user, client_type="openvpn-tcp", query="?variant=split")

    assert code == status.HTTP_200_OK
    assert set(_unzip(body)) == {
        "openvpn-udp.ovpn",
        "openvpn-udp.auth.txt",
        "openvpn-tcp.ovpn",
        "openvpn-tcp.auth.txt",
    }


def test_the_udp_split_variant_with_a_tcp_instance_still_holds_both_transports(openvpn_tcp_setup):
    """The zip is unchanged: one .ovpn per transport, both in it, whichever path served it."""
    user, _ = openvpn_tcp_setup

    _, _, body = _fetch(user, query="?variant=split")

    assert set(_unzip(body)) == {
        "openvpn-udp.ovpn",
        "openvpn-udp.auth.txt",
        "openvpn-tcp.ovpn",
        "openvpn-tcp.auth.txt",
    }


def test_without_a_tcp_instance_the_tcp_path_is_404(openvpn_setup):
    user, _ = openvpn_setup

    assert _fetch(user, client_type="openvpn-tcp")[0] == status.HTTP_404_NOT_FOUND


# --- the cache ---


def test_the_default_profile_is_refetched_after_the_password_is_rotated(openvpn_setup, access_token):
    user, _ = openvpn_setup
    clear_sub_config_cache()
    _, _, first = _fetch(user)
    before = _stored_settings(user["id"])["password"]
    assert _inline_credentials(first.decode()) == f"{user['username']}\n{before}"

    response = client.post(f"/api/user/by-id/{user['id']}/revoke_sub", headers=auth_headers(access_token))
    assert response.status_code == status.HTTP_200_OK, response.text

    # revoke rotates the token as well, so the new profile comes from the new URL.
    new_url = client.get(f"/api/user/by-id/{user['id']}", headers=auth_headers(access_token)).json()["subscription_url"]
    second = client.get(f"{new_url}/openvpn").content
    after = _stored_settings(user["id"])["password"]
    assert after != before
    assert _inline_credentials(second.decode()) == f"{user['username']}\n{after}"
    assert before.encode() not in second


# --- the rest of the subscription is untouched ---


def test_a_browser_user_agent_still_gets_the_subscription_page(openvpn_setup):
    user, _ = openvpn_setup

    response = client.get(user["subscription_url"], headers={"Accept": "text/html", "User-Agent": "Mozilla/5.0"})

    assert response.status_code == status.HTTP_200_OK
    assert b"<html" in response.content.lower() or b"<!doctype html" in response.content.lower()
    stored = _stored_settings(user["id"])
    assert stored["password"] not in response.text


def test_the_links_format_still_carries_no_openvpn(openvpn_setup):
    user, _ = openvpn_setup

    code, _, body = _fetch(user, client_type="links")

    assert code == status.HTTP_200_OK
    text = body.decode()
    assert "openvpn" not in text.lower()
    assert _stored_settings(user["id"])["password"] not in text


def test_the_base64_links_format_carries_no_openvpn(openvpn_setup):
    user, _ = openvpn_setup
    import base64

    code, _, body = _fetch(user, client_type="links_base64")

    assert code == status.HTTP_200_OK
    assert "openvpn" not in base64.b64decode(body).decode().lower()


def test_a_disabled_user_is_taken_off_the_node_so_the_credential_stops_working(openvpn_setup, access_token):
    """The panel lets a disabled user download their subscription; what stops them is that the node no
    longer holds their credential. That is the panel's rule for every protocol, and OpenVPN follows it."""
    from app.db.models import User
    from app.node.user import serialize_user

    user, _ = openvpn_setup

    async def _payload():
        async with TestSession() as session:
            db_user = await session.get(User, user["id"])
            return await serialize_user(db_user)

    assert asyncio.run(_payload()).proxies.HasField("open_vpn") and list(asyncio.run(_payload()).inbounds) == [TAG]

    response = client.put(
        f"/api/user/by-id/{user['id']}", headers=auth_headers(access_token), json={"status": "disabled"}
    )
    assert response.status_code == status.HTTP_200_OK, response.text

    # Removed on every backend: the node drops a user whose inbounds name none of its instances
    # (backend/openvpn/sync.go, UpdateUsers) and cuts that user's live sessions in the same call.
    payload = asyncio.run(_payload())
    assert list(payload.inbounds) == []
    assert payload.proxies.HasField("open_vpn")  # the identity stays, as for WireGuard's removal payload
