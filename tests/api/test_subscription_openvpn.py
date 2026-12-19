"""A user's OpenVPN subscription: a zip whose .ovpn OpenVPN 2.x accepts, holding only that user's credentials."""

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


def _fetch(user: dict, client_type: str = "openvpn") -> tuple[int, dict, bytes]:
    response = client.get(f"{user['subscription_url']}/{client_type}")
    return response.status_code, dict(response.headers), response.content


def _unzip(body: bytes) -> dict[str, bytes]:
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        return {name: archive.read(name) for name in archive.namelist()}


def test_openvpn_is_a_config_format():
    assert ConfigFormat.openvpn == "openvpn"


def test_the_openvpn_format_is_served_as_a_zip(openvpn_setup):
    user, _ = openvpn_setup

    code, headers, body = _fetch(user)

    assert code == status.HTTP_200_OK
    assert headers.get("content-type", "").startswith("application/zip")
    assert body[:2] == b"PK"
    files = _unzip(body)
    assert set(files) == {"openvpn-udp.ovpn", "openvpn-udp.auth.txt"}


def test_the_ovpn_targets_the_host_and_port_and_holds_only_this_users_credentials(openvpn_setup):
    user, _ = openvpn_setup
    stored = _stored_settings(user["id"])

    _, _, body = _fetch(user)
    ovpn = _unzip(body)["openvpn-udp.ovpn"].decode()

    assert re.search(rf"^remote {re.escape(HOST)} {PORT} udp$", ovpn, re.MULTILINE)
    assert "proto udp" in ovpn
    # No inline credential block (OpenVPN 2.4/2.5 refuse it); the password lives only in the sidecar file.
    assert "<auth-user-pass>" not in ovpn
    assert stored["password"] not in ovpn
    auth = _unzip(body)["openvpn-udp.auth.txt"].decode()
    assert auth == f"{stored['username']}\n{stored['password']}\n"
    assert "PRIVATE KEY" not in ovpn


def test_a_user_without_openvpn_access_gets_an_empty_body(access_token):
    user = create_user(access_token)
    try:
        code, _, body = _fetch(user)
        assert code == status.HTTP_200_OK
        assert body == b""
    finally:
        delete_user(access_token, user["username"])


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

    code, _, body = _fetch(user, client_type="links_base64")

    assert code == status.HTTP_200_OK
    import base64

    text = base64.b64decode(body).decode()
    assert "openvpn" not in text.lower()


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
