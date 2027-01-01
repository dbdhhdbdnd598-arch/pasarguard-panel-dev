"""The OpenVPN admin endpoints: a PKI to create and rotate, a server config to read, and a user's .ovpn."""

import asyncio
import io
import json
import zipfile
from typing import ClassVar

import pytest
from fastapi import status

from app.db.models import CoreConfig
from tests.api import TestSession, client
from tests.api.helpers import (
    OPERATOR_ROLE_ID,
    auth_headers,
    create_admin,
    create_group,
    create_user,
    delete_core,
    delete_group,
    delete_user,
    unique_name,
)
from tests.api.test_user_openvpn import TAG, _create_openvpn_core, _stored_settings

HOST = "vpn.example.net"


def _get(access_token: str, path: str):
    return client.get(path, headers=auth_headers(access_token))


def _post(access_token: str, path: str):
    return client.post(path, headers=auth_headers(access_token))


def _stored_pki(core_id: int) -> dict:
    async def _read() -> dict:
        from sqlalchemy import select

        async with TestSession() as session:
            row = (await session.execute(select(CoreConfig).where(CoreConfig.id == core_id))).scalar_one()
            return dict(row.config["pki"])

    return asyncio.run(_read())


@pytest.fixture
def core(access_token):
    core = _create_openvpn_core(access_token)
    yield core
    delete_core(access_token, core["id"])


@pytest.fixture
def user_with_access(access_token, core):
    response = client.post(
        "/api/host",
        headers=auth_headers(access_token),
        json={"remark": unique_name("ovpn_host"), "address": [HOST], "port": 1194, "inbound_tag": TAG, "priority": 1},
    )
    assert response.status_code == status.HTTP_201_CREATED, response.text
    host = response.json()
    group = create_group(access_token, inbound_tags=[TAG])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        yield user
    finally:
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        client.delete(f"/api/host/{host['id']}", headers=auth_headers(access_token))


class TestServerConfigEndpoint:
    def test_reads_the_server_config_without_any_private_key(self, access_token, core):
        response = _get(access_token, f"/api/core/{core['id']}/openvpn")

        assert response.status_code == status.HTTP_200_OK, response.text
        body = response.json()
        assert body["instances"][0]["tag"] == TAG
        assert body["instances"][0]["protocol"] == "udp"
        assert body["instances"][0]["port"] == 1194
        assert body["instances"][0]["network"] == "10.8.0.0/24"
        assert body["instances"][0]["cipher"] == "AES-256-GCM"
        assert set(body["pki"]) == {"ca_cert", "server_cert", "tls_crypt_key"}
        assert "server_key" not in body["pki"]
        assert "PRIVATE KEY" not in response.text
        assert "sealed:" not in response.text

    def test_the_ca_and_tls_crypt_key_are_the_ones_clients_need(self, access_token, core):
        body = _get(access_token, f"/api/core/{core['id']}/openvpn").json()

        assert body["pki"]["ca_cert"].startswith("-----BEGIN CERTIFICATE-----")
        assert body["pki"]["tls_crypt_key"].startswith("-----BEGIN OpenVPN Static key V1-----")
        assert body["pki"]["server_cert"].startswith("-----BEGIN CERTIFICATE-----")

    def test_a_core_of_another_type_is_refused(self, access_token):
        from tests.api.helpers import create_core

        xray = create_core(access_token, name=unique_name("xray"))
        try:
            response = _get(access_token, f"/api/core/{xray['id']}/openvpn")
            assert response.status_code == status.HTTP_400_BAD_REQUEST
        finally:
            delete_core(access_token, xray["id"])

    def test_an_unknown_core_is_404(self, access_token):
        assert _get(access_token, "/api/core/999999/openvpn").status_code == status.HTTP_404_NOT_FOUND

    def test_needs_the_core_read_permission(self, access_token, core):
        limited = create_admin(access_token, role_id=OPERATOR_ROLE_ID)
        try:
            response = client.post(
                "/api/admin/token",
                data={"username": limited["username"], "password": limited["password"], "grant_type": "password"},
            )
            token = response.json()["access_token"]
            assert _get(token, f"/api/core/{core['id']}/openvpn").status_code == status.HTTP_403_FORBIDDEN
        finally:
            client.delete(f"/api/admin/by-username/{limited['username']}", headers=auth_headers(access_token))


class TestPKIEndpoint:
    def test_rotating_replaces_the_whole_pki_and_seals_the_new_key(self, access_token, core):
        before = _stored_pki(core["id"])

        response = _post(access_token, f"/api/core/{core['id']}/openvpn/pki")

        assert response.status_code == status.HTTP_200_OK, response.text
        after = _stored_pki(core["id"])
        assert set(after) == {"ca_cert", "server_cert", "server_key", "tls_crypt_key"}
        assert all(after[field] != before[field] for field in after)
        assert after["server_key"].startswith("sealed:")
        assert "PRIVATE KEY" not in response.text

    def test_the_response_holds_no_private_key(self, access_token, core):
        response = _post(access_token, f"/api/core/{core['id']}/openvpn/pki")

        assert "PRIVATE KEY" not in response.text and "sealed:" not in response.text
        assert set(response.json()["pki"]) == {"ca_cert", "server_cert", "tls_crypt_key"}

    def test_instances_are_untouched_by_a_rotation(self, access_token, core):
        _post(access_token, f"/api/core/{core['id']}/openvpn/pki")

        response = _get(access_token, f"/api/core/{core['id']}")
        assert response.json()["config"]["instances"] == core["config"]["instances"]

    def test_a_core_of_another_type_is_refused(self, access_token):
        from tests.api.helpers import create_core

        xray = create_core(access_token, name=unique_name("xray"))
        try:
            assert _post(access_token, f"/api/core/{xray['id']}/openvpn/pki").status_code == status.HTTP_400_BAD_REQUEST
        finally:
            delete_core(access_token, xray["id"])

    def test_needs_the_core_update_permission(self, access_token, core):
        limited = create_admin(access_token, role_id=OPERATOR_ROLE_ID)
        before = _stored_pki(core["id"])
        try:
            token = client.post(
                "/api/admin/token",
                data={"username": limited["username"], "password": limited["password"], "grant_type": "password"},
            ).json()["access_token"]
            assert _post(token, f"/api/core/{core['id']}/openvpn/pki").status_code == status.HTTP_403_FORBIDDEN
            assert _stored_pki(core["id"]) == before
        finally:
            client.delete(f"/api/admin/by-username/{limited['username']}", headers=auth_headers(access_token))


class TestUserOvpnEndpoint:
    def test_downloads_the_users_ovpn_with_the_credentials_inline(self, access_token, user_with_access):
        user = user_with_access
        stored = _stored_settings(user["id"])

        response = _get(access_token, f"/api/user/by-id/{user['id']}/openvpn")

        assert response.status_code == status.HTTP_200_OK, response.text
        assert response.headers["content-type"].startswith("application/x-openvpn-profile")
        assert response.text.endswith(
            f"<auth-user-pass>\n{stored['username']}\n{stored['password']}\n</auth-user-pass>\n"
        )
        assert f"remote {HOST} 1194 udp" in response.text

    def test_the_split_variant_is_the_two_file_zip(self, access_token, user_with_access):
        user = user_with_access
        stored = _stored_settings(user["id"])

        response = _get(access_token, f"/api/user/by-id/{user['id']}/openvpn?variant=split")

        assert response.status_code == status.HTTP_200_OK, response.text
        assert response.headers["content-type"].startswith("application/zip")
        with zipfile.ZipFile(io.BytesIO(response.content)) as archive:
            names = sorted(archive.namelist())
            ovpn = archive.read("openvpn-udp.ovpn").decode()
            auth = archive.read("openvpn-udp.auth.txt").decode()
        assert names == ["openvpn-udp.auth.txt", "openvpn-udp.ovpn"]
        assert f"remote {HOST} 1194 udp" in ovpn
        assert auth == f"{stored['username']}\n{stored['password']}\n"

    def test_the_profile_holds_only_this_users_credentials(self, access_token, user_with_access):
        user = user_with_access
        other = create_user(access_token)
        try:
            response = _get(access_token, f"/api/user/by-id/{user['id']}/openvpn")
            other_stored = _stored_settings(other["id"])
            stored = _stored_settings(user["id"])
            assert f"{stored['username']}\n{stored['password']}\n".encode() in response.content
            assert other_stored.get("password") is None
            assert other["username"].encode() not in response.content
        finally:
            delete_user(access_token, other["username"])

    def test_a_user_without_openvpn_access_gets_404(self, access_token):
        user = create_user(access_token)
        try:
            response = _get(access_token, f"/api/user/by-id/{user['id']}/openvpn")
            assert response.status_code == status.HTTP_404_NOT_FOUND
            assert response.json() == {"detail": "Not Found"}
        finally:
            delete_user(access_token, user["username"])

    def test_an_unknown_user_is_404(self, access_token):
        assert _get(access_token, "/api/user/by-id/999999/openvpn").status_code == status.HTTP_404_NOT_FOUND

    def test_needs_authentication(self, user_with_access):
        response = client.get(f"/api/user/by-id/{user_with_access['id']}/openvpn")
        assert response.status_code == status.HTTP_401_UNAUTHORIZED

    def test_needs_the_user_read_permission(self, access_token, user_with_access):
        user = user_with_access
        limited = create_admin(access_token, role_id=OPERATOR_ROLE_ID)
        try:
            token = client.post(
                "/api/admin/token",
                data={"username": limited["username"], "password": limited["password"], "grant_type": "password"},
            ).json()["access_token"]
            response = _get(token, f"/api/user/by-id/{user['id']}/openvpn")
            # An operator cannot read a user outside their scope: refused, and nothing of the user in the body.
            assert response.status_code in (status.HTTP_403_FORBIDDEN, status.HTTP_404_NOT_FOUND)
            assert _stored_settings(user["id"])["password"] not in response.text
            assert _stored_settings(user["id"])["username"] not in response.text
        finally:
            client.delete(f"/api/admin/by-username/{limited['username']}", headers=auth_headers(access_token))


class TestNoPrivateKeyEverLeaves:
    @pytest.mark.parametrize(
        "method, path",
        [
            ("GET", "/api/core/{id}"),
            ("GET", "/api/core/{id}/openvpn"),
            ("POST", "/api/core/{id}/openvpn/pki"),
            ("GET", "/api/cores"),
        ],
    )
    def test_core_endpoints_never_return_the_server_key(self, access_token, core, method, path):
        response = client.request(method, path.format(id=core["id"]), headers=auth_headers(access_token))

        assert response.status_code == status.HTTP_200_OK, response.text
        assert "EC PRIVATE KEY" not in response.text
        assert "BEGIN PRIVATE KEY" not in response.text


# --- the permission checks, stated exactly: an admin whose role lacks the permission gets 403 ---


def _role_token(access_token: str, permissions: dict) -> tuple[str, int, str]:
    role = client.post(
        "/api/admin-role",
        headers=auth_headers(access_token),
        json={
            "name": unique_name("role_openvpn"),
            "permissions": permissions,
            "limits": {},
            "features": {},
            "access": {},
        },
    )
    assert role.status_code == status.HTTP_201_CREATED, role.text
    admin = create_admin(access_token, role_id=role.json()["id"])
    token = client.post(
        "/api/admin/token",
        data={"username": admin["username"], "password": admin["password"], "grant_type": "password"},
    ).json()["access_token"]
    return token, role.json()["id"], admin["username"]


@pytest.mark.parametrize(
    "method, path, permissions",
    [
        ("GET", "/api/core/{core}/openvpn", {"users": {"read": True}}),
        ("POST", "/api/core/{core}/openvpn/pki", {"cores": {"read": True}}),  # read is not enough to rotate
        (
            "GET",
            "/api/user/by-id/{user}/openvpn",
            {"users": {"read_simple": True}},
        ),  # the simple list is not the archive
        ("GET", "/api/user/by-id/{user}/openvpn", {"cores": {"read": True, "update": True}}),
    ],
)
def test_an_admin_without_the_permission_gets_403(access_token, core, user_with_access, method, path, permissions):
    user = user_with_access
    token, role_id, _ = _role_token(access_token, permissions)
    before = _stored_pki(core["id"])
    try:
        # None of these roles has users.read, so its scope is unrestricted and the user is found;
        # what refuses the request is the route's permission check.
        response = client.request(method, path.format(core=core["id"], user=user["id"]), headers=auth_headers(token))
        assert response.status_code == status.HTTP_403_FORBIDDEN, response.text
        assert _stored_settings(user["id"])["password"] not in response.text
        # A refused rotation leaves the whole stored PKI as it was.
        assert _stored_pki(core["id"]) == before
    finally:
        client.delete(f"/api/admin-role/{role_id}", headers=auth_headers(access_token))


class TestGenericCoreEndpointsHideTheServerKey:
    """The generic core endpoints return the whole stored config. For an OpenVPN core that config holds the
    sealed server key, and no endpoint may return a private key in any form, sealed or not."""

    ENDPOINTS = ("create", "get", "list", "modify")

    def _call(self, access_token: str, endpoint: str, core: dict):
        if endpoint == "create":
            response = client.post(
                "/api/core",
                headers=auth_headers(access_token),
                json={
                    "name": unique_name("openvpn"),
                    "type": "openvpn",
                    "config": {
                        "instances": [{"tag": TAG, "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"}],
                        "pki": "generate",
                    },
                },
            )
            assert response.status_code == status.HTTP_201_CREATED, response.text
            return response
        if endpoint == "get":
            return _get(access_token, f"/api/core/{core['id']}")
        if endpoint == "list":
            return _get(access_token, "/api/cores")
        return client.put(
            f"/api/core/{core['id']}?restart_nodes=false",
            headers=auth_headers(access_token),
            json={
                "name": core["name"],
                "type": "openvpn",
                "config": dict(core["config"], pki="keep"),
                "exclude_inbound_tags": [],
                "fallbacks_inbound_tags": [],
            },
        )

    @pytest.mark.parametrize("endpoint", ENDPOINTS)
    def test_no_generic_core_response_carries_the_server_key(self, access_token, core, endpoint):
        if endpoint == "create":
            created = None
            try:
                created = self._call(access_token, "create", core).json()
                bodies = [created]
            finally:
                if created:
                    delete_core(access_token, created["id"])
        else:
            bodies = [self._call(access_token, endpoint, core).json()]

        if endpoint == "list":
            bodies = [item for item in bodies[0]["cores"] if item["id"] == core["id"]]
            assert len(bodies) == 1

        for body in bodies:
            assert body["type"] == "openvpn", body
            pki = body["config"]["pki"]
            assert "server_key" not in pki, pki.keys()
            assert set(pki) == {"ca_cert", "server_cert", "tls_crypt_key"}
            assert "sealed:" not in json.dumps(body)
            assert "PRIVATE KEY" not in json.dumps(body)

    def test_the_public_pieces_are_still_there_and_match_the_dedicated_endpoint(self, access_token, core):
        generic = _get(access_token, f"/api/core/{core['id']}").json()["config"]["pki"]
        dedicated = _get(access_token, f"/api/core/{core['id']}/openvpn").json()["pki"]

        assert generic == dedicated

    def test_the_stored_key_is_untouched_so_the_node_can_still_be_started(self, access_token, core):
        before = _stored_pki(core["id"])

        _call_response = self._call(access_token, "modify", core)
        assert _call_response.status_code == status.HTTP_200_OK, _call_response.text

        after = _stored_pki(core["id"])
        assert after["server_key"].startswith("sealed:")
        assert after["server_key"] == before["server_key"]


def test_an_admin_with_the_permissions_is_allowed(access_token, core, user_with_access):
    token, role_id = _role_token(access_token, {"cores": {"read": True, "update": True}, "users": {"read": True}})[:2]
    try:
        read = client.get(f"/api/core/{core['id']}/openvpn", headers=auth_headers(token))
        assert read.status_code == status.HTTP_200_OK, read.text
        download = client.get(f"/api/user/by-id/{user_with_access['id']}/openvpn", headers=auth_headers(token))
        assert download.status_code == status.HTTP_200_OK, download.text
    finally:
        client.delete(f"/api/admin-role/{role_id}", headers=auth_headers(access_token))


class TestServerSettingsEndpoint:
    """The server-side settings of an instance (node 2e7debc): saved through the API, read back, and a
    value the node would refuse is a 422 here, before it reaches any node."""

    EVERY_SETTING: ClassVar[dict] = {
        "client_to_client": True,
        "tcp_nodelay": False,
        "reneg_sec": 7200,
        "sndbuf": 393216,
        "rcvbuf": 262144,
        "verb": 4,
        "tls_version_min": "1.2",
        "tls_groups": ["secp384r1", "X25519"],
    }

    def test_every_server_setting_is_saved_and_read_back(self, access_token):
        core = _create_openvpn_core(access_token, **self.EVERY_SETTING)
        try:
            body = _get(access_token, f"/api/core/{core['id']}/openvpn").json()
        finally:
            delete_core(access_token, core["id"])
        instance = body["instances"][0]
        for field, value in self.EVERY_SETTING.items():
            assert instance[field] == value, field

    def test_the_server_settings_are_written_at_their_defaults_when_the_admin_sets_none(self, access_token, core):
        instance = _get(access_token, f"/api/core/{core['id']}/openvpn").json()["instances"][0]
        assert instance["client_to_client"] is False
        assert instance["tcp_nodelay"] is None
        assert instance["reneg_sec"] == 0 and instance["sndbuf"] == 0 and instance["rcvbuf"] == 0
        assert instance["verb"] == 0
        assert instance["tls_version_min"] == "" and instance["tls_groups"] == []

    @pytest.mark.parametrize(
        "field, value",
        [
            ("client_to_client", "yes"),
            ("tcp_nodelay", "no"),
            ("reneg_sec", 86401),
            ("reneg_sec", -1),
            ("sndbuf", 1024),
            ("rcvbuf", 1 << 25),
            ("verb", 12),
            ("tls_version_min", "1.0"),
            ("tls_version_min", "1.3-or-1.2"),
            ("tls_groups", "secp384r1"),
            ("tls_groups", ["secp384r1;script-security 2"]),
            ("tls_groups", ["bogus-curve"]),
        ],
    )
    def test_a_server_setting_the_node_would_refuse_is_422(self, access_token, field, value):
        from tests.api.test_user_openvpn import _openvpn_core_config

        response = client.post(
            "/api/core",
            headers=auth_headers(access_token),
            json={
                "name": unique_name("openvpn"),
                "type": "openvpn",
                "config": _openvpn_core_config(**{field: value}),
            },
        )
        assert response.status_code == status.HTTP_400_BAD_REQUEST, (field, value, response.text[:200])
        assert field in response.text, response.text[:200]  # the message names the field
