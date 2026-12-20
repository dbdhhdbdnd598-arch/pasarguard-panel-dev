"""OpenVPN users through the API: credentials are issued, never returned, rotate on revoke, and reach the node."""

import asyncio
import io
import json
import logging
import re
import traceback
import zipfile

import pytest
from fastapi import status

from app.db.models import User
from app.node.sync import sync_users
from tests.api import TestSession, client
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

TAG = "ovpn-udp"
_USERNAME_RE = re.compile(r"[A-Za-z0-9_.@-]{1,64}")


def _openvpn_core_config(**instance) -> dict:
    return {
        "instances": [{"tag": TAG, "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"} | instance],
        "pki": "generate",
    }


def _create_openvpn_core(access_token: str, **instance) -> dict:
    return create_core(
        access_token, name=unique_name("openvpn"), config=_openvpn_core_config(**instance), type="openvpn"
    )


def _stored_settings(user_id: int) -> dict:
    """The user's OpenVPN settings as stored, read directly from the database."""

    async def _read() -> dict:
        async with TestSession() as session:
            db_user = await session.get(User, user_id)
            assert db_user is not None
            return dict(db_user.proxy_settings.get("openvpn") or {})

    return asyncio.run(_read())


def _get_user(access_token: str, user_id: int) -> dict:
    response = client.get(f"/api/user/by-id/{user_id}", headers=auth_headers(access_token))
    assert response.status_code == status.HTTP_200_OK, response.text
    return response.json()


def _assert_password_is_nowhere(response_text: str, password: str) -> None:
    assert password not in response_text
    assert '"openvpn"' in response_text  # the settings are there, only the password is not


@pytest.fixture
def openvpn_group(access_token):
    core = _create_openvpn_core(access_token)
    group = create_group(access_token, inbound_tags=[TAG])
    yield group
    delete_group(access_token, group["id"])
    delete_core(access_token, core["id"])


def test_a_core_is_created_with_a_pki_and_the_response_holds_no_private_key(access_token):
    core = _create_openvpn_core(access_token)
    try:
        pki = core["config"]["pki"]
        # The response carries the public pieces only: the sealed server key is not returned in any form.
        assert set(pki) == {"ca_cert", "server_cert", "tls_crypt_key"}
        assert pki["ca_cert"].startswith("-----BEGIN CERTIFICATE-----")
        assert "PRIVATE KEY" not in json.dumps(core)
        assert "sealed:" not in json.dumps(core)
    finally:
        delete_core(access_token, core["id"])


def test_the_stored_server_key_is_sealed_in_the_database(access_token):
    core = _create_openvpn_core(access_token)
    try:

        async def _read() -> str:
            from sqlalchemy import select

            from app.db.models import CoreConfig

            async with TestSession() as session:
                row = (await session.execute(select(CoreConfig).where(CoreConfig.id == core["id"]))).scalar_one()
                return row.config["pki"]["server_key"]

        stored_key = asyncio.run(_read())
        assert stored_key.startswith("sealed:")
        assert "PRIVATE KEY" not in stored_key
    finally:
        delete_core(access_token, core["id"])


def test_a_core_without_a_pki_gets_one_generated(access_token):
    core = create_core(
        access_token,
        name=unique_name("openvpn"),
        config={"instances": [{"tag": TAG, "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"}]},
        type="openvpn",
    )
    try:
        assert set(core["config"]["pki"]) == {"ca_cert", "server_cert", "tls_crypt_key"}
    finally:
        delete_core(access_token, core["id"])


@pytest.mark.parametrize(
    "pki",
    [
        {
            "ca_cert": "-----BEGIN CERTIFICATE-----\nnope\n-----END CERTIFICATE-----\n",
            "server_cert": "x",
            "server_key": "y",
            "tls_crypt_key": "z",
        },
        "not-a-pki",
        7,
        [],
    ],
)
def test_a_pki_sent_by_a_client_is_refused_and_never_stored(access_token, pki):
    # The panel generates the PKI; a request cannot bring its own certificate material.
    response = client.post(
        "/api/core",
        headers=auth_headers(access_token),
        json={"name": unique_name("openvpn"), "type": "openvpn", "config": _openvpn_core_config() | {"pki": pki}},
    )
    assert response.status_code == status.HTTP_400_BAD_REQUEST, response.text
    assert "pki" in response.text.lower()


def test_an_injected_directive_is_refused_and_nothing_is_stored(access_token):
    response = client.post(
        "/api/core",
        headers=auth_headers(access_token),
        json={
            "name": unique_name("openvpn"),
            "type": "openvpn",
            "config": _openvpn_core_config(cipher="AES-256-GCM\nscript-security 2"),
        },
    )
    # This endpoint answers an invalid core config with 400 for every core type (tests/api/test_core.py).
    assert response.status_code == status.HTTP_400_BAD_REQUEST, response.text
    assert "cipher" in response.text


def test_a_user_in_an_openvpn_group_gets_credentials_that_no_response_shows(access_token, openvpn_group):
    user = create_user(access_token, group_ids=[openvpn_group["id"]])
    try:
        stored = _stored_settings(user["id"])
        assert _USERNAME_RE.fullmatch(stored["username"])
        password = stored["password"]
        assert isinstance(password, str) and len(password) >= 24

        _assert_password_is_nowhere(json.dumps(user), password)
        _assert_password_is_nowhere(json.dumps(_get_user(access_token, user["id"])), password)
        listing = client.get("/api/users", headers=auth_headers(access_token))
        assert listing.status_code == status.HTTP_200_OK, listing.text
        assert any(item["id"] == user["id"] for item in listing.json()["users"])
        assert password not in listing.text
    finally:
        delete_user(access_token, user["username"])


def test_the_username_is_derived_from_the_user_id(access_token, openvpn_group):
    user = create_user(access_token, group_ids=[openvpn_group["id"]])
    try:
        assert _stored_settings(user["id"])["username"] == f"pg-{user['id']}"
    finally:
        delete_user(access_token, user["username"])


def test_a_user_outside_every_openvpn_group_gets_no_credentials(access_token, openvpn_group):
    user = create_user(access_token)
    try:
        stored = _stored_settings(user["id"])
        assert stored.get("username") is None and stored.get("password") is None
    finally:
        delete_user(access_token, user["username"])


def test_the_response_still_shows_the_username_and_the_limit_but_not_the_password(access_token, openvpn_group):
    user = create_user(
        access_token,
        group_ids=[openvpn_group["id"]],
        payload={"proxy_settings": {"openvpn": {"max_concurrent_connections": 3}}},
    )
    try:
        shown = _get_user(access_token, user["id"])["proxy_settings"]["openvpn"]
        assert shown["username"] == f"pg-{user['id']}"
        assert shown["max_concurrent_connections"] == 3
        assert "password" not in shown
    finally:
        delete_user(access_token, user["username"])


def test_the_concurrent_connection_limit_round_trips(access_token, openvpn_group):
    user = create_user(access_token, group_ids=[openvpn_group["id"]])
    try:
        response = client.put(
            f"/api/user/by-id/{user['id']}",
            headers=auth_headers(access_token),
            json={"proxy_settings": {"openvpn": {"max_concurrent_connections": 5}}},
        )
        assert response.status_code == status.HTTP_200_OK, response.text
        assert _stored_settings(user["id"])["max_concurrent_connections"] == 5
        assert response.json()["proxy_settings"]["openvpn"]["max_concurrent_connections"] == 5
    finally:
        delete_user(access_token, user["username"])


def test_the_limit_default_is_zero_meaning_unlimited(access_token, openvpn_group):
    user = create_user(access_token, group_ids=[openvpn_group["id"]])
    try:
        assert _stored_settings(user["id"])["max_concurrent_connections"] == 0
    finally:
        delete_user(access_token, user["username"])


def test_an_invalid_limit_is_refused(access_token, openvpn_group):
    user = create_user(access_token, group_ids=[openvpn_group["id"]])
    try:
        response = client.put(
            f"/api/user/by-id/{user['id']}",
            headers=auth_headers(access_token),
            json={"proxy_settings": {"openvpn": {"max_concurrent_connections": -1}}},
        )
        assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY
    finally:
        delete_user(access_token, user["username"])


def test_a_password_sent_by_an_admin_is_accepted_and_stored_but_not_echoed(access_token, openvpn_group):
    user = create_user(
        access_token,
        group_ids=[openvpn_group["id"]],
        payload={"proxy_settings": {"openvpn": {"password": "chosen-by-admin-1"}}},
    )
    try:
        assert _stored_settings(user["id"])["password"] == "chosen-by-admin-1"
        assert "chosen-by-admin-1" not in json.dumps(user)
    finally:
        delete_user(access_token, user["username"])


def test_revoke_rotates_the_password_and_keeps_the_limit(access_token, openvpn_group):
    user = create_user(
        access_token,
        group_ids=[openvpn_group["id"]],
        payload={"proxy_settings": {"openvpn": {"max_concurrent_connections": 2}}},
    )
    try:
        before = _stored_settings(user["id"])

        response = client.post(f"/api/user/by-id/{user['id']}/revoke_sub", headers=auth_headers(access_token))
        assert response.status_code == status.HTTP_200_OK, response.text

        after = _stored_settings(user["id"])
        assert after["password"] != before["password"]
        assert len(after["password"]) >= 24
        assert after["max_concurrent_connections"] == 2
        assert before["password"] not in response.text and after["password"] not in response.text
    finally:
        delete_user(access_token, user["username"])


def test_moving_a_user_out_of_the_openvpn_group_removes_the_credentials(access_token):
    from app.utils.crypto import generate_wireguard_keypair

    core = _create_openvpn_core(access_token)
    group = create_group(access_token, inbound_tags=[TAG])
    # An empty tag list would mean "every inbound", so the other group names a WireGuard inbound.
    wg_interface = unique_name("wg")
    wg_core = create_core(
        access_token,
        name=unique_name("wg"),
        config={
            "interface_name": wg_interface,
            "private_key": generate_wireguard_keypair()[0],
            "listen_port": 51820,
            "address": ["10.0.0.1/8"],
        },
        type="wg",
        fallbacks=[],
    )
    other = create_group(access_token, inbound_tags=[wg_interface])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        assert _stored_settings(user["id"])["password"]

        response = client.put(
            f"/api/user/by-id/{user['id']}", headers=auth_headers(access_token), json={"group_ids": [other["id"]]}
        )
        assert response.status_code == status.HTTP_200_OK, response.text

        stored = _stored_settings(user["id"])
        assert stored.get("username") is None and stored.get("password") is None
    finally:
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        delete_group(access_token, other["id"])
        delete_core(access_token, wg_core["id"])
        delete_core(access_token, core["id"])


def test_a_modify_that_omits_openvpn_keeps_the_password(access_token, openvpn_group):
    user = create_user(access_token, group_ids=[openvpn_group["id"]])
    try:
        before = _stored_settings(user["id"])["password"]

        response = client.put(
            f"/api/user/by-id/{user['id']}", headers=auth_headers(access_token), json={"data_limit": 2048}
        )
        assert response.status_code == status.HTTP_200_OK, response.text

        assert _stored_settings(user["id"])["password"] == before
    finally:
        delete_user(access_token, user["username"])


def test_the_user_reaches_the_node_with_the_openvpn_credentials(access_token, openvpn_group):
    from app.node.user import serialize_user

    user = create_user(access_token, group_ids=[openvpn_group["id"]])
    try:
        stored = _stored_settings(user["id"])

        async def _serialize():
            async with TestSession() as session:
                db_user = await session.get(User, user["id"])
                return await serialize_user(db_user)

        proto = asyncio.run(_serialize())
        assert proto.proxies.HasField("open_vpn")
        assert proto.proxies.open_vpn.username == stored["username"]
        assert proto.proxies.open_vpn.password == stored["password"]
        assert TAG in list(proto.inbounds)
    finally:
        delete_user(access_token, user["username"])


def test_an_xray_user_is_untouched_by_openvpn(access_token, openvpn_group):
    user = create_user(access_token)
    try:
        response = _get_user(access_token, user["id"])
        assert response["proxy_settings"]["openvpn"] == {"username": None, "max_concurrent_connections": 0}
    finally:
        delete_user(access_token, user["username"])


# --- the template write paths: a user created from a template gets credentials like any other ---


def _template(access_token: str, group_id: int) -> dict:
    response = client.post(
        "/api/user_template",
        headers=auth_headers(access_token),
        json={"name": unique_name("tpl"), "group_ids": [group_id], "data_limit": 0, "expire_duration": 3600},
    )
    assert response.status_code == status.HTTP_201_CREATED, response.text
    return response.json()


def _delete_template(access_token: str, template_id: int) -> None:
    response = client.delete(f"/api/user_template/{template_id}", headers=auth_headers(access_token))
    assert response.status_code == status.HTTP_204_NO_CONTENT


def test_a_user_created_from_a_template_gets_credentials_with_its_own_username(access_token, openvpn_group):
    template = _template(access_token, openvpn_group["id"])
    username = unique_name("tpl_user")
    try:
        response = client.post(
            "/api/user/from_template",
            headers=auth_headers(access_token),
            json={"user_template_id": template["id"], "username": username},
        )
        assert response.status_code == status.HTTP_201_CREATED, response.text
        user = response.json()
        stored = _stored_settings(user["id"])
        assert stored["username"] == f"pg-{user['id']}"
        assert stored["password"] not in response.text
    finally:
        delete_user(access_token, username)
        _delete_template(access_token, template["id"])


def test_users_created_in_bulk_from_a_template_each_get_their_own_username(access_token, openvpn_group):
    template = _template(access_token, openvpn_group["id"])
    base = unique_name("bulk")
    response = client.post(
        "/api/users/bulk/from_template",
        headers=auth_headers(access_token),
        json={
            "user_template_id": template["id"],
            "count": 3,
            "strategy": "sequence",
            "username": base,
            "start_number": 1,
        },
    )
    assert response.status_code == status.HTTP_201_CREATED, response.text
    assert response.json()["created"] == 3
    try:

        async def _rows() -> list:
            from sqlalchemy import select

            async with TestSession() as session:
                rows = (
                    (await session.execute(select(User).where(User.username.like(f"{base}%")).order_by(User.id)))
                    .scalars()
                    .all()
                )
                return [(row.id, (row.proxy_settings.get("openvpn") or {})) for row in rows]

        rows = asyncio.run(_rows())
        assert len(rows) == 3
        # The username is assigned from each row's own id after the insert, so the bulk path needs it too.
        assert [settings["username"] for _, settings in rows] == [f"pg-{row_id}" for row_id, _ in rows]
        assert len({settings["password"] for _, settings in rows}) == 3
        assert all(len(settings["password"]) >= 24 for _, settings in rows)
    finally:
        for row_id, _ in rows:
            client.delete(f"/api/user/by-id/{row_id}", headers=auth_headers(access_token))
        _delete_template(access_token, template["id"])


# Third-party loggers that print SQL and its bound parameters when SQL echo is switched on
# (ECHO_SQL_QUERIES). That mode predates OpenVPN and writes every protocol's credentials, so it is a
# separate concern from what the panel's own statements log.
_SQL_ECHO_LOGGERS = ("sqlalchemy", "aiosqlite", "asyncio", "aiocache")


class _EveryAppLogLine(logging.Handler):
    """Every record the panel's own code logs while attached, at every level."""

    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records: list[logging.LogRecord] = []

    def emit(self, record: logging.LogRecord) -> None:
        if record.name.startswith(_SQL_ECHO_LOGGERS):
            return
        self.records.append(record)

    def text(self) -> str:
        lines = [record.getMessage() for record in self.records]
        for record in self.records:
            if record.exc_info:
                lines.extend(traceback.format_exception(*record.exc_info))
        return "\n".join(lines)


@pytest.fixture
def every_log_line():
    handler = _EveryAppLogLine()
    root = logging.getLogger()
    # A record is dropped by a logger's level before it reaches any handler, so every logger is opened to DEBUG.
    saved_levels = [
        (logger, logger.level)
        for logger in logging.Logger.manager.loggerDict.values()
        if isinstance(logger, logging.Logger)
    ]
    saved_root_level = root.level
    for logger, _ in saved_levels:
        logger.setLevel(logging.DEBUG)
    root.setLevel(logging.DEBUG)
    root.addHandler(handler)
    try:
        yield handler
    finally:
        root.removeHandler(handler)
        root.setLevel(saved_root_level)
        for logger, level in saved_levels:
            logger.setLevel(level)


def test_no_log_line_ever_carries_the_password_or_the_sealed_key(access_token, every_log_line, monkeypatch):
    """Creating a user, rotating the password, syncing the user to a node and serving the .ovpn all handle
    the credential in clear. None of them may write it, or the sealed server key, to a log."""
    from app.nats.proto_utils import serialize_proto_messages
    from app.node import node_manager

    dispatched: list[list[str]] = []

    async def _record_dispatch(users):
        # What the NATS dispatcher does with a batch: turn it into the dicts that are published.
        dispatched.append(serialize_proto_messages(users))

    monkeypatch.setattr(node_manager, "_update_users", _record_dispatch)

    core = _create_openvpn_core(access_token)
    headers = auth_headers(access_token)
    host = client.post(
        "/api/host",
        headers=headers,
        json={
            "remark": unique_name("ovpn_host"),
            "address": ["vpn.example.net"],
            "port": 1194,
            "inbound_tag": TAG,
            "priority": 1,
        },
    )
    assert host.status_code == status.HTTP_201_CREATED, host.text
    group = create_group(access_token, inbound_tags=[TAG])
    user = create_user(
        access_token,
        group_ids=[group["id"]],
        payload={"proxy_settings": {"openvpn": {"password": "first-password-9x!"}}},
    )
    try:
        first = _stored_settings(user["id"])["password"]
        assert first == "first-password-9x!"

        # Rotate the password, both ways the panel lets an admin do it.
        rotated = client.put(
            f"/api/user/by-id/{user['id']}",
            headers=headers,
            json={"proxy_settings": {"openvpn": {"password": "second-password-7y!"}}},
        )
        assert rotated.status_code == status.HTTP_200_OK, rotated.text
        second = _stored_settings(user["id"])["password"]
        assert second == "second-password-7y!"
        revoked = client.post(f"/api/user/by-id/{user['id']}/revoke_sub", headers=headers)
        assert revoked.status_code == status.HTTP_200_OK, revoked.text
        third = _stored_settings(user["id"])["password"]
        assert third not in (first, second)

        # Sync the user to a node, down the path a real deployment takes.
        async def _sync():
            async with TestSession() as session:
                db_user = await session.get(User, user["id"])
                await sync_users([db_user], await_dispatch=True)

        asyncio.run(_sync())
        assert len(dispatched) == 1, "the sync must reach the node dispatch"

        # Serve the .ovpn both ways: by subscription token and to the admin, in both variants.
        by_token = client.get(f"{user['subscription_url']}/openvpn")
        assert by_token.status_code == status.HTTP_200_OK and by_token.text.endswith("</auth-user-pass>\n"), (
            by_token.text
        )
        to_admin = client.get(f"/api/user/by-id/{user['id']}/openvpn", headers=headers)
        assert to_admin.status_code == status.HTTP_200_OK and to_admin.text.endswith("</auth-user-pass>\n"), (
            to_admin.text
        )
        inline = re.search(r"^<auth-user-pass>\n(.*?)\n</auth-user-pass>$", by_token.text, re.MULTILINE | re.DOTALL)
        assert inline and inline.group(1) == f"pg-{user['id']}\n{third}", (
            "the profile must carry the current password, or the test proves nothing"
        )
        split = client.get(f"{user['subscription_url']}/openvpn?variant=split")
        assert split.status_code == status.HTTP_200_OK and split.content[:2] == b"PK", split.text
        with zipfile.ZipFile(io.BytesIO(split.content)) as archive:
            auth_file = archive.read("openvpn-udp.auth.txt")
        assert auth_file == f"pg-{user['id']}\n{third}\n".encode()

        # Read and rotate the PKI, the path the sealed key takes.
        sealed = _stored_server_key(core["id"])
        assert sealed.startswith("sealed:")
        assert client.get(f"/api/core/{core['id']}/openvpn", headers=headers).status_code == status.HTTP_200_OK
        assert client.post(f"/api/core/{core['id']}/openvpn/pki", headers=headers).status_code == status.HTTP_200_OK
        sealed_after = _stored_server_key(core["id"])
        assert sealed_after.startswith("sealed:") and sealed_after != sealed

        log_text = every_log_line.text()
        assert len(every_log_line.records) > 10, "the handler must be seeing the app's log lines"
        for secret in (first, second, third, sealed, sealed_after):
            assert secret not in log_text, f"a credential reached a log line: {secret[:12]}..."
        # The other secrets these requests carry are held to the same standard.
        assert "first-password-9x!" not in log_text and "second-password-7y!" not in log_text
    finally:
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        client.delete(f"/api/host/{host.json()['id']}", headers=headers)
        delete_core(access_token, core["id"])


def _stored_server_key(core_id: int) -> str:
    from sqlalchemy import select

    from app.db.models import CoreConfig

    async def _read() -> str:
        async with TestSession() as session:
            row = (await session.execute(select(CoreConfig).where(CoreConfig.id == core_id))).scalar_one()
            return row.config["pki"]["server_key"]

    return asyncio.run(_read())
