"""The generic core endpoints return a core's config as it is stored, for every core type but OpenVPN.

An OpenVPN core's config loses `pki.server_key` on the way out (tests/api/test_openvpn_admin.py). Nothing
else may: an Xray, WireGuard or MTProto core is answered with exactly the stored JSON.
"""

import asyncio
import json

import pytest
from fastapi import status

from app.db.models import CoreConfig
from app.utils.crypto import generate_wireguard_keypair
from tests.api import TestSession, client
from tests.api.helpers import (
    auth_headers,
    create_core,
    create_mtproto_core,
    delete_core,
    unique_name,
)


def _stored_config(core_id: int) -> str:
    async def _read() -> str:
        from sqlalchemy import select

        async with TestSession() as session:
            row = (await session.execute(select(CoreConfig).where(CoreConfig.id == core_id))).scalar_one()
            return json.dumps(row.config)

    return asyncio.run(_read())


def _generic_responses(access_token: str, core: dict) -> dict[str, str]:
    """The config JSON of one core as each generic endpoint answers it."""
    headers = auth_headers(access_token)
    got = client.get(f"/api/core/{core['id']}", headers=headers)
    listed = client.get("/api/cores", headers=headers)
    modified = client.put(
        f"/api/core/{core['id']}?restart_nodes=false",
        headers=headers,
        json={
            "name": core["name"],
            "type": core["type"],
            "config": core["config"],
            "exclude_inbound_tags": core["exclude_inbound_tags"],
            "fallbacks_inbound_tags": core["fallbacks_inbound_tags"],
        },
    )
    assert got.status_code == status.HTTP_200_OK, got.text
    assert listed.status_code == status.HTTP_200_OK, listed.text
    assert modified.status_code == status.HTTP_200_OK, modified.text
    in_list = [item for item in listed.json()["cores"] if item["id"] == core["id"]]
    assert len(in_list) == 1
    return {
        "create": json.dumps(core["config"]),
        "get": json.dumps(got.json()["config"]),
        "list": json.dumps(in_list[0]["config"]),
        "modify": json.dumps(modified.json()["config"]),
    }


def _xray_config() -> dict:
    return {
        "inbounds": [{"tag": "proxy-A", "port": 10085, "protocol": "vmess", "settings": {"clients": []}}],
        "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        "routing": {"rules": []},
    }


def _wg_config() -> dict:
    return {
        "interface_name": unique_name("wg"),
        "private_key": generate_wireguard_keypair()[0],
        "listen_port": 51820,
        "address": ["10.0.0.1/8"],
    }


@pytest.mark.parametrize(
    "label, make",
    [
        ("xray", lambda token: create_core(token, name=unique_name("xray"), config=_xray_config())),
        ("wg", lambda token: create_core(token, name=unique_name("wg"), config=_wg_config(), type="wg", fallbacks=[])),
        ("mtproto", lambda token: create_mtproto_core(token)),
    ],
)
def test_other_core_types_are_answered_with_exactly_the_stored_config(access_token, label, make):
    core = make(access_token)
    try:
        responses = _generic_responses(access_token, core)
        stored = _stored_config(core["id"])
        for endpoint, answered in responses.items():
            assert json.loads(answered) == json.loads(stored), f"{label} {endpoint} changed the config"
    finally:
        delete_core(access_token, core["id"])


def test_a_key_named_server_key_outside_an_openvpn_pki_is_not_touched(access_token):
    """The rule is about an OpenVPN PKI's private key, not about the words "server_key"."""
    core = create_core(access_token, name=unique_name("xray"), config=_xray_config() | {"server_key": "not-a-key"})
    try:
        for endpoint, answered in _generic_responses(access_token, core).items():
            assert json.loads(answered)["server_key"] == "not-a-key", endpoint
    finally:
        delete_core(access_token, core["id"])
