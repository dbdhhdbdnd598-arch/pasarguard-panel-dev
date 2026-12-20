"""Deleting a core: an OpenVPN core takes its inbound and hosts with it; other cores keep the upstream behaviour.

An OpenVPN core owns its inbound by instance tag and nothing else links the two, so before this the rows were
left behind with no core to serve them and no API to remove them. For xray, WireGuard and MTProto cores the
inbounds and hosts are shared across cores and must stay, which the second test pins.
"""

import asyncio

import pytest
from fastapi import status
from sqlalchemy import select

from app.db.models import ProxyHost, ProxyInbound, User, inbounds_groups_association, users_groups_association
from tests.api import TestSession, client
from tests.api.helpers import (
    auth_headers,
    create_core,
    create_group,
    create_user,
    delete_core,
    delete_group,
    unique_name,
)
from tests.api.test_user_openvpn import TAG, _create_openvpn_core

HOST = "vpn.example.net"


def _rows(model, *where):
    async def _read():
        async with TestSession() as session:
            return (await session.execute(select(model).where(*where))).scalars().all()

    return asyncio.run(_read())


def _linked_inbound_tags(group_id: int) -> set[str]:
    async def _read():
        async with TestSession() as session:
            rows = await session.execute(
                select(ProxyInbound.tag)
                .join(inbounds_groups_association, inbounds_groups_association.c.inbound_id == ProxyInbound.id)
                .where(inbounds_groups_association.c.group_id == group_id)
            )
            return {tag for (tag,) in rows.all()}

    return asyncio.run(_read())


def _user_group_ids(user_id: int) -> set[int]:
    async def _read():
        async with TestSession() as session:
            rows = await session.execute(
                select(users_groups_association.c.groups_id).where(users_groups_association.c.user_id == user_id)
            )
            return {group_id for (group_id,) in rows.all()}

    return asyncio.run(_read())


@pytest.fixture
def openvpn_with_host_and_group(access_token):
    core = _create_openvpn_core(access_token)
    response = client.post(
        "/api/host",
        headers=auth_headers(access_token),
        json={"remark": unique_name("ovpn_host"), "address": [HOST], "port": 1194, "inbound_tag": TAG, "priority": 1},
    )
    assert response.status_code == status.HTTP_201_CREATED, response.text
    host = response.json()
    group = create_group(access_token, inbound_tags=[TAG])
    return core, host, group


def _cleanup(access_token, group):
    delete_group(access_token, group["id"])


def test_deleting_an_openvpn_core_removes_its_inbound_hosts_and_the_group_link(
    access_token, openvpn_with_host_and_group
):
    core, host, group = openvpn_with_host_and_group
    other_group = create_group(access_token, inbound_tags=[TAG])
    user = create_user(access_token, group_ids=[group["id"], other_group["id"]])
    try:
        assert _rows(ProxyInbound, ProxyInbound.tag == TAG)  # the inbound exists while the core does

        response = client.delete(f"/api/core/{core['id']}", headers=auth_headers(access_token))

        assert response.status_code == status.HTTP_204_NO_CONTENT, response.text
        assert _rows(ProxyInbound, ProxyInbound.tag == TAG) == []
        assert _rows(ProxyHost, ProxyHost.id == host["id"]) == []
        # The groups survive and keep the user; only the link to the inbound that is gone is removed.
        assert _linked_inbound_tags(group["id"]) == set()
        assert _linked_inbound_tags(other_group["id"]) == set()
        assert _user_group_ids(user["id"]) == {group["id"], other_group["id"]}
        assert _rows(User, User.id == user["id"])
    finally:
        _cleanup(access_token, group)
        delete_group(access_token, other_group["id"])


def test_a_tag_another_core_also_declares_is_kept_when_the_openvpn_core_goes(access_token):
    """Hosts select inbounds by tag across all cores, so a tag two cores share belongs to both."""
    shared = "shared-in"
    xray = create_core(
        access_token,
        name=unique_name("xray"),
        config={
            "log": {"loglevel": "warning"},
            "inbounds": [
                {"tag": shared, "listen": "127.0.0.1", "port": 0, "protocol": "vless", "settings": {"clients": []}}
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        },
    )
    openvpn = _create_openvpn_core(access_token, tag=shared)
    group = create_group(access_token, inbound_tags=[shared])
    try:
        response = client.delete(f"/api/core/{openvpn['id']}", headers=auth_headers(access_token))

        assert response.status_code == status.HTTP_204_NO_CONTENT, response.text
        assert _rows(ProxyInbound, ProxyInbound.tag == shared)  # still served by the xray core
        assert _linked_inbound_tags(group["id"]) == {shared}
    finally:
        delete_group(access_token, group["id"])
        delete_core(access_token, xray["id"])


def test_deleting_an_xray_core_leaves_its_inbounds_and_hosts_behind(access_token):
    """The upstream behaviour, pinned: the foreign key is ON DELETE SET NULL and other code relies on it."""
    tag = unique_name("xray_in")
    xray = create_core(
        access_token,
        name=unique_name("xray"),
        config={
            "log": {"loglevel": "warning"},
            "inbounds": [
                {
                    "tag": tag,
                    "listen": "127.0.0.1",
                    "port": 0,
                    "protocol": "vless",
                    "settings": {"decryption": "none", "clients": []},
                }
            ],
            "outbounds": [{"tag": "direct", "protocol": "freedom", "settings": {}}],
        },
    )
    response = client.post(
        "/api/host",
        headers=auth_headers(access_token),
        json={
            "remark": unique_name("xray_host"),
            "address": ["example.com"],
            "port": 443,
            "inbound_tag": tag,
            "priority": 1,
        },
    )
    assert response.status_code == status.HTTP_201_CREATED, response.text
    host = response.json()
    group = create_group(access_token, inbound_tags=[tag])

    response = client.delete(f"/api/core/{xray['id']}", headers=auth_headers(access_token))

    assert response.status_code == status.HTTP_204_NO_CONTENT, response.text
    assert _rows(ProxyInbound, ProxyInbound.tag == tag)  # the inbound is orphaned, not deleted
    assert _rows(ProxyHost, ProxyHost.id == host["id"])  # and so is its host
    assert _linked_inbound_tags(group["id"]) == {tag}
    delete_group(access_token, group["id"])


def test_bulk_deleting_an_openvpn_core_removes_its_inbound_and_hosts_too(access_token, openvpn_with_host_and_group):
    """The dashboard's "delete selected" takes the same path as the single delete."""
    core, host, group = openvpn_with_host_and_group

    response = client.post("/api/cores/bulk/delete", headers=auth_headers(access_token), json={"ids": [core["id"]]})

    assert response.status_code == status.HTTP_200_OK, response.text
    assert _rows(ProxyInbound, ProxyInbound.tag == TAG) == []
    assert _rows(ProxyHost, ProxyHost.id == host["id"]) == []
    assert _linked_inbound_tags(group["id"]) == set()
    _cleanup(access_token, group)
