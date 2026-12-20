"""An OpenVPN host with several addresses or several endpoints, through the real subscription routes: what an
admin saves is what a user's VPN app imports. The bug the owner found on 2026-12-20: a host with several
addresses gave a .ovpn with only one of them, picked at random per request."""

import asyncio
import io
import re
import zipfile

import pytest
from fastapi import status

from app.subscription.config_cache import clear_sub_config_cache
from tests.api import client
from tests.api.helpers import (
    auth_headers,
    create_group,
    create_user,
    delete_core,
    delete_group,
    delete_user,
    unique_name,
)
from tests.api.test_subscription_openvpn import _create_openvpn_core_with_tcp

TAG = "ovpn-udp"
TCP_TAG = "ovpn-tcp"
PORT = 1194
TCP_PORT = 443
ADDRESS_A = "198.51.100.10"
ADDRESS_B = "203.0.113.20"
REMOTE = re.compile(rb"^remote (\S+) (\d+) (udp|tcp)$", re.MULTILINE)


@pytest.fixture
def core(access_token):
    clear_sub_config_cache()
    core = _create_openvpn_core_with_tcp(access_token)
    try:
        yield core
    finally:
        clear_sub_config_cache()
        delete_core(access_token, core["id"])


def _create_host(access_token, **fields) -> dict:
    response = client.post(
        "/api/host",
        headers=auth_headers(access_token),
        json={
            "remark": unique_name("ovpn_host"),
            "address": [ADDRESS_A],
            "port": PORT,
            "inbound_tag": TAG,
            "priority": 1,
            **fields,
        },
    )
    assert response.status_code == status.HTTP_201_CREATED, response.text
    return response.json()


def _user_with(access_token, *hosts) -> dict:
    host_ids = [host["id"] for host in hosts]
    group = create_group(access_token, inbound_tags=[TAG, TCP_TAG])
    user = create_user(access_token, group_ids=[group["id"]])
    user["_cleanup"] = (group["id"], host_ids)
    return user


def _cleanup(access_token, user) -> None:
    group_id, host_ids = user["_cleanup"]
    clear_sub_config_cache()
    delete_user(access_token, user["username"])
    delete_group(access_token, group_id)
    for host_id in host_ids:
        client.delete(f"/api/host/{host_id}", headers=auth_headers(access_token))


def _get(user, path: str = "openvpn", query: str = ""):
    response = client.get(f"{user['subscription_url']}/{path}{query}")
    assert response.status_code == status.HTTP_200_OK, (path, query, response.text[:200])
    return response.content


def _zip(body: bytes) -> dict[str, str]:
    with zipfile.ZipFile(io.BytesIO(body)) as archive:
        assert archive.testzip() is None
        return {name: archive.read(name).decode() for name in archive.namelist()}


# --- the bug: several addresses ---


def test_a_host_with_two_addresses_gives_both_remotes_on_every_request(access_token, core):
    """Before the fix each request picked one address at random; now both are there, in the same order, on
    every request, so the client can fail over between them."""
    host = _create_host(access_token, address=[ADDRESS_B, ADDRESS_A])
    user = _user_with(access_token, host)
    try:
        profiles = {_get(user) for _ in range(6)}

        assert len(profiles) == 1, "the file must not change from one request to the next"
        assert REMOTE.findall(next(iter(profiles))) == [
            (ADDRESS_A.encode(), b"1194", b"udp"),
            (ADDRESS_B.encode(), b"1194", b"udp"),
        ]
    finally:
        _cleanup(access_token, user)


def test_a_host_with_two_addresses_gives_both_in_the_zip_in_one_file(access_token, core):
    host = _create_host(access_token, address=[ADDRESS_B, ADDRESS_A])
    user = _user_with(access_token, host)
    try:
        files = _zip(_get(user, "openvpn/all"))

        assert len(files) == 1
        assert REMOTE.findall(next(iter(files.values())).encode()) == [
            (ADDRESS_A.encode(), b"1194", b"udp"),
            (ADDRESS_B.encode(), b"1194", b"udp"),
        ]
    finally:
        _cleanup(access_token, user)


def test_a_host_with_two_addresses_gives_both_in_the_cores_file_and_the_split_zip(access_token, core):
    host = _create_host(access_token, address=[ADDRESS_B, ADDRESS_A])
    user = _user_with(access_token, host)
    try:
        core_id = core["id"]
        assert REMOTE.findall(_get(user, query=f"?core={core_id}")) == [
            (ADDRESS_A.encode(), b"1194", b"udp"),
            (ADDRESS_B.encode(), b"1194", b"udp"),
        ]
        files = _zip(_get(user, query="?variant=split"))
        assert REMOTE.findall(files["openvpn-udp.ovpn"].encode()) == [
            (ADDRESS_A.encode(), b"1194", b"udp"),
            (ADDRESS_B.encode(), b"1194", b"udp"),
        ]
    finally:
        _cleanup(access_token, user)


def test_a_one_address_host_still_gives_exactly_one_remote(access_token, core):
    host = _create_host(access_token)
    user = _user_with(access_token, host)
    try:
        assert REMOTE.findall(_get(user)) == [(ADDRESS_A.encode(), b"1194", b"udp")]
    finally:
        _cleanup(access_token, user)


# --- endpoints ---


ENDPOINTS = [
    {"address": ADDRESS_A, "port": 1194, "protocol": "udp"},
    {"address": "vpn.example.net", "port": 443, "protocol": "tcp"},
    {"address": ADDRESS_B, "port": 53, "protocol": "udp"},
]


def test_a_host_saves_and_reads_back_its_endpoints(access_token, core):
    host = _create_host(access_token, openvpn_endpoints=ENDPOINTS)
    try:
        fetched = client.get(f"/api/host/{host['id']}", headers=auth_headers(access_token)).json()

        assert fetched["openvpn_endpoints"] == ENDPOINTS
    finally:
        client.delete(f"/api/host/{host['id']}", headers=auth_headers(access_token))


def test_the_default_route_holds_every_endpoint_of_the_host(access_token, core):
    host = _create_host(access_token, openvpn_endpoints=ENDPOINTS)
    user = _user_with(access_token, host)
    try:
        ovpn = _get(user)

        assert REMOTE.findall(ovpn) == [
            (ADDRESS_A.encode(), b"1194", b"udp"),
            (b"vpn.example.net", b"443", b"tcp"),
            (ADDRESS_B.encode(), b"53", b"udp"),
        ]
        assert ovpn.index(b"</tls-crypt>") < ovpn.index(b"<connection>") < ovpn.index(b"<auth-user-pass>")
    finally:
        _cleanup(access_token, user)


def test_the_tcp_route_holds_only_the_tcp_endpoints(access_token, core):
    host = _create_host(access_token, openvpn_endpoints=ENDPOINTS)
    user = _user_with(access_token, host)
    try:
        assert REMOTE.findall(_get(user, "openvpn-tcp")) == [(b"vpn.example.net", b"443", b"tcp")]
    finally:
        _cleanup(access_token, user)


def test_the_zip_holds_one_file_for_the_host_with_all_of_its_connections(access_token, core):
    host = _create_host(access_token, openvpn_endpoints=ENDPOINTS, remark="Netherlands")
    user = _user_with(access_token, host)
    try:
        files = _zip(_get(user, "openvpn/all"))

        assert [name for name in files if name.endswith(".ovpn")] == [f"{user['username']}-openvpn-netherlands.ovpn"]
        assert REMOTE.findall(next(iter(files.values())).encode()) == [
            (ADDRESS_A.encode(), b"1194", b"udp"),
            (b"vpn.example.net", b"443", b"tcp"),
            (ADDRESS_B.encode(), b"53", b"udp"),
        ]
    finally:
        _cleanup(access_token, user)


def test_two_hosts_give_two_zip_files_each_with_its_own_connections(access_token, core):
    netherlands = _create_host(access_token, openvpn_endpoints=ENDPOINTS[:1], remark="Netherlands")
    germany = _create_host(
        access_token,
        address=["192.0.2.9"],
        openvpn_endpoints=[{"address": ADDRESS_B, "port": 1194, "protocol": "udp"}],
        remark="Germany",
        priority=2,
    )
    user = _user_with(access_token, netherlands, germany)
    try:
        files = _zip(_get(user, "openvpn/all"))
        username = user["username"]

        assert sorted(name for name in files if name.endswith(".ovpn")) == sorted(
            [f"{username}-openvpn-germany.ovpn", f"{username}-openvpn-netherlands.ovpn"]
        )
        # each file holds that host's own way in first, then its endpoints
        assert REMOTE.findall(files[f"{username}-openvpn-germany.ovpn"].encode()) == [
            (b"192.0.2.9", b"1194", b"udp"),
            (ADDRESS_B.encode(), b"1194", b"udp"),
        ]
    finally:
        _cleanup(access_token, user)


def test_the_split_zip_puts_each_endpoint_in_the_file_of_its_transport(access_token, core):
    host = _create_host(access_token, openvpn_endpoints=ENDPOINTS)
    user = _user_with(access_token, host)
    try:
        files = _zip(_get(user, query="?variant=split"))

        assert REMOTE.findall(files["openvpn-udp.ovpn"].encode()) == [
            (ADDRESS_A.encode(), b"1194", b"udp"),
            (ADDRESS_B.encode(), b"53", b"udp"),
        ]
        assert REMOTE.findall(files["openvpn-tcp.ovpn"].encode()) == [(b"vpn.example.net", b"443", b"tcp")]
    finally:
        _cleanup(access_token, user)


def test_the_cores_file_holds_every_endpoint_of_its_hosts(access_token, core):
    first = _create_host(access_token, openvpn_endpoints=ENDPOINTS[:2], remark="First")
    second = _create_host(
        access_token,
        address=["192.0.2.9"],
        openvpn_endpoints=[{"address": ADDRESS_B, "port": 1194, "protocol": "udp"}],
        remark="Second",
        priority=2,
    )
    user = _user_with(access_token, first, second)
    try:
        # both hosts' own way in and endpoints, in host order (the first host's first endpoint is its own way in)
        assert REMOTE.findall(_get(user, query=f"?core={core['id']}")) == [
            (ADDRESS_A.encode(), b"1194", b"udp"),
            (b"vpn.example.net", b"443", b"tcp"),
            (b"192.0.2.9", b"1194", b"udp"),
            (ADDRESS_B.encode(), b"1194", b"udp"),
        ]
    finally:
        _cleanup(access_token, user)


def test_the_bare_link_gives_the_endpoints_to_a_vpn_app(access_token, core):
    host = _create_host(access_token, openvpn_endpoints=ENDPOINTS)
    user = _user_with(access_token, host)
    try:
        response = client.get(user["subscription_url"], headers={"User-Agent": "OpenVPN-Connect/3"})

        assert response.status_code == status.HTTP_200_OK
        assert REMOTE.findall(response.content) == [
            (ADDRESS_A.encode(), b"1194", b"udp"),
            (b"vpn.example.net", b"443", b"tcp"),
            (ADDRESS_B.encode(), b"53", b"udp"),
        ]
    finally:
        _cleanup(access_token, user)


def test_the_subscription_page_lists_every_endpoint_of_the_host(access_token, core):
    host = _create_host(access_token, openvpn_endpoints=ENDPOINTS)
    user = _user_with(access_token, host)
    try:
        html = client.get(
            user["subscription_url"],
            headers={"Accept": "text/html", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/147.0"},
        ).text

        for remote in (f"{ADDRESS_A}:1194", "vpn.example.net:443", f"{ADDRESS_B}:53"):
            assert remote in html, remote
    finally:
        _cleanup(access_token, user)


# --- validation at the boundary ---


@pytest.mark.parametrize(
    "endpoints",
    [
        [{"address": "a b", "port": 1194, "protocol": "udp"}],
        [{"address": "x\nscript-security 2", "port": 1194, "protocol": "udp"}],
        [{"address": ADDRESS_A, "port": 0, "protocol": "udp"}],
        [{"address": ADDRESS_A, "port": 65536, "protocol": "udp"}],
        [{"address": ADDRESS_A, "port": 1194, "protocol": "http"}],
        [{"address": "", "port": 1194, "protocol": "udp"}],
        [{"address": ADDRESS_A, "port": 1194, "protocol": "udp"}] * 33,
    ],
)
def test_an_endpoint_the_panel_cannot_write_is_refused_with_422(access_token, core, endpoints):
    response = client.post(
        "/api/host",
        headers=auth_headers(access_token),
        json={
            "remark": unique_name("bad"),
            "address": [ADDRESS_A],
            "port": PORT,
            "inbound_tag": TAG,
            "priority": 1,
            "openvpn_endpoints": endpoints,
        },
    )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY, response.text


def test_the_endpoints_of_a_non_openvpn_host_are_stored_but_read_back_only(access_token, core):
    """A host of another protocol keeps whatever it was given; the subscription data of such a host never
    carries it, so nothing OpenVPN can reach its config."""
    from tests.api.helpers import create_core

    xray = create_core(access_token, name=unique_name("xray"))
    xray_tag = xray["config"]["inbounds"][0]["tag"]
    host = _create_host(
        access_token, inbound_tag=xray_tag, address=["example.com"], port=443, openvpn_endpoints=ENDPOINTS
    )
    try:
        fetched = client.get(f"/api/host/{host['id']}", headers=auth_headers(access_token)).json()

        assert fetched["openvpn_endpoints"] == ENDPOINTS
        prepared = asyncio.run(_prepare(host))
        assert prepared.protocol != "openvpn"
        assert prepared.openvpn_endpoints is None
    finally:
        client.delete(f"/api/host/{host['id']}", headers=auth_headers(access_token))
        delete_core(access_token, xray["id"])


async def _prepare(host: dict):
    from app.core.hosts import _prepare_subscription_inbound_data
    from app.models.host import BaseHost

    return await _prepare_subscription_inbound_data(BaseHost.model_validate(host))
