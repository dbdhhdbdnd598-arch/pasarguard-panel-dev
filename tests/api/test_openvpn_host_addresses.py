"""An OpenVPN host with several addresses, through the real subscription routes: what an admin saves is what a
user's VPN app imports. The bug the owner found on 2026-12-20: a host with several addresses gave a .ovpn with
only one of them, picked at random per request."""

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
REMOTE_TEXT = re.compile(r"^remote (\S+) (\d+) (udp|tcp)$", re.MULTILINE)  # the same, for a zip member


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


# --- the model of this release: one host is one inbound, one port and one transport; several addresses ---


def test_a_host_saved_with_two_addresses_gives_both_on_the_same_port_and_transport(access_token, core):
    host = _create_host(access_token, address=[ADDRESS_B, ADDRESS_A], port=PORT)
    user = _user_with(access_token, host)

    try:
        body = _get(user)
    finally:
        _cleanup(access_token, user)

    assert sorted(REMOTE.findall(body)) == [
        (ADDRESS_A.encode(), b"1194", b"udp"),
        (ADDRESS_B.encode(), b"1194", b"udp"),
    ]
    assert body.count(b"<connection>") == 2


def test_the_hosts_port_is_written_for_every_address_and_the_transport_is_the_inbounds(access_token, core):
    """The host's own port wins over the instance's, and the transport is the inbound's: a host on the tcp
    inbound is reached over tcp on every one of its addresses."""
    host = _create_host(access_token, address=[ADDRESS_A, ADDRESS_B], port=8443, inbound_tag=TCP_TAG)
    user = _user_with(access_token, host)

    try:
        body = _get(user, "openvpn", "?variant=split")
        files = _zip(body)
        tcp_files = [name for name in files if name.endswith("-tcp.ovpn")]
    finally:
        _cleanup(access_token, user)

    assert len(tcp_files) == 1, sorted(files)
    assert sorted(REMOTE_TEXT.findall(files[tcp_files[0]])) == [(ADDRESS_A, "8443", "tcp"), (ADDRESS_B, "8443", "tcp")]


def test_the_zip_holds_one_file_for_the_host_with_every_address_in_it(access_token, core):
    host = _create_host(access_token, address=[ADDRESS_A, ADDRESS_B])
    user = _user_with(access_token, host)

    try:
        files = _zip(_get(user, "openvpn/all"))
    finally:
        _cleanup(access_token, user)

    assert [name for name in files if ADDRESS_A in files[name]] == [name for name in files if ADDRESS_B in files[name]]
    (the_file,) = [name for name in files if ADDRESS_A in files[name]]
    assert sorted(REMOTE_TEXT.findall(files[the_file])) == [(ADDRESS_A, "1194", "udp"), (ADDRESS_B, "1194", "udp")]
