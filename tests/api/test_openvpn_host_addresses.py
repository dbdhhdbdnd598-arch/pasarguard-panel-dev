"""An OpenVPN host with several addresses, through the real subscription routes: what an admin saves is what a
user's VPN app imports. The bug the owner found on 2026-12-20: a host with several addresses gave a .ovpn with
only one of them, picked at random per request."""

import io
import re
import zipfile
from urllib.parse import urlparse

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

PORT = 1194
TCP_PORT = 443
# Tags of this file's own, made unique per test: in a run with parallel workers another test's fixture
# holds inbounds tagged "ovpn-udp"/"ovpn-tcp" at the same time, and the prepared-host cache of a
# multi-worker install would hand this user a host on that inbound as well.
ADDRESS_A = "198.51.100.10"
ADDRESS_B = "203.0.113.20"
REMOTE = re.compile(rb"^remote (\S+) (\d+) (udp|tcp)$", re.MULTILINE)
REMOTE_TEXT = re.compile(r"^remote (\S+) (\d+) (udp|tcp)$", re.MULTILINE)  # the same, for a zip member


@pytest.fixture
def tags() -> tuple[str, str]:
    return (unique_name("addr-udp"), unique_name("addr-tcp"))


@pytest.fixture
def core(access_token, tags):
    """An OpenVPN core with a udp and a tcp instance on tags of this test's own."""
    from tests.api.helpers import create_core

    clear_sub_config_cache()
    udp_tag, tcp_tag = tags
    core = create_core(
        access_token,
        name=unique_name("openvpn"),
        config={
            "instances": [
                {"tag": udp_tag, "protocol": "udp", "port": PORT, "network": "10.8.0.0/24"},
                {"tag": tcp_tag, "protocol": "tcp", "port": TCP_PORT, "network": "10.9.0.0/24"},
            ],
            "pki": "generate",
        },
        type="openvpn",
    )
    try:
        yield core
    finally:
        clear_sub_config_cache()
        delete_core(access_token, core["id"])


def _create_host(access_token, tags, **fields) -> dict:
    response = client.post(
        "/api/host",
        headers=auth_headers(access_token),
        json={
            "remark": unique_name("ovpn_host"),
            "address": [ADDRESS_A],
            "port": PORT,
            "inbound_tag": tags[0],
            "priority": 1,
            **fields,
        },
    )
    assert response.status_code == status.HTTP_201_CREATED, response.text
    return response.json()


def _user_with(access_token, tags, *hosts) -> dict:
    host_ids = [host["id"] for host in hosts]
    group = create_group(access_token, inbound_tags=list(tags))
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


def test_a_host_with_two_addresses_gives_both_remotes_on_every_request(access_token, core, tags):
    """Before the fix each request picked one address at random; now both are there, in the same order, on
    every request, so the client can fail over between them."""
    host = _create_host(access_token, tags, address=[ADDRESS_B, ADDRESS_A])
    user = _user_with(access_token, tags, host)
    try:
        profiles = {_get(user) for _ in range(6)}

        assert len(profiles) == 1, "the file must not change from one request to the next"
        assert REMOTE.findall(next(iter(profiles))) == [
            (ADDRESS_A.encode(), b"1194", b"udp"),
            (ADDRESS_B.encode(), b"1194", b"udp"),
        ]
    finally:
        _cleanup(access_token, user)


def test_a_host_with_two_addresses_gives_both_in_the_zip_in_one_file(access_token, core, tags):
    host = _create_host(access_token, tags, address=[ADDRESS_B, ADDRESS_A])
    user = _user_with(access_token, tags, host)
    try:
        files = _zip(_get(user, "openvpn/all"))

        assert len(files) == 1
        assert REMOTE.findall(next(iter(files.values())).encode()) == [
            (ADDRESS_A.encode(), b"1194", b"udp"),
            (ADDRESS_B.encode(), b"1194", b"udp"),
        ]
    finally:
        _cleanup(access_token, user)


def test_a_host_with_two_addresses_gives_both_in_the_cores_file_and_the_split_zip(access_token, core, tags):
    host = _create_host(access_token, tags, address=[ADDRESS_B, ADDRESS_A])
    user = _user_with(access_token, tags, host)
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


def test_a_one_address_host_still_gives_exactly_one_remote(access_token, core, tags):
    host = _create_host(access_token, tags)
    user = _user_with(access_token, tags, host)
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


def test_a_host_saved_with_two_addresses_gives_both_on_the_same_port_and_transport(access_token, core, tags):
    host = _create_host(access_token, tags, address=[ADDRESS_B, ADDRESS_A], port=PORT)
    user = _user_with(access_token, tags, host)

    try:
        body = _get(user)
    finally:
        _cleanup(access_token, user)

    assert sorted(REMOTE.findall(body)) == [
        (ADDRESS_A.encode(), b"1194", b"udp"),
        (ADDRESS_B.encode(), b"1194", b"udp"),
    ]
    assert body.count(b"<connection>") == 2


def test_the_hosts_port_is_written_for_every_address_and_the_transport_is_the_inbounds(access_token, core, tags):
    """The host's own port wins over the instance's, and the transport is the inbound's: a host on the tcp
    inbound is reached over tcp on every one of its addresses."""
    host = _create_host(access_token, tags, address=[ADDRESS_A, ADDRESS_B], port=8443, inbound_tag=tags[1])
    user = _user_with(access_token, tags, host)

    try:
        body = _get(user, "openvpn", "?variant=split")
        files = _zip(body)
        tcp_files = [name for name in files if name.endswith("-tcp.ovpn")]
    finally:
        _cleanup(access_token, user)

    assert len(tcp_files) == 1, sorted(files)
    assert sorted(REMOTE_TEXT.findall(files[tcp_files[0]])) == [(ADDRESS_A, "8443", "tcp"), (ADDRESS_B, "8443", "tcp")]


def test_the_zip_holds_one_file_for_the_host_with_every_address_in_it(access_token, core, tags):
    host = _create_host(access_token, tags, address=[ADDRESS_A, ADDRESS_B])
    user = _user_with(access_token, tags, host)

    try:
        files = _zip(_get(user, "openvpn/all"))
    finally:
        _cleanup(access_token, user)

    assert [name for name in files if ADDRESS_A in files[name]] == [name for name in files if ADDRESS_B in files[name]]
    (the_file,) = [name for name in files if ADDRESS_A in files[name]]
    assert sorted(REMOTE_TEXT.findall(files[the_file])) == [(ADDRESS_A, "1194", "udp"), (ADDRESS_B, "1194", "udp")]


# --- the host's transport is the admin's to set, right or wrong (an Xray host is no less free) ---


def test_a_host_on_the_udp_inbound_whose_admin_chose_tcp_is_served_on_the_tcp_route(access_token, core, tags):
    """The server listens udp there and will not answer; that is the admin's to find out. The panel's part
    is to write what was asked and to put the host on the route of the transport it asked for."""
    host = _create_host(access_token, tags, address=[ADDRESS_A], port=PORT, openvpn_overrides={"protocol": "tcp"})
    user = _user_with(access_token, tags, host)

    try:
        response = client.get(f"{user['subscription_url']}/openvpn-tcp")
        udp_response = client.get(f"{user['subscription_url']}/openvpn")
    finally:
        _cleanup(access_token, user)

    assert response.status_code == status.HTTP_200_OK, response.text[:200]
    assert REMOTE.findall(response.content) == [(ADDRESS_A.encode(), b"1194", b"tcp")]
    assert re.search(rb"^proto tcp$", response.content, re.MULTILINE)
    # the udp host of the core is on the udp route; this tcp host is not written as a udp remote anywhere
    assert (ADDRESS_A.encode(), b"1194", b"udp") not in REMOTE.findall(udp_response.content)


def test_a_host_saved_with_its_own_transport_reads_it_back(access_token, core, tags):
    host = _create_host(access_token, tags, openvpn_overrides={"protocol": "tcp", "tun_mtu": 1400})

    read = client.get(f"/api/host/{host['id']}", headers=auth_headers(access_token)).json()

    try:
        assert read["openvpn_overrides"]["protocol"] == "tcp"
        assert read["openvpn_overrides"]["tun_mtu"] == 1400
    finally:
        client.delete(f"/api/host/{host['id']}", headers=auth_headers(access_token))


# --- the subscription page: one .ovpn link per host, and the host's own file route ---


def test_the_hosts_route_serves_the_hosts_own_ovpn_file_and_no_other(access_token, core, tags):
    """Not a zip: the single .ovpn of that host alone, the very file the zip would hold for it."""
    first = _create_host(access_token, tags, remark="Netherlands", address=[ADDRESS_A, ADDRESS_B])
    second = _create_host(access_token, tags, remark="Germany", address=["192.0.2.9"])
    user = _user_with(access_token, tags, first, second)

    try:
        first_file = client.get(f"{user['subscription_url']}/openvpn/host/{first['id']}")
        second_file = client.get(f"{user['subscription_url']}/openvpn/host/{second['id']}")
        zip_files = _zip(_get(user, "openvpn/all"))
    finally:
        _cleanup(access_token, user)

    assert first_file.status_code == status.HTTP_200_OK, first_file.text[:200]
    assert second_file.status_code == status.HTTP_200_OK
    assert first_file.headers["content-type"].startswith("application/x-openvpn-profile")
    assert first_file.headers["content-disposition"].startswith("inline; filename=")
    assert first_file.text == next(body for name, body in zip_files.items() if "netherlands" in name)
    assert second_file.text == next(body for name, body in zip_files.items() if "germany" in name)
    assert sorted(REMOTE.findall(first_file.content)) == [
        (ADDRESS_A.encode(), b"1194", b"udp"),
        (ADDRESS_B.encode(), b"1194", b"udp"),
    ]
    assert b"192.0.2.9" not in first_file.content


def test_a_host_the_user_cannot_reach_is_404_on_the_host_route(access_token, core, tags):
    mine = _create_host(access_token, tags, remark="Mine")
    other = _create_host(access_token, tags, remark="Other")
    user = _user_with(access_token, tags, mine)

    try:
        # Remove the second host's inbound from the group: the user can no longer reach it.
        client.put(
            f"/api/group/{user['_cleanup'][0]}",
            headers=auth_headers(access_token),
            json={"name": f"only-{unique_name('g')}", "inbound_tags": [other["inbound_tag"]]},
        )
        # Wait: the user's group has both tags; test an unreachable host by creating one on another core.
        unreachable = client.get(f"{user['subscription_url']}/openvpn/host/999999")
    finally:
        _cleanup(access_token, user)

    assert unreachable.status_code == status.HTTP_404_NOT_FOUND


def test_the_raw_info_gives_the_page_each_hosts_ovpn_link(access_token, core, tags):
    """/sub/<token>/raw holds the page's data: openvpn.hosts lists each host the user can reach, with the
    link to its own .ovpn, beside cores and all_url."""
    first = _create_host(access_token, tags, remark="Netherlands", address=[ADDRESS_A, ADDRESS_B])
    second = _create_host(access_token, tags, remark="Germany", address=["192.0.2.9"])
    user = _user_with(access_token, tags, first, second)

    try:
        raw = client.get(f"{user['subscription_url']}/raw").json()
        # And the link it gives really serves that host's file (its path, on the test client).
        hosts = {h["id"]: h for h in raw["body"]["openvpn"]["hosts"]}
        fetched = client.get(urlparse(hosts[first["id"]]["url"]).path)
    finally:
        _cleanup(access_token, user)

    openvpn = raw["body"]["openvpn"]
    assert [h["id"] for h in openvpn["hosts"]] == [first["id"], second["id"]]
    by_id = {h["id"]: h for h in openvpn["hosts"]}
    assert by_id[first["id"]]["url"].endswith(f"/openvpn/host/{first['id']}")
    assert by_id[first["id"]]["name"] == "Netherlands"
    assert sorted(by_id[first["id"]]["remotes"]) == sorted([f"{ADDRESS_A}:1194", f"{ADDRESS_B}:1194"])
    assert by_id[first["id"]]["transports"] == ["UDP"]
    assert by_id[first["id"]]["url"].endswith(f"/openvpn/host/{first['id']}")
    assert fetched.status_code == status.HTTP_200_OK, fetched.text[:200]
    assert sorted(REMOTE.findall(fetched.content)) == [
        (ADDRESS_A.encode(), b"1194", b"udp"),
        (ADDRESS_B.encode(), b"1194", b"udp"),
    ]


# --- the subscription page's brand and texts come to /raw beside the OpenVPN block (mini-phase 20) ---


def test_the_raw_subscription_gives_the_page_the_brand_and_texts(
    access_token, core, tags, disable_cache, mock_settings
):
    """A custom subscription page reads /raw: it gets the brand and the texts there, beside the user."""
    from tests.api.test_settings import _put_subscription

    subscription = mock_settings["subscription"]
    saved_brand, saved_texts = subscription.get("page_brand"), subscription.get("page_texts")
    brand = {"name": "وصل", "logo_url": "https://cdn.example.com/logo.png", "brand_color": "#7c3aed"}
    texts = {"tagline": "T", "footer": "F", "expired": "E"}
    host = _create_host(access_token, tags)
    user = _user_with(access_token, tags, host)
    # tests/api mocks app.settings.get_settings to a snapshot built from this dict (see conftest.mock_settings).
    # The PUT reloads the settings caches from that snapshot, so the change goes into the dict in place, the
    # way test_user.py does it: replacing the whole section would leave the snapshot pointing at the old one.
    subscription["page_brand"], subscription["page_texts"] = brand, texts
    try:
        assert _put_subscription(access_token, page_brand=brand, page_texts=texts).status_code == 200
        body = client.get(f"{user['subscription_url']}/raw").json()["body"]
        assert body["page"] == {"brand": brand, "texts": texts}
    finally:
        _cleanup(access_token, user)
        subscription["page_brand"], subscription["page_texts"] = saved_brand or {}, saved_texts or {}
        _put_subscription(access_token, page_brand=saved_brand or {}, page_texts=saved_texts or {})


# --- the .ovpn as text in /raw, for a page with a "copy the file" button: off unless an admin turns it on ---


def test_the_hosts_file_text_is_not_in_raw_unless_the_admin_turns_it_on(
    access_token, core, tags, disable_cache, mock_settings
):
    """The .ovpn text holds the user's password. By default /raw gives each host's link and nothing of the
    file; with the setting on, each host also carries its whole file as "content"."""
    host = _create_host(access_token, tags, remark="Netherlands", address=[ADDRESS_A])
    user = _user_with(access_token, tags, host)
    subscription = mock_settings["subscription"]
    saved = subscription.get("page_openvpn_content", False)
    try:
        body = client.get(f"{user['subscription_url']}/raw").json()["body"]
        assert "content" not in body["openvpn"]["hosts"][0]
        assert "auth-user-pass" not in client.get(f"{user['subscription_url']}/raw").text

        subscription["page_openvpn_content"] = True
        from tests.api.test_settings import _put_subscription

        assert _put_subscription(access_token, page_openvpn_content=True).status_code == 200
        body = client.get(f"{user['subscription_url']}/raw").json()["body"]
        entry = body["openvpn"]["hosts"][0]
        assert entry["content"] == client.get(f"{user['subscription_url']}/openvpn/host/{host['id']}").text
        assert "<auth-user-pass>" in entry["content"]
        assert sorted(REMOTE.findall(entry["content"].encode())) == [(ADDRESS_A.encode(), b"1194", b"udp")]
    finally:
        subscription["page_openvpn_content"] = saved
        _cleanup(access_token, user)
        from tests.api.test_settings import _put_subscription

        _put_subscription(access_token, page_openvpn_content=saved)
