"""One WireGuard host's own ``.conf`` by the host's id, and the ``wireguard`` block of ``/raw``: what a
custom subscription page reads to give every WireGuard server its own download button (mini-phase 20)."""

import io
import json
import zipfile

from fastapi import status

from app.subscription.config_cache import clear_sub_config_cache
from app.utils.crypto import generate_wireguard_keypair
from tests.api import client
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
from tests.api.test_sub_pages import _add_page, _page_of, gallery, served_user  # noqa: F401


def _wg_core(access_token: str) -> tuple[str, int]:
    """A WireGuard core; returns its inbound tag (the interface's name) and the core's id."""
    private_key, _ = generate_wireguard_keypair()
    core = create_core(
        access_token,
        name=unique_name("wireguard_core"),
        config={
            "interface_name": unique_name("wg"),
            "private_key": private_key,
            "listen_port": 51820,
            "address": ["10.0.0.1/8"],
            "peer_keepalive_seconds": 25,
        },
        type="wg",
        fallbacks=[],
    )
    return core["config"]["interface_name"], core["id"]


def _wg_host(access_token: str, tag: str, remark: str, address: list[str]) -> dict:
    response = client.post(
        "/api/host",
        headers=auth_headers(access_token),
        json={"remark": remark, "address": address, "port": 51820, "inbound_tag": tag, "priority": 1},
    )
    assert response.status_code == status.HTTP_201_CREATED, response.text
    return response.json()


def test_the_wireguard_host_route_serves_the_hosts_own_conf_and_no_other(access_token):
    clear_sub_config_cache()
    tag, core_id = _wg_core(access_token)
    first = _wg_host(access_token, tag, "Netherlands", ["198.51.100.1"])
    second = _wg_host(access_token, tag, "Germany", ["203.0.113.2"])
    group = create_group(access_token, inbound_tags=[tag])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        first_file = client.get(f"{user['subscription_url']}/wireguard/host/{first['id']}")
        second_file = client.get(f"{user['subscription_url']}/wireguard/host/{second['id']}")
        missing = client.get(f"{user['subscription_url']}/wireguard/host/999999")
        all_zip = client.get(f"{user['subscription_url']}/wireguard")
    finally:
        clear_sub_config_cache()
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        client.delete(f"/api/host/{first['id']}", headers=auth_headers(access_token))
        client.delete(f"/api/host/{second['id']}", headers=auth_headers(access_token))
        delete_core(access_token, core_id)

    assert first_file.status_code == status.HTTP_200_OK, first_file.text[:200]
    assert second_file.status_code == status.HTTP_200_OK
    assert missing.status_code == status.HTTP_404_NOT_FOUND
    assert first_file.headers["content-type"].startswith("text/plain")
    assert first_file.headers["content-disposition"].startswith("inline; filename=")
    assert "198.51.100.1:51820" in first_file.text
    assert "203.0.113.2" not in first_file.text
    assert "203.0.113.2:51820" in second_file.text
    # The very file the zip of all WireGuard hosts holds for that host.
    with zipfile.ZipFile(io.BytesIO(all_zip.content)) as archive:
        assert sorted(archive.read(name).decode() for name in archive.namelist()) == sorted(
            [first_file.text, second_file.text]
        )


def test_raw_carries_the_wireguard_hosts_with_their_own_links(access_token):
    clear_sub_config_cache()
    tag, core_id = _wg_core(access_token)
    first = _wg_host(access_token, tag, "Netherlands", ["198.51.100.1"])
    second = _wg_host(access_token, tag, "Germany", ["203.0.113.2"])
    group = create_group(access_token, inbound_tags=[tag])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        raw = client.get(f"{user['subscription_url']}/raw").json()["body"]
    finally:
        clear_sub_config_cache()
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        client.delete(f"/api/host/{first['id']}", headers=auth_headers(access_token))
        client.delete(f"/api/host/{second['id']}", headers=auth_headers(access_token))
        delete_core(access_token, core_id)

    hosts = raw["wireguard"]["hosts"]
    assert [h["id"] for h in hosts] == [first["id"], second["id"]]
    by_id = {h["id"]: h for h in hosts}
    assert by_id[first["id"]]["name"] == "Netherlands"
    assert by_id[first["id"]]["url"].endswith(f"/wireguard/host/{first['id']}")
    # No private key in /raw by default: the page links the file, it does not carry it.
    assert "content" not in by_id[first["id"]]


# --- the subscription page itself (the HTML a browser gets), not only /raw (mini-phase 21) ---


def test_the_html_subscription_page_carries_the_wireguard_hosts_too(access_token, gallery, served_user):  # noqa: F811
    """A custom page is rendered for the browser from the same data /raw gives. /raw lists the user's WireGuard
    hosts; the HTML page must hand a template the same list, or its WireGuard tab stays empty for every user."""
    operator, operator_headers, plain_user = served_user
    _add_page(gallery, "probe", "{% if wireguard %}WIREGUARD={{ wireguard | tojson | safe }}{% endif %}")
    assert "WIREGUARD=" not in _page_of(plain_user)

    clear_sub_config_cache()
    tag, core_id = _wg_core(access_token)
    first = _wg_host(access_token, tag, "Netherlands", ["198.51.100.1"])
    group = create_group(access_token, inbound_tags=[tag])
    wireguard_user = create_user(access_token, group_ids=[group["id"]])
    moved = client.put(
        f"/api/user/by-username/{wireguard_user['username']}/set_owner",
        params={"admin_username": operator["username"]},
        headers=auth_headers(access_token),
    )
    assert moved.status_code == status.HTTP_200_OK, moved.text
    try:
        chosen = client.put("/api/sub-pages/selection", headers=operator_headers, json={"key": "probe"})
        raw = client.get(f"{wireguard_user['subscription_url']}/raw").json()["body"]
        page = _page_of(wireguard_user)
    finally:
        clear_sub_config_cache()
        delete_user(access_token, wireguard_user["username"])
        delete_group(access_token, group["id"])
        client.delete(f"/api/host/{first['id']}", headers=auth_headers(access_token))
        delete_core(access_token, core_id)

    assert chosen.status_code == status.HTTP_200_OK, chosen.text[:200]
    listed = json.loads(page.split("WIREGUARD=", 1)[1])
    assert [host["id"] for host in listed["hosts"]] == [first["id"]]
    # Each request mints a fresh subscription token (random salt per second), so compare the route suffix
    # rather than the token — comparing the full URL flakes whenever the two requests cross a second boundary.
    assert listed["hosts"][0]["url"].endswith(f"/wireguard/host/{first['id']}")
    assert raw["wireguard"]["hosts"][0]["url"].endswith(f"/wireguard/host/{first['id']}")
