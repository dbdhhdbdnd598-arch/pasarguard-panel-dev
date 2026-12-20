"""The subscription web page lists a user's OpenVPN access: a card with the hosts, a download and a copy-link
button per transport. Only for a user who has OpenVPN credentials; a user without them gets the page they
always got. The password never reaches the page, and the recommended applications stay the admin's own."""

import re

from fastapi import status

from tests.api import client
from tests.api.helpers import auth_headers, create_group, create_user, delete_group, delete_user, unique_name
from tests.api.test_user_openvpn import _stored_settings

BROWSER_HEADERS = {"Accept": "text/html", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/147.0"}
HOST = "vpn.example.net"


def _page(user: dict):
    return client.get(user["subscription_url"], headers=BROWSER_HEADERS)


def test_a_user_with_openvpn_gets_an_openvpn_card(openvpn_tcp_setup):
    user, _ = openvpn_tcp_setup

    page = _page(user)

    assert page.status_code == status.HTTP_200_OK
    assert page.text.count('id="openvpn"') == 1
    assert "OpenVPN" in page.text


def test_the_card_lists_each_transport_with_its_host_and_port(openvpn_tcp_setup):
    user, _ = openvpn_tcp_setup

    page = _page(user).text
    card = _card(page)

    assert re.findall(
        r'<span class="openvpn-badge">(\w+)</span>\s*<span class="openvpn-remotes">([^<]+)</span>', card
    ) == [
        ("UDP", f"{HOST}:1194"),
        ("TCP", f"{HOST}:443"),
    ]


def test_a_tcp_only_user_sees_only_the_tcp_line(tcp_only_setup):
    user, _ = tcp_only_setup

    card = _card(_page(user).text)

    assert re.findall(r'<span class="openvpn-badge">(\w+)</span>', card) == ["TCP"]
    assert f"{HOST}:443" in card


def _card(page: str) -> str:
    match = re.search(
        r'<div class="links-section openvpn-card" id="openvpn">.*?</div>\s*</div>\s*</div>', page, re.DOTALL
    )
    assert match, "the OpenVPN card is missing"
    return match.group(0)


def _links(card: str) -> list[str]:
    """The OpenVPN links on the card: each transport's download anchor and copy button."""
    return re.findall(r'(?:href|data-link)="([^"]*/openvpn(?:-tcp)?)"', card)


def test_the_download_and_copy_links_are_absolute_and_carry_the_token(openvpn_tcp_setup):
    user, _ = openvpn_tcp_setup
    token = user["subscription_url"].rsplit("/", 1)[-1]

    page = _page(user).text
    links = _links(_card(page))

    assert len(links) == 4
    assert all(link.startswith("http://testserver/sub/") for link in links), links
    assert all(token in link for link in links)
    assert {link.rsplit("/", 1)[-1] for link in links} == {"openvpn", "openvpn-tcp"}
    # One download anchor and one copy button per transport, each pointing at the same URL.
    for href in (f"http://testserver/sub/{token}/openvpn", f"http://testserver/sub/{token}/openvpn-tcp"):
        assert page.count(f'href="{href}"') == 1
        assert page.count(f'data-link="{href}"') == 1
    assert page.count('class="open-button openvpn-download"') == 2
    assert page.count(" download>") == 2


def test_the_copy_button_uses_the_pages_copy_script(openvpn_tcp_setup):
    user, _ = openvpn_tcp_setup

    page = _page(user).text

    assert page.count("function copyLink(") == 1
    assert 'onclick="copyLink(this.dataset.link, this)"' in page


def test_the_password_is_nowhere_on_the_page(openvpn_tcp_setup):
    user, _ = openvpn_tcp_setup
    password = _stored_settings(user["id"])["password"]

    page = _page(user)

    assert password not in page.text
    assert "<auth-user-pass>" not in page.text


def test_no_application_cards_are_added_for_openvpn(openvpn_tcp_setup, access_token):
    """The recommended applications are the admin's own setting and nothing else: the page adds no card for
    OpenVPN Connect, whether the user is bound by HWID or not."""
    user, _ = openvpn_tcp_setup
    page = _page(user).text
    assert "OpenVPN Connect" not in page
    assert "connect-docs" not in page

    client.put(f"/api/user/by-id/{user['id']}", headers=auth_headers(access_token), json={"hwid_limit": 0})
    page = _page(user).text
    assert 'id="openvpn"' in page
    assert "OpenVPN Connect" not in page and "connect-docs" not in page


def test_a_user_without_openvpn_gets_the_page_they_always_got(access_token):
    user = create_user(access_token)
    try:
        page = _page(user)

        assert page.status_code == status.HTTP_200_OK
        assert "openvpn" not in page.text.lower()
        assert "OpenVPN" not in page.text
        assert 'class="openvpn-card"' not in page.text
    finally:
        delete_user(access_token, user["username"])


def test_a_user_with_xray_only_gets_the_page_they_always_got(access_token):
    """An xray user of a panel that also has OpenVPN cores: nothing about OpenVPN on their page."""
    from tests.api.helpers import create_core, delete_core, get_inbounds

    core = create_core(access_token)
    tag = next(tag for tag in get_inbounds(access_token) if "VLESS" in tag.upper())
    host = client.post(
        "/api/host",
        headers=auth_headers(access_token),
        json={
            "remark": unique_name("page_xray_host"),
            "address": ["xray.example.net"],
            "port": 443,
            "inbound_tag": tag,
            "priority": 1,
        },
    ).json()
    group = create_group(access_token, inbound_tags=[tag])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        page = _page(user)

        assert page.status_code == status.HTTP_200_OK
        assert "xray.example.net" in page.text
        assert "openvpn" not in page.text.lower()
    finally:
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        client.delete(f"/api/host/{host['id']}", headers=auth_headers(access_token))
        delete_core(access_token, core["id"])


def test_the_share_links_of_a_mixed_user_still_carry_no_openvpn(openvpn_tcp_setup, access_token):
    """A user of xray and OpenVPN: the page's share links are the v2ray ones only, in their own section; the
    OpenVPN links live in their card, out of the reach of the Copy All button."""
    from tests.api.helpers import create_core, delete_core, get_inbounds

    user, group = openvpn_tcp_setup
    core = create_core(access_token)
    tag = next(tag for tag in get_inbounds(access_token) if "VLESS" in tag.upper())
    host = client.post(
        "/api/host",
        headers=auth_headers(access_token),
        json={
            "remark": unique_name("page_mixed_host"),
            "address": ["xray.example.net"],
            "port": 443,
            "inbound_tag": tag,
            "priority": 1,
        },
    ).json()
    added = client.put(
        f"/api/group/{group['id']}",
        headers=auth_headers(access_token),
        json={"name": group["name"], "inbound_tags": [*group["inbound_tags"], tag]},
    )
    assert added.status_code == status.HTTP_200_OK, added.text
    try:
        page = _page(user).text
        share_links = re.findall(r'class="link-input" value="([^"]+)"', page)

        assert share_links and "xray.example.net" in page
        assert all("openvpn" not in link.lower() for link in share_links)
        assert 'id="openvpn"' in page
    finally:
        client.delete(f"/api/host/{host['id']}", headers=auth_headers(access_token))
        delete_core(access_token, core["id"])


def test_a_user_bound_by_hwid_still_sees_the_openvpn_card(openvpn_tcp_setup):
    """The card is the user's own access, so the HWID rule that hides the recommended apps does not hide it."""
    user, _ = openvpn_tcp_setup

    page = _page(user).text

    assert 'id="openvpn"' in page
