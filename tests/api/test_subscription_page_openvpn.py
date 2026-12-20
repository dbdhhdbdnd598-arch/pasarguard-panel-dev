"""The subscription web page lists a user's OpenVPN access: one row per core they can reach, with the core's name,
its hosts, and Download, Copy link and QR buttons, plus a row to download every core in one zip. Only for a user who
has OpenVPN credentials; a user without them gets the page they always got. The password never reaches the page."""

import base64
import re

from fastapi import status

from tests.api import client
from tests.api.helpers import (
    auth_headers,
    create_core,
    create_group,
    create_user,
    delete_core,
    delete_group,
    delete_user,
    get_inbounds,
    unique_name,
)
from tests.api.test_user_openvpn import _stored_settings

BROWSER_HEADERS = {"Accept": "text/html", "User-Agent": "Mozilla/5.0 (X11; Linux x86_64) Chrome/147.0"}
HOST = "vpn.example.net"


def _page(user: dict):
    return client.get(user["subscription_url"], headers=BROWSER_HEADERS)


def _card(page: str) -> str:
    match = re.search(r'<div class="links-section openvpn-card" id="openvpn">.*?</div>\s*</div>', page, re.DOTALL)
    assert match, "the OpenVPN card is missing"
    return match.group(0)


def _rows(card: str) -> list[str]:
    """The card's rows in order: one per core, then the Download all (.zip) row."""
    return re.findall(r'<div class="link-item openvpn-core[^"]*">.*?</div>', card, re.DOTALL)


def _user_of(token: str) -> str:
    """The user a v3 subscription token is issued to. The token also carries the second it was minted, so two
    tokens of one user differ as strings; what makes them the user's is the id in the payload."""
    payload = token.split(".")[0]
    return base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)).decode()


def _assert_opens_for_user(html: str, user: dict, *suffixes: str | re.Pattern):
    """Every OpenVPN link in `html` is absolute and issued to `user`, and the distinct link paths are exactly
    `suffixes`. A row repeats one link on its Download, Copy and QR buttons, so a path may occur more than once."""
    links = re.findall(r'http://testserver/sub/([A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)(/openvpn[^\s"]*)', html)
    assert links, "no OpenVPN link on the page"
    for token, _ in links:
        version, user_id, _ = _user_of(token).split(",")
        assert (version, int(user_id)) == ("v3", user["id"]), f"link token is for {_user_of(token)!r}"
    paths = {path for _, path in links}
    for suffix in suffixes:
        matched = [p for p in paths if (suffix.fullmatch(p) if isinstance(suffix, re.Pattern) else p == suffix)]
        assert len(matched) == 1, f"{suffix!r} matched {len(matched)} of {sorted(paths)}"
        paths.remove(matched[0])
    assert not paths, f"unexpected OpenVPN links {sorted(paths)}"


ANY_CORE = re.compile(r"/openvpn\?core=\d+")


def test_a_user_with_openvpn_gets_an_openvpn_card(two_cores):
    user = two_cores["user"]

    page = _page(user)

    assert page.status_code == status.HTTP_200_OK
    assert page.text.count('id="openvpn"') == 1


def test_the_card_lists_each_core_with_its_name_hosts_and_buttons(two_cores):
    user, core_a, core_b = two_cores["user"], two_cores["core_a"], two_cores["core_b"]

    card = _card(_page(user).text)
    rows = _rows(card)

    # Two core rows plus the Download all (.zip) row.
    assert len(rows) == 3, rows
    core_rows = rows[:2]
    for row, name, host in zip(core_rows, ("Core A", "Core B"), ("198.51.100.7:1194", "203.0.113.9:1195")):
        assert name in row
        assert host in row
    # Core A holds both of its instances in its one file.
    assert "198.51.100.8:443" in core_rows[0]
    # Each core's row links to that core's file, and the card also links the zip; all for this user, all absolute.
    _assert_opens_for_user(core_rows[0], user, f"/openvpn?core={core_a['id']}")
    _assert_opens_for_user(core_rows[1], user, f"/openvpn?core={core_b['id']}")
    _assert_opens_for_user(card, user, f"/openvpn?core={core_a['id']}", f"/openvpn?core={core_b['id']}", "/openvpn/all")


def test_a_single_core_user_sees_one_core_row_and_the_all_row(openvpn_tcp_setup):
    """A user with one core gets one card and its core row (plus the zip row), with both of the core's hosts."""
    user, _ = openvpn_tcp_setup

    card = _card(_page(user).text)
    rows = _rows(card)

    assert len(rows) == 2, rows
    assert f"{HOST}:1194" in rows[0] and f"{HOST}:443" in rows[0]
    _assert_opens_for_user(rows[0], user, ANY_CORE)
    _assert_opens_for_user(rows[1], user, "/openvpn/all")


def test_a_tcp_only_user_sees_only_the_tcp_host(tcp_only_setup):
    user, _ = tcp_only_setup

    card = _card(_page(user).text)

    assert f"{HOST}:443" in card and f"{HOST}:1194" not in card


def test_every_row_has_download_copy_and_qr_reusing_the_pages_own_script(two_cores):
    user = two_cores["user"]
    page = _page(user).text
    card = _card(page)

    # Reuses the page's one copyLink and the page's one qr-button handler, with no second implementation.
    assert page.count("function copyLink(") == 1
    assert page.count('const qrButtons = document.querySelectorAll(".qr-button");') == 1
    assert card.count('onclick="copyLink(this.dataset.link, this)"') == 3
    assert card.count('class="qr-button"') == 3
    # Each row has its download anchor with the download attribute: two .ovpn, one .zip.
    assert card.count(" download>") == 3
    assert card.count("Download .ovpn") == 2
    assert card.count("Download all (.zip)") == 1


def test_the_all_rows_copy_link_is_the_one_openvpn_link_the_dashboard_copies(two_cores):
    """The dashboard's one OpenVPN item copies <sub>/openvpn/all, absolute. The page's Download-all row must hand
    out the very same URL, so a user gets the same zip whichever of the two they use."""
    user = two_cores["user"]
    card = _card(_page(user).text)

    all_row = card[card.index("openvpn-all") :]
    # The row's download anchor and its copy and QR buttons carry one absolute link, issued to this user, and the
    # copy button is named as the dashboard names its one OpenVPN item, so a user meets one name in both places.
    _assert_opens_for_user(all_row, user, "/openvpn/all")
    assert re.search(r'href="http://testserver/sub/[^"]+/openvpn/all" download', all_row)
    assert "Copy OpenVPN link" in all_row
    # And it is the zip's link, not a core's file: no ?core= in the row.
    assert "?core=" not in all_row


def test_the_password_is_nowhere_on_the_page(two_cores):
    user = two_cores["user"]
    password = _stored_settings(user["id"])["password"]

    page = _page(user)

    assert password not in page.text
    assert "<auth-user-pass>" not in page.text


def test_no_application_cards_are_added_for_openvpn(two_cores, access_token):
    """The recommended applications are the admin's own setting and nothing else."""
    user = two_cores["user"]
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
        assert 'id="openvpn"' not in page.text
    finally:
        delete_user(access_token, user["username"])


def test_a_user_with_xray_only_gets_the_page_they_always_got(access_token):
    """An xray user of a panel that also has OpenVPN cores: nothing about OpenVPN on their page."""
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


def test_the_share_links_of_a_mixed_user_still_carry_no_openvpn(two_cores, access_token):
    """A user of xray and OpenVPN: the page's share links are the v2ray ones only; OpenVPN lives in its card."""
    user, group = two_cores["user"], two_cores["group"]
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
