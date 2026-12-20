"""The bare subscription link, /sub/<token> with no suffix, recognises OpenVPN Connect and OpenVPN 3 by their user
agent and serves them the one-file .ovpn; every other app keeps exactly what it got before."""

import asyncio
import re
from unittest.mock import AsyncMock

import pytest
from fastapi import status

from app.db.models import Settings
from app.models.settings import ConfigFormat
from app.settings import subscription_settings
from app.subscription.config_cache import clear_sub_config_cache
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
from tests.api.test_subscription_openvpn import _create_openvpn_core_with_tcp
from tests.api.test_user_openvpn import _stored_settings

HOST = "vpn.example.net"
PORT = 1194
TCP_PORT = 443
PROFILE_MEDIA_TYPE = "application/x-openvpn-profile"
OPENVPN_RULE = {"pattern": "(?i)openvpn", "target": "openvpn"}

# What OpenVPN 3 and OpenVPN Connect send, in the shapes they are known to use; matched case-insensitively.
OPENVPN_USER_AGENTS = (
    "OpenVPN Connect/3.10 (Android)",
    "OpenVPN/3.10",
    "openvpn-connect",
    "OpenVPN-Connect/3.4.2 (iOS 17.5; iPhone15,2)",
)

# Apps that must keep what they get today.
LINK_FORMATS = ("links", "links_base64", "clash", "clash_meta", "sing_box", "xray")


@pytest.fixture
def openvpn_tcp_setup(access_token, disable_cache):
    """A core with a udp and a tcp instance, one host each, and a user who may use both."""
    headers = auth_headers(access_token)
    clear_sub_config_cache()
    core = _create_openvpn_core_with_tcp(access_token)
    hosts = []
    for tag, port in (("ovpn-udp", PORT), ("ovpn-tcp", TCP_PORT)):
        response = client.post(
            "/api/host",
            headers=headers,
            json={
                "remark": unique_name(f"ovpn_host_{tag}"),
                "address": [HOST],
                "port": port,
                "inbound_tag": tag,
                "priority": 1,
            },
        )
        assert response.status_code == status.HTTP_201_CREATED, response.text
        hosts.append(response.json())
    group = create_group(access_token, inbound_tags=["ovpn-udp", "ovpn-tcp"])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        yield user, group
    finally:
        clear_sub_config_cache()
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        for host in hosts:
            client.delete(f"/api/host/{host['id']}", headers=headers)
        delete_core(access_token, core["id"])


@pytest.fixture
def tcp_only_setup(access_token, disable_cache):
    """A core with only a tcp instance, and a user who may use it."""
    headers = auth_headers(access_token)
    clear_sub_config_cache()
    core = create_core(
        access_token,
        name=unique_name("openvpn"),
        config={
            "instances": [{"tag": "ovpn-tcp", "protocol": "tcp", "port": TCP_PORT, "network": "10.9.0.0/24"}],
            "pki": "generate",
        },
        type="openvpn",
    )
    response = client.post(
        "/api/host",
        headers=headers,
        json={
            "remark": unique_name("ovpn_host_tcp"),
            "address": [HOST],
            "port": TCP_PORT,
            "inbound_tag": "ovpn-tcp",
            "priority": 1,
        },
    )
    assert response.status_code == status.HTTP_201_CREATED, response.text
    host = response.json()
    group = create_group(access_token, inbound_tags=["ovpn-tcp"])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        yield user, group
    finally:
        clear_sub_config_cache()
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        client.delete(f"/api/host/{host['id']}", headers=headers)
        delete_core(access_token, core["id"])


@pytest.fixture
def openvpn_rule(disable_cache, mock_settings):
    """The admin's rules as the loader serves them: the OpenVPN rule first. The settings getters cache in
    process, so they start and end cold."""
    mock_settings["subscription"]["rules"].insert(0, dict(OPENVPN_RULE))
    return mock_settings


def _bare(user: dict, user_agent: str, accept: str = "*/*"):
    return client.get(user["subscription_url"], headers={"User-Agent": user_agent, "Accept": accept})


def _line(pattern: str, text: str) -> None:
    assert re.search(pattern, text, re.MULTILINE), f"{pattern!r} not found in:\n{text[:400]}"


def _served_rules(monkeypatch, rules: list[dict]) -> list[tuple[str, ConfigFormat]]:
    """What the loader serves for a panel whose stored subscription settings hold exactly these rules."""
    empty = {"enable": False}
    stored = Settings(
        telegram=dict(empty),
        webhook={"enable": False, "webhooks": [], "days_left": [], "usage_percent": [], "timeout": 180, "recurrent": 3},
        notification_settings={"notify_telegram": False, "notify_discord": False, "max_retries": 3},
        notification_enable={},
        hwid={},
        general={},
        subscription={"rules": rules, "manual_sub_request": {"links": True}},
    )
    monkeypatch.setattr("app.settings.get_settings", AsyncMock(return_value=stored))
    subscription_settings.clear()
    try:
        served = asyncio.run(subscription_settings())
    finally:
        subscription_settings.clear()
    return [(rule.pattern, rule.target) for rule in served.rules]


# --- the default rule: every panel has it, the ones that already exist too ---


def test_a_panel_whose_settings_predate_openvpn_gets_the_rule_from_the_loader_first(monkeypatch):
    assert _served_rules(
        monkeypatch,
        [{"pattern": "^Clash", "target": "clash"}, {"pattern": "^.*", "target": "links_base64"}],
    ) == [
        ("(?i)openvpn", ConfigFormat.openvpn),
        ("^Clash", ConfigFormat.clash),
        ("^.*", ConfigFormat.links_base64),
    ]


def test_the_loader_does_not_add_the_rule_twice(monkeypatch):
    assert _served_rules(monkeypatch, [OPENVPN_RULE, {"pattern": "^.*", "target": "links_base64"}]) == [
        ("(?i)openvpn", ConfigFormat.openvpn),
        ("^.*", ConfigFormat.links_base64),
    ]


def test_the_loader_leaves_a_rule_the_admin_pointed_at_openvpn_in_place(monkeypatch):
    """The admin's own rule for OpenVPN Connect is theirs, wherever they put it; the default only fills a gap."""
    assert _served_rules(
        monkeypatch,
        [{"pattern": "^MyOwnClient", "target": "links"}, {"pattern": "^OpenVPN Connect/", "target": "openvpn"}],
    ) == [
        ("^MyOwnClient", ConfigFormat.links),
        ("^OpenVPN Connect/", ConfigFormat.openvpn),
    ]


def test_the_loader_leaves_an_admin_who_blocks_openvpn_connect_alone(monkeypatch):
    """Turning the app away is a deliberate edit: the default rule must not come back and undo it."""
    assert _served_rules(
        monkeypatch, [{"pattern": "(?i)openvpn", "target": "block"}, {"pattern": "^.*", "target": "links_base64"}]
    ) == [
        ("(?i)openvpn", ConfigFormat.block),
        ("^.*", ConfigFormat.links_base64),
    ]


def test_the_catch_all_rule_does_not_count_as_an_openvpn_rule(monkeypatch):
    """Every panel has a catch-all, which matches OpenVPN Connect like everything else: it must not keep the
    default rule out of a stored list that has no rule for the app."""
    assert _served_rules(monkeypatch, [{"pattern": "^.*", "target": "links_base64"}]) == [
        ("(?i)openvpn", ConfigFormat.openvpn),
        ("^.*", ConfigFormat.links_base64),
    ]


def test_a_rule_that_names_openvpn_in_its_pattern_is_the_admins(monkeypatch):
    """The admin routes OpenVPN Connect and v2ray together, to links: their rule is kept where they put it."""
    assert _served_rules(monkeypatch, [{"pattern": "^(?i)(openvpn|v2ray)", "target": "links"}]) == [
        ("^(?i)(openvpn|v2ray)", ConfigFormat.links),
    ]


def test_a_fresh_panel_seeds_the_rule_before_every_other_one():
    """The first database row carries the rule too, so a new panel never depends on the loader's merge."""
    import importlib.util
    from pathlib import Path

    path = Path("app/db/migrations/versions/9af04c077ede_init_settings.py")
    spec = importlib.util.spec_from_file_location("init_settings_migration", path)
    init = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(init)

    seeded = [rule["target"] for rule in init.subscription["rules"]]
    assert seeded[0] == "openvpn"
    assert seeded[-1] == "links_base64"


def test_sub_format_enable_defaults_openvpn_on():
    from app.models.settings import SubFormatEnable

    assert SubFormatEnable().openvpn is True
    assert SubFormatEnable.model_validate({"links": True}).openvpn is True


# --- the bare link, for OpenVPN Connect ---


@pytest.mark.parametrize("user_agent", OPENVPN_USER_AGENTS)
def test_openvpn_connect_gets_the_one_file_profile_from_the_bare_link(openvpn_rule, openvpn_tcp_setup, user_agent):
    user, _ = openvpn_tcp_setup

    response = _bare(user, user_agent)

    assert response.status_code == status.HTTP_200_OK, response.text[:200]
    assert response.headers["content-type"].startswith(PROFILE_MEDIA_TYPE)
    assert f"<auth-user-pass>\n{_stored_settings(user['id'])['username']}\n" in response.text
    _line(rf"^remote {re.escape(HOST)} {PORT} udp$", response.text)


def test_the_bare_link_serves_exactly_what_the_openvpn_path_serves(openvpn_rule, openvpn_tcp_setup):
    user, _ = openvpn_tcp_setup

    bare = _bare(user, "OpenVPN Connect/3.10 (Android)")
    suffixed = client.get(f"{user['subscription_url']}/openvpn")

    assert bare.status_code == suffixed.status_code == status.HTTP_200_OK
    assert bare.content == suffixed.content
    for header in ("content-type", "content-disposition"):
        assert bare.headers[header] == suffixed.headers[header]


def test_a_user_with_only_a_tcp_instance_gets_the_tcp_profile_from_the_bare_link(openvpn_rule, tcp_only_setup):
    user, _ = tcp_only_setup

    response = _bare(user, "OpenVPN Connect/3.10 (Android)")

    assert response.status_code == status.HTTP_200_OK, response.text[:200]
    assert response.headers["content-type"].startswith(PROFILE_MEDIA_TYPE)
    _line(rf"^remote {re.escape(HOST)} {TCP_PORT} tcp$", response.text)
    _line(r"^proto tcp$", response.text)


def test_with_both_transports_the_bare_link_prefers_udp(openvpn_rule, openvpn_tcp_setup):
    user, _ = openvpn_tcp_setup

    response = _bare(user, "OpenVPN/3.10")

    _line(r"^proto udp$", response.text)
    assert not [line for line in response.text.splitlines() if line.startswith("remote ") and line.endswith(" tcp")]


def test_a_user_without_openvpn_credentials_gets_404_from_the_bare_link(openvpn_rule, disable_cache, access_token):
    """The catch-all would hand OpenVPN Connect a v2ray subscription, which it would import as garbage."""
    user = create_user(access_token)
    try:
        response = _bare(user, "OpenVPN Connect/3.10 (Android)")

        assert response.status_code == status.HTTP_404_NOT_FOUND
        assert response.headers["content-type"].startswith("text/plain")
        assert response.text.strip()
        assert "vless" not in response.text and "<html" not in response.text.lower()
    finally:
        delete_user(access_token, user["username"])


def test_a_user_with_only_xray_inbounds_gets_404_from_the_bare_link(openvpn_rule, disable_cache, access_token):
    core = create_core(access_token)
    tag = next(tag for tag in get_inbounds(access_token) if "VLESS" in tag.upper())
    host = client.post(
        "/api/host",
        headers=auth_headers(access_token),
        json={
            "remark": unique_name("bare_xray_host"),
            "address": ["xray.example.net"],
            "port": 443,
            "inbound_tag": tag,
            "priority": 1,
        },
    ).json()
    group = create_group(access_token, inbound_tags=[tag])
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        response = _bare(user, "OpenVPN Connect/3.10 (Android)")

        assert response.status_code == status.HTTP_404_NOT_FOUND
        assert response.headers["content-type"].startswith("text/plain")
        assert response.text.strip()
    finally:
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        client.delete(f"/api/host/{host['id']}", headers=auth_headers(access_token))
        delete_core(access_token, core["id"])


def test_the_head_of_the_bare_link_announces_the_profile_for_openvpn_connect(openvpn_rule, openvpn_tcp_setup):
    user, _ = openvpn_tcp_setup

    response = client.head(user["subscription_url"], headers={"User-Agent": "OpenVPN Connect/3.10 (Android)"})

    assert response.status_code == status.HTTP_200_OK
    assert response.headers["content-type"].startswith(PROFILE_MEDIA_TYPE)


# --- every other app keeps exactly what it got ---


# Each agent, with the format it is served today, captured from the tree before this change: ClashMetaForAndroid
# matches the clash_meta rule and the rest fall through to the catch-all.
OTHER_AGENTS_AND_FORMATS = (
    ("Hiddify/2.0", "links_base64"),
    ("v2rayN/6", "links_base64"),
    ("ClashMetaForAndroid/2", "clash_meta"),
    ("sing-box 1.10", "links_base64"),
    ("Streisand/1.6", "links_base64"),
)


@pytest.mark.parametrize(("user_agent", "fmt"), OTHER_AGENTS_AND_FORMATS)
def test_other_apps_keep_the_subscription_they_get_today(openvpn_rule, openvpn_tcp_setup, user_agent, fmt):
    """Byte for byte what the same tree serves on the suffixed link: the OpenVPN rule changes nothing for them."""
    user, _ = openvpn_tcp_setup

    response = _bare(user, user_agent)
    pinned = client.get(f"{user['subscription_url']}/{fmt}")

    assert response.status_code == pinned.status_code == status.HTTP_200_OK
    assert response.headers["content-type"] == pinned.headers["content-type"]
    assert response.content == pinned.content
    assert "openvpn" not in response.text.lower()
    assert _stored_settings(user["id"])["password"] not in response.text


def test_a_browser_still_gets_the_subscription_page_with_the_openvpn_rule_in_place(openvpn_rule, openvpn_tcp_setup):
    user, _ = openvpn_tcp_setup

    response = _bare(user, "Mozilla/5.0 (X11; Linux x86_64) Chrome/147.0", accept="text/html")

    assert response.status_code == status.HTTP_200_OK
    assert response.headers["content-type"].startswith("text/html")


@pytest.mark.parametrize("fmt", LINK_FORMATS)
def test_no_link_format_ever_carries_openvpn(openvpn_rule, openvpn_tcp_setup, fmt):
    user, _ = openvpn_tcp_setup

    response = client.get(f"{user['subscription_url']}/{fmt}")

    assert response.status_code == status.HTTP_200_OK
    assert "openvpn" not in response.text.lower()
    assert _stored_settings(user["id"])["password"] not in response.text


def test_the_suffixed_openvpn_paths_are_unchanged(openvpn_rule, openvpn_tcp_setup):
    user, _ = openvpn_tcp_setup

    udp = client.get(f"{user['subscription_url']}/openvpn")
    tcp = client.get(f"{user['subscription_url']}/openvpn-tcp")
    split = client.get(f"{user['subscription_url']}/openvpn?variant=split")

    assert udp.status_code == tcp.status_code == split.status_code == status.HTTP_200_OK
    _line(rf"^remote {re.escape(HOST)} {PORT} udp$", udp.text)
    _line(rf"^remote {re.escape(HOST)} {TCP_PORT} tcp$", tcp.text)
    assert split.content[:2] == b"PK"


# --- the admin's rules still win ---


def test_an_admin_rule_that_matches_first_still_wins(openvpn_rule, openvpn_tcp_setup):
    """The admin puts their own rule before the OpenVPN one: it is honoured, the profile is not served."""
    openvpn_rule["subscription"]["rules"].insert(0, {"pattern": "^OpenVPN Connect/", "target": "links"})
    user, _ = openvpn_tcp_setup

    response = _bare(user, "OpenVPN Connect/3.10 (Android)")

    assert response.status_code == status.HTTP_200_OK
    assert response.headers["content-type"].startswith("text/plain")
    assert "openvpn" not in response.text.lower()


def test_the_openvpn_rule_turned_to_block_by_the_admin_refuses_the_app(openvpn_rule, openvpn_tcp_setup):
    openvpn_rule["subscription"]["rules"][0]["target"] = "block"
    user, _ = openvpn_tcp_setup

    response = _bare(user, "OpenVPN Connect/3.10 (Android)")

    assert response.status_code == status.HTTP_406_NOT_ACCEPTABLE


def test_without_the_rule_openvpn_connect_falls_through_to_the_catch_all(openvpn_tcp_setup):
    """The behaviour this change replaces: with no OpenVPN rule the app is served links_base64, which it cannot import."""
    user, _ = openvpn_tcp_setup

    response = _bare(user, "OpenVPN Connect/3.10 (Android)")

    assert response.headers["content-type"].startswith("text/plain")
    assert "openvpn" not in response.text.lower()
