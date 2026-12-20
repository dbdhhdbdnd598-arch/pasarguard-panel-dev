from unittest.mock import AsyncMock, MagicMock

import aiocache
import pytest
from aiorwlock import RWLock
from fastapi import status

from app.db.models import Settings
from app.subscription.config_cache import clear_sub_config_cache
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

from . import GetTestDB, TestSession, client


# Disable caching for all tests
def dummy_cached(*args, **kwargs):
    def wrapper(func):
        return func

    return wrapper


aiocache.cached = dummy_cached


@pytest.fixture(autouse=True)
def mock_db_session(monkeypatch: pytest.MonkeyPatch):
    db_session = MagicMock(spec=TestSession)
    monkeypatch.setattr("app.settings.GetDB", db_session)
    monkeypatch.setattr("app.subscription.client_templates.GetDB", GetTestDB)
    monkeypatch.setattr("app.subscription.sub_update_buffer.GetDB", GetTestDB)
    # get_secret_key is cached, so through the app engine it would leave a pooled
    # connection on a TestClient loop that is closed after the request.
    monkeypatch.setattr("app.utils.jwt.GetDB", GetTestDB)
    # The per-core profiles are named after the cores, which share.py reads from the database.
    monkeypatch.setattr("app.subscription.share.GetDB", GetTestDB)
    monkeypatch.setattr("app.utils.openvpn.GetDB", GetTestDB)
    return db_session


@pytest.fixture(autouse=True)
def mock_lock(monkeypatch: pytest.MonkeyPatch):
    _lock = MagicMock(spec=RWLock(fast=True))
    monkeypatch.setattr("app.node.node_manager._lock", _lock)


@pytest.fixture(autouse=True)
def mock_settings(monkeypatch: pytest.MonkeyPatch):
    settings = {
        "telegram": {"enable": False, "token": "", "webhook_url": "", "webhook_secret": None, "proxy_url": None},
        "webhook": {
            "enable": False,
            "webhooks": [],
            "days_left": [3],
            "usage_percent": [80],
            "timeout": 180,
            "recurrent": 3,
            "proxy_url": None,
        },
        "notification_settings": {
            "notify_telegram": False,
            "notify_discord": False,
            "telegram_api_token": "",
            "telegram_admin_id": None,
            "telegram_channel_id": 0,
            "telegram_topic_id": 0,
            "discord_webhook_url": "",
            "proxy_url": None,
            "max_retries": 3,
        },
        "notification_enable": {
            "admin": {
                "create": True,
                "modify": True,
                "delete": True,
                "reset_usage": True,
                "login": True,
            },
            "core": {
                "create": True,
                "modify": True,
                "delete": True,
            },
            "group": {
                "create": True,
                "modify": True,
                "delete": True,
            },
            "host": {
                "create": True,
                "modify": True,
                "delete": True,
                "modify_hosts": True,
            },
            "node": {
                "create": True,
                "modify": True,
                "delete": True,
                "connect": True,
                "error": True,
            },
            "user": {
                "create": True,
                "modify": True,
                "delete": True,
                "status_change": True,
                "reset_data_usage": True,
                "data_reset_by_next": True,
                "subscription_revoked": True,
            },
            "user_template": {
                "create": True,
                "modify": True,
                "delete": True,
            },
            "days_left": True,
            "percentage_reached": True,
        },
        "subscription": {
            "url_prefix": "",
            "update_interval": 12,
            "support_url": "https://t.me/",
            "profile_title": "Subscription",
            "host_status_filter": False,
            "randomize_order": False,
            "rules": [
                {
                    "pattern": "^([Cc]lash[\\-\\.]?[Vv]erge|[Cc]lash[\\-\\.]?[Mm]eta|[Ff][Ll][Cc]lash|[Mm]ihomo)",
                    "target": "clash_meta",
                },
                {"pattern": "^([Cc]lash|[Ss]tash)", "target": "clash"},
                {
                    "pattern": "^(SFA|SFI|SFM|SFT|[Kk]aring|[Hh]iddify[Nn]ext)|.*[Ss]ing[\\-b]?ox.*",
                    "target": "sing_box",
                },
                {"pattern": "^(SS|SSR|SSD|SSS|Outline|Shadowsocks|SSconf)", "target": "outline"},
                {"pattern": "^v2rayN", "target": "links_base64"},
                {"pattern": "^v2rayNG", "target": "links_base64"},
                {"pattern": "^[Ss]treisand", "target": "links_base64"},
                {"pattern": "^Happ", "target": "links_base64"},
                {"pattern": "^ktor\\-client", "target": "links_base64"},
                {"pattern": "^.*", "target": "links_base64"},
            ],
            "manual_sub_request": {
                "links": True,
                "links_base64": True,
                "xray": True,
                "wireguard": True,
                "sing_box": True,
                "clash": True,
                "clash_meta": True,
                "outline": True,
            },
            "applications": [
                {
                    "name": "Streisand",
                    "icon_url": "https://is1-ssl.mzstatic.com/image/thumb/Purple211/v4/1e/29/e0/1e29e04f-273b-9186-5f12-9bbe48c0fce2/AppIcon-0-0-1x_U007epad-0-0-0-1-0-85-220.png/460x0w.webp",
                    "import_url": "streisand://import/{url}",
                    "description": {
                        "en": "Flexible proxy client with rule-based setup, multiple protocols, and custom DNS. Supports VLESS(Reality), VMess, Trojan, Shadowsocks, Socks, SSH, Hysteria(V2), TUIC, Wireguard.",
                        "fa": "کلاینت پراکسی انعطاف‌پذیر با قوانین، پشتیبانی از پروتکل‌های متعدد و DNS سفارشی. پشتیبانی از VLESS(Reality)، VMess، Trojan، Shadowsocks، Socks، SSH، Hysteria(V2)، TUIC، WireGuard.",
                        "ru": "Гибкий прокси‑клиент с правилами, поддержкой множества протоколов и кастомным DNS. Поддерживаются VLESS(Reality), VMess, Trojan, Shadowsocks, Socks, SSH, Hysteria(V2), TUIC, Wireguard.",
                        "zh": "灵活的代理客户端，支持基于规则的配置、多种协议以及自定义 DNS。支持 VLESS(Reality)、VMess、Trojan、Shadowsocks、Socks、SSH、Hysteria(V2)、TUIC、Wireguard。",
                    },
                    "recommended": True,
                    "platform": "ios",
                    "download_links": [
                        {
                            "name": "Download",
                            "url": "https://apps.apple.com/us/app/streisand/id6450534064",
                            "language": "en",
                        },
                        {
                            "name": "دانلود",
                            "url": "https://apps.apple.com/us/app/streisand/id6450534064",
                            "language": "fa",
                        },
                        {
                            "name": "Скачать",
                            "url": "https://apps.apple.com/us/app/streisand/id6450534064",
                            "language": "ru",
                        },
                        {
                            "name": "下载",
                            "url": "https://apps.apple.com/us/app/streisand/id6450534064",
                            "language": "zh",
                        },
                    ],
                },
                {
                    "name": "SingBox",
                    "icon_url": "https://raw.githubusercontent.com/SagerNet/sing-box/refs/heads/dev-next/docs/assets/icon.svg",
                    "import_url": "sing-box://import-remote-profile?url={url}",
                    "description": {
                        "en": "A client that provides a platform for routing traffic securely.",
                        "fa": "Sing-box یک کلاینت برای مسیریابی امن ترافیک فراهم می‌کند.",
                        "ru": "Клиент, обеспечивающий безопасную маршрутизацию трафика.",
                        "zh": "提供安全流量路由的平台客户端。",
                    },
                    "recommended": False,
                    "platform": "ios",
                    "download_links": [
                        {
                            "name": "Download",
                            "url": "https://apps.apple.com/us/app/sing-box-vt/id6673731168",
                            "language": "en",
                        },
                        {
                            "name": "دانلود",
                            "url": "https://apps.apple.com/us/app/sing-box-vt/id6673731168",
                            "language": "fa",
                        },
                        {
                            "name": "Скачать",
                            "url": "https://apps.apple.com/us/app/sing-box-vt/id6673731168",
                            "language": "ru",
                        },
                        {
                            "name": "下载",
                            "url": "https://apps.apple.com/us/app/sing-box-vt/id6673731168",
                            "language": "zh",
                        },
                    ],
                },
                {
                    "name": "Shadowrocket",
                    "icon_url": "https://shadowlaunch.com/static/icon.png",
                    "import_url": "",
                    "description": {
                        "en": "A rule-based proxy utility client for iOS.",
                        "fa": "Shadowrocket یک ابزار پروکسی قانون‌محور برای iOS است.",
                        "ru": "Прокси‑клиент для iOS с маршрутизацией по правилам.",
                        "zh": "基于规则的 iOS 代理工具客户端。",
                    },
                    "recommended": False,
                    "platform": "ios",
                    "download_links": [
                        {
                            "name": "Download",
                            "url": "https://apps.apple.com/us/app/shadowrocket/id932747118",
                            "language": "en",
                        },
                        {
                            "name": "دانلود",
                            "url": "https://apps.apple.com/us/app/shadowrocket/id932747118",
                            "language": "fa",
                        },
                        {
                            "name": "Скачать",
                            "url": "https://apps.apple.com/us/app/shadowrocket/id932747118",
                            "language": "ru",
                        },
                        {
                            "name": "下载",
                            "url": "https://apps.apple.com/us/app/shadowrocket/id932747118",
                            "language": "zh",
                        },
                    ],
                },
                {
                    "name": "V2rayNG",
                    "icon_url": "https://raw.githubusercontent.com/2dust/v2rayNG/refs/heads/master/V2rayNG/app/src/main/ic_launcher-web.png",
                    "import_url": "v2rayng://install-config?url={url}",
                    "description": {
                        "en": "A V2Ray client for Android devices.",
                        "fa": "V2rayNG یک کلاینت V2Ray برای دستگاه‌های اندرویدی است.",
                        "ru": "Клиент V2Ray для устройств Android.",
                        "zh": "适用于 Android 设备的 V2Ray 客户端。",
                    },
                    "recommended": True,
                    "platform": "android",
                    "download_links": [
                        {
                            "name": "Download",
                            "url": "https://github.com/2dust/v2rayNG/releases/latest",
                            "language": "en",
                        },
                        {"name": "دانلود", "url": "https://github.com/2dust/v2rayNG/releases/latest", "language": "fa"},
                        {
                            "name": "Скачать",
                            "url": "https://github.com/2dust/v2rayNG/releases/latest",
                            "language": "ru",
                        },
                        {"name": "下载", "url": "https://github.com/2dust/v2rayNG/releases/latest", "language": "zh"},
                    ],
                },
                {
                    "name": "SingBox",
                    "icon_url": "https://raw.githubusercontent.com/SagerNet/sing-box/refs/heads/dev-next/docs/assets/icon.svg",
                    "import_url": "sing-box://import-remote-profile?url={url}",
                    "description": {
                        "en": "A client that provides a platform for routing traffic securely.",
                        "fa": "Sing-box یک کلاینت برای مسیریابی امن ترافیک فراهم می‌کند.",
                        "ru": "Клиент, обеспечивающий безопасную маршрутизацию трафика.",
                        "zh": "提供安全流量路由的平台客户端。",
                    },
                    "recommended": False,
                    "platform": "android",
                    "download_links": [
                        {
                            "name": "Download",
                            "url": "https://play.google.com/store/apps/details?id=io.nekohasekai.sfa&hl=en",
                            "language": "en",
                        },
                        {
                            "name": "دانلود",
                            "url": "https://play.google.com/store/apps/details?id=io.nekohasekai.sfa&hl=en",
                            "language": "fa",
                        },
                        {
                            "name": "Скачать",
                            "url": "https://play.google.com/store/apps/details?id=io.nekohasekai.sfa&hl=en",
                            "language": "ru",
                        },
                        {
                            "name": "下载",
                            "url": "https://play.google.com/store/apps/details?id=io.nekohasekai.sfa&hl=en",
                            "language": "zh",
                        },
                    ],
                },
                {
                    "name": "V2rayN",
                    "icon_url": "https://raw.githubusercontent.com/2dust/v2rayN/refs/heads/master/v2rayN/v2rayN.Desktop/v2rayN.png",
                    "import_url": "",
                    "description": {
                        "en": "A Windows V2Ray client with GUI support.",
                        "fa": "v2rayN یک کلاینت V2Ray برای ویندوز با پشتیبانی از رابط کاربری است.",
                        "ru": "V2Ray клиент для Windows с графическим интерфейсом.",
                        "zh": "带有图形界面的 Windows V2Ray 客户端。",
                    },
                    "recommended": True,
                    "platform": "windows",
                    "download_links": [
                        {
                            "name": "Download",
                            "url": "https://github.com/2dust/v2rayN/releases/latest",
                            "language": "en",
                        },
                        {"name": "دانلود", "url": "https://github.com/2dust/v2rayN/releases/latest", "language": "fa"},
                        {"name": "Скачать", "url": "https://github.com/2dust/v2rayN/releases/latest", "language": "ru"},
                        {"name": "下载", "url": "https://github.com/2dust/v2rayN/releases/latest", "language": "zh"},
                    ],
                },
                {
                    "name": "FlClash",
                    "icon_url": "https://raw.githubusercontent.com/chen08209/FlClash/refs/heads/main/assets/images/icon.png",
                    "import_url": "",
                    "description": {
                        "en": "A cross-platform GUI client for clash core.",
                        "fa": "Flclash یک کلاینت GUI چندسکویی برای clash core است.",
                        "ru": "Кроссплатформенный GUI-клиент для clash core.",
                        "zh": "跨平台 clash core 图形界面客户端。",
                    },
                    "recommended": False,
                    "platform": "windows",
                    "download_links": [
                        {
                            "name": "Download",
                            "url": "https://github.com/chen08209/FlClash/releases/latest",
                            "language": "en",
                        },
                        {
                            "name": "دانلود",
                            "url": "https://github.com/chen08209/FlClash/releases/latest",
                            "language": "fa",
                        },
                        {
                            "name": "Скачать",
                            "url": "https://github.com/chen08209/FlClash/releases/latest",
                            "language": "ru",
                        },
                        {
                            "name": "下载",
                            "url": "https://github.com/chen08209/FlClash/releases/latest",
                            "language": "zh",
                        },
                    ],
                },
                {
                    "name": "FlClash",
                    "icon_url": "https://raw.githubusercontent.com/chen08209/FlClash/refs/heads/main/assets/images/icon.png",
                    "import_url": "",
                    "description": {
                        "en": "A cross-platform GUI client for clash core.",
                        "fa": "Flclash یک کلاینت GUI چندسکویی برای clash core است.",
                        "ru": "Кроссплатформенный GUI-клиент для clash core.",
                        "zh": "跨平台 clash core 图形界面客户端。",
                    },
                    "recommended": True,
                    "platform": "linux",
                    "download_links": [
                        {
                            "name": "Download",
                            "url": "https://github.com/chen08209/FlClash/releases/latest",
                            "language": "en",
                        },
                        {
                            "name": "دانلود",
                            "url": "https://github.com/chen08209/FlClash/releases/latest",
                            "language": "fa",
                        },
                        {
                            "name": "Скачать",
                            "url": "https://github.com/chen08209/FlClash/releases/latest",
                            "language": "ru",
                        },
                        {
                            "name": "下载",
                            "url": "https://github.com/chen08209/FlClash/releases/latest",
                            "language": "zh",
                        },
                    ],
                },
                {
                    "name": "SingBox",
                    "icon_url": "https://raw.githubusercontent.com/SagerNet/sing-box/refs/heads/dev-next/docs/assets/icon.svg",
                    "import_url": "sing-box://import-remote-profile?url={url}",
                    "description": {
                        "en": "A client that provides a platform for routing traffic securely.",
                        "fa": "Sing-box یک کلاینت برای مسیریابی امن ترافیک فراهم می‌کند.",
                        "ru": "Клиент, обеспечивающий безопасную маршрутизацию трафика.",
                        "zh": "提供安全流量路由的平台客户端。",
                    },
                    "recommended": False,
                    "platform": "linux",
                    "download_links": [
                        {
                            "name": "Download",
                            "url": "https://github.com/SagerNet/sing-box/releases/latest",
                            "language": "en",
                        },
                        {
                            "name": "دانلود",
                            "url": "https://github.com/SagerNet/sing-box/releases/latest",
                            "language": "fa",
                        },
                        {
                            "name": "Скачать",
                            "url": "https://github.com/SagerNet/sing-box/releases/latest",
                            "language": "ru",
                        },
                        {
                            "name": "下载",
                            "url": "https://github.com/SagerNet/sing-box/releases/latest",
                            "language": "zh",
                        },
                    ],
                },
            ],
        },
        "hwid": {
            "enabled": True,
            "forced": False,
            "fallback_limit": 3,
            "min_limit": 1,
            "max_limit": 0,
        },
        "general": {"default_method": "chacha20-ietf-poly1305"},
    }
    db_settings = Settings(**settings)

    settings_mock = AsyncMock()
    settings_mock.return_value = db_settings

    monkeypatch.setattr("app.settings.get_settings", settings_mock)
    return settings


@pytest.fixture
def access_token() -> str:
    response = client.post(
        url="/api/admin/token",
        data={"username": "testadmin", "password": "testadmin", "grant_type": "password"},
    )
    return response.json()["access_token"]


@pytest.fixture
def disable_cache():
    # Settings getters cache in-process; start and end the test with them cold.
    from app import settings as app_settings

    getters = [
        app_settings.telegram_settings,
        app_settings.webhook_settings,
        app_settings.notification_settings,
        app_settings.notification_enable,
        app_settings.subscription_settings,
        app_settings.hwid_settings,
        app_settings.general_settings,
        app_settings.cleanup_settings,
    ]
    for getter in getters:
        getter.clear()
    yield
    for getter in getters:
        getter.clear()


# --- OpenVPN: a user with OpenVPN access, for the subscription tests ---


@pytest.fixture
def openvpn_tcp_setup(access_token, disable_cache):
    """A core with a udp and a tcp instance, one host each, and a user who may use both."""
    headers = auth_headers(access_token)
    clear_sub_config_cache()
    core = _openvpn_core_with_tcp(access_token)
    hosts = []
    for tag, port in (("ovpn-udp", 1194), ("ovpn-tcp", 443)):
        response = client.post(
            "/api/host",
            headers=headers,
            json={
                "remark": unique_name(f"ovpn_host_{tag}"),
                "address": ["vpn.example.net"],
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
    """A core with only a tcp OpenVPN instance, and a user who may use it."""
    headers = auth_headers(access_token)
    clear_sub_config_cache()
    core = create_core(
        access_token,
        name=unique_name("openvpn"),
        config={
            "instances": [{"tag": "ovpn-tcp", "protocol": "tcp", "port": 443, "network": "10.9.0.0/24"}],
            "pki": "generate",
        },
        type="openvpn",
    )
    response = client.post(
        "/api/host",
        headers=headers,
        json={
            "remark": unique_name("ovpn_host_tcp"),
            "address": ["vpn.example.net"],
            "port": 443,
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


def _openvpn_core_with_tcp(access_token: str) -> dict:
    return create_core(
        access_token,
        name=unique_name("openvpn"),
        config={
            "instances": [
                {"tag": "ovpn-udp", "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"},
                {"tag": "ovpn-tcp", "protocol": "tcp", "port": 443, "network": "10.9.0.0/24"},
            ],
            "pki": "generate",
        },
        type="openvpn",
    )


# --- OpenVPN: two cores a user can both reach, for the per-core tests ---


def _openvpn_core(access_token: str, name: str, instances: list[dict]) -> dict:
    return create_core(access_token, name=name, config={"instances": instances, "pki": "generate"}, type="openvpn")


def _openvpn_host(access_token: str, tag: str, port: int, address: str) -> dict:
    response = client.post(
        "/api/host/",
        headers=auth_headers(access_token),
        json={
            "remark": unique_name(f"host_{tag}"),
            "address": [address],
            "port": port,
            "inbound_tag": tag,
            "priority": 1,
        },
    )
    assert response.status_code == status.HTTP_201_CREATED, response.text
    return response.json()


@pytest.fixture
def two_cores(access_token):
    """Core A (one udp and one tcp instance, one PKI) and Core B (one udp instance, its own PKI); the user reaches
    all three hosts."""
    clear_sub_config_cache()
    # Inbound tags are the panel's keys across cores (a shared tag resolves to one core), so each is unique here.
    tags = {name: unique_name(f"ovpn-{name}") for name in ("udp-a", "tcp-a", "udp-b")}
    core_a = _openvpn_core(
        access_token,
        "Core A",
        [
            {"tag": tags["udp-a"], "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"},
            {"tag": tags["tcp-a"], "protocol": "tcp", "port": 443, "network": "10.8.1.0/24"},
        ],
    )
    core_b = _openvpn_core(
        access_token, "Core B", [{"tag": tags["udp-b"], "protocol": "udp", "port": 1195, "network": "10.9.0.0/24"}]
    )
    hosts = [
        _openvpn_host(access_token, tags["udp-a"], 1194, "198.51.100.7"),
        _openvpn_host(access_token, tags["tcp-a"], 443, "198.51.100.8"),
        _openvpn_host(access_token, tags["udp-b"], 1195, "203.0.113.9"),
    ]
    group = create_group(access_token, inbound_tags=list(tags.values()))
    user = create_user(access_token, group_ids=[group["id"]])
    try:
        yield {"user": user, "group": group, "core_a": core_a, "core_b": core_b, "tags": tags}
    finally:
        clear_sub_config_cache()
        delete_user(access_token, user["username"])
        delete_group(access_token, group["id"])
        for host in hosts:
            client.delete(f"/api/host/{host['id']}", headers=auth_headers(access_token))
        delete_core(access_token, core_a["id"])
        delete_core(access_token, core_b["id"])
