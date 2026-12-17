from __future__ import annotations

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock
from urllib.parse import unquote

import pytest

from app.core.hosts import HostManager, _prepare_subscription_inbound_data
from app.db.models import ProxyHostSecurity, UserStatus
from app.models.admin import AdminRoleData
from app.models.admin_role import RoleFeatures, RolePermissions
from app.models.subscription import SubscriptionInboundData, TCPTransportConfig, TLSConfig
from app.operation.subscription import SubscriptionOperation
from app.subscription import config_cache
from app.subscription.share import TELEGRAM_PAGE_LINKS_FORMAT, _build_subscription_config, process_inbounds_and_tags


def _make_host(
    host_id: int,
    remark: str,
    *,
    inbound_tag: str = "in1",
    protocol: str = "vless",
    address: str | None = None,
    priority: int = 0,
) -> SubscriptionInboundData:
    return SubscriptionInboundData(
        id=host_id,
        remark=remark,
        inbound_tag=inbound_tag,
        protocol=protocol,
        address=[address or f"{host_id}.example"],
        port=[443],
        network="tcp",
        tls_config=TLSConfig(),
        transport_config=TCPTransportConfig(),
        priority=priority,
    )


def _user_with(
    user_id: int,
    *,
    preferences=None,
    inbounds: list[str] | None = None,
    proxy_settings: dict | None = None,
):
    return SimpleNamespace(
        id=user_id,
        status=UserStatus.active,
        inbounds=inbounds if inbounds is not None else ["in1"],
        proxy_settings=SimpleNamespace(
            dict=lambda: (
                dict(proxy_settings)
                if proxy_settings is not None
                else {"vless": {"id": "11111111-1111-1111-1111-111111111111"}}
            )
        ),
        admin=SimpleNamespace(host_preferences=preferences),
    )


@pytest.fixture(autouse=True)
def _clear_sub_cache():
    config_cache.clear_sub_config_cache()
    yield
    config_cache.clear_sub_config_cache()


class _CaptureConfig:
    def __init__(self):
        self.items: list[tuple[str, int | None]] = []

    def add(self, **kwargs):
        self.items.append((kwargs["remark"], kwargs["inbound"].id))

    def render(self):
        return "rendered"


def test_sub_config_cache_key_includes_operator_host_preferences():
    user = _user_with(7, preferences={"hosts": {"1": {"remark": "My host", "priority": 0}}})
    other_admin_user = _user_with(8, preferences={"hosts": {"1": {"remark": "Other host", "priority": 0}}})
    first_key = config_cache.make_sub_config_key(user, "links", False, False)
    other_key = config_cache.make_sub_config_key(other_admin_user, "links", False, False)
    user.admin.host_preferences["hosts"]["1"]["remark"] = "Updated name"
    second_key = config_cache.make_sub_config_key(user, "links", False, False)
    user.admin.host_preferences["hosts"]["1"]["enabled"] = False
    third_key = config_cache.make_sub_config_key(user, "links", False, False)

    assert len({first_key, other_key, second_key, third_key}) == 4


@pytest.mark.asyncio
async def test_process_inbounds_uses_operator_host_names_and_order(monkeypatch: pytest.MonkeyPatch):
    hosts = [
        _make_host(1, "Shared A", priority=0),
        _make_host(2, "Shared B", priority=1),
    ]
    monkeypatch.setattr(
        "app.subscription.share.host_manager.get_hosts", AsyncMock(return_value={1: hosts[0], 2: hosts[1]})
    )
    monkeypatch.setattr("app.subscription.share.filter_hosts", AsyncMock(side_effect=lambda values, _status: values))
    monkeypatch.setattr("app.subscription.share.process_host", AsyncMock(side_effect=lambda host, *_args: (host, {})))

    config = _CaptureConfig()
    user = _user_with(
        15,
        preferences={
            "hosts": {
                "1": {"remark": "Private A", "priority": 1},
                "2": {"remark": None, "priority": 0, "enabled": False},
            }
        },
    )

    result = await process_inbounds_and_tags(user, {}, config, {}, randomize_order=True)

    assert result == "rendered"
    assert config.items == [("Private A", 1)]


@pytest.mark.asyncio
async def test_renaming_hosts_keeps_the_random_order(monkeypatch: pytest.MonkeyPatch):
    """Only a chosen order replaces the owner's random order; renaming or hiding keeps it."""
    hosts = [_make_host(host_id, f"Shared {host_id}", priority=host_id) for host_id in (1, 2, 3)]
    monkeypatch.setattr(
        "app.subscription.share.host_manager.get_hosts", AsyncMock(return_value={h.id: h for h in hosts})
    )
    monkeypatch.setattr("app.subscription.share.filter_hosts", AsyncMock(side_effect=lambda values, _status: values))
    monkeypatch.setattr("app.subscription.share.process_host", AsyncMock(side_effect=lambda host, *_args: (host, {})))
    shuffled: list[list[int | None]] = []

    def fake_shuffle(items):
        shuffled.append([item.id for item in items])
        items.reverse()

    monkeypatch.setattr("app.subscription.share.random.shuffle", fake_shuffle)

    renamed = _CaptureConfig()
    await process_inbounds_and_tags(
        _user_with(
            16,
            preferences={
                "hosts": {"1": {"remark": "Mine", "priority": None, "enabled": True}, "3": {"enabled": False}}
            },
        ),
        {},
        renamed,
        {},
        randomize_order=True,
    )
    assert shuffled == [[1, 2]]
    assert renamed.items == [("Shared 2", 2), ("Mine", 1)]

    ordered = _CaptureConfig()
    await process_inbounds_and_tags(
        _user_with(17, preferences={"hosts": {"1": {"priority": 2}, "2": {"priority": 1}, "3": {"priority": 0}}}),
        {},
        ordered,
        {},
        randomize_order=True,
    )
    assert shuffled == [[1, 2]]
    assert ordered.items == [("Shared 3", 3), ("Shared 2", 2), ("Shared 1", 1)]


@pytest.mark.asyncio
async def test_prepare_subscription_inbound_data_preserves_host_id_for_all_protocols(monkeypatch: pytest.MonkeyPatch):
    def _base_host(host_id: int, remark: str, *, inbound_tag: str = "tag"):
        return SimpleNamespace(
            id=host_id,
            remark=remark,
            inbound_tag=inbound_tag,
            address=["a.example.com"],
            port=None,
            sni=None,
            host=None,
            path=None,
            security=ProxyHostSecurity.inbound_default,
            alpn=[],
            fingerprint=SimpleNamespace(value="none"),
            allowinsecure=False,
            pinned_peer_cert_sha256=None,
            verify_peer_cert_by_name=None,
            ech=None,
            cipher_suites=None,
            http_headers=None,
            transport_settings=None,
            mux_settings=None,
            wireguard_overrides=None,
            vless_route=None,
            random_user_agent=False,
            use_sni_as_host=False,
            fragment_settings=None,
            final_mask_settings=None,
            priority=1,
            status=None,
            subscription_templates=None,
        )

    configs = {
        "wg": {
            "protocol": "wireguard",
            "network": "tcp",
            "listen_port": 51820,
            "public_key": "pk",
            "pre_shared_key": "",
        },
        "mt": {"protocol": "mtproto", "network": "tcp", "listen_port": 443, "modes": {"secure": True}, "native": True},
        "vl": {"protocol": "vless", "network": "tcp", "tls": "none", "port": 443},
    }
    monkeypatch.setattr(
        "app.core.hosts.core_manager.get_inbound_by_tag",
        AsyncMock(side_effect=lambda tag: configs[tag]),
    )

    for tag, host_id in (("wg", 11), ("mt", 22), ("vl", 33)):
        prepared = await _prepare_subscription_inbound_data(_base_host(host_id, f"host-{tag}", inbound_tag=tag))
        assert prepared.id == host_id


@pytest.mark.asyncio
async def test_host_manager_load_state_backfills_missing_id_from_legacy_cache():
    legacy_host = _make_host(42, "Legacy")
    dumped = legacy_host.model_dump()
    dumped.pop("id", None)

    class _FakeKV:
        def __init__(self, payload: bytes):
            self._payload = payload

        async def get(self, _key: str):
            return SimpleNamespace(value=self._payload)

        async def put(self, _key: str, _value: bytes):
            return None

    manager = HostManager()
    manager._kv = _FakeKV(json.dumps({"42": dumped}).encode("utf-8"))

    loaded = await manager._load_state_from_cache()

    assert loaded is True
    assert manager._hosts[42].id == 42


@pytest.mark.asyncio
async def test_process_inbounds_applies_preferences_across_formats_and_isolates_other_admins(
    monkeypatch: pytest.MonkeyPatch,
):
    hosts = {
        1: _make_host(1, "Shared Alpha", priority=0),
        2: _make_host(2, "Shared Beta", priority=1),
        3: _make_host(3, "Shared Gamma", priority=2),
        4: SubscriptionInboundData(
            id=4,
            remark="Shared TG",
            inbound_tag="mt1",
            protocol="mtproto",
            address=["4.example"],
            port=[443],
            network="tcp",
            tls_config=TLSConfig(),
            transport_config=TCPTransportConfig(),
            mtproto_modes={"secure": True},
            mtproto_native=True,
            priority=3,
        ),
    }
    monkeypatch.setattr("app.subscription.share.host_manager.get_hosts", AsyncMock(return_value=hosts))
    monkeypatch.setattr("app.subscription.share.filter_hosts", AsyncMock(side_effect=lambda values, _status: values))

    templates = {
        "USER_AGENT_TEMPLATE": "",
        "GRPC_USER_AGENT_TEMPLATE": "",
        "XRAY_SUBSCRIPTION_TEMPLATE": '{"outbounds": []}',
        "SINGBOX_SUBSCRIPTION_TEMPLATE": '{"outbounds": []}',
        "CLASH_SUBSCRIPTION_TEMPLATE": "{{ conf | tojson }}",
    }
    prefs = {
        "hosts": {
            "1": {"remark": "Op Beta-Renamed", "priority": 1, "enabled": True},
            "2": {"remark": "Op Alpha-Renamed", "priority": 0, "enabled": True},
            "3": {"remark": "Op Hidden", "priority": 2, "enabled": False},
            "4": {"remark": "Op Hidden TG", "priority": 3, "enabled": False},
        }
    }
    op_user = _user_with(
        101,
        preferences=prefs,
        inbounds=["in1", "mt1"],
        proxy_settings={
            "vless": {"id": "11111111-1111-1111-1111-111111111111"},
            "mtproto": {"secret": "00112233445566778899aabbccddeeff"},
        },
    )
    other_user = _user_with(
        102,
        preferences=None,
        inbounds=["in1", "mt1"],
        proxy_settings={
            "vless": {"id": "22222222-2222-2222-2222-222222222222"},
            "mtproto": {"secret": "ffeeddccbbaa99887766554433221100"},
        },
    )

    for config_format, extractor in (
        ("links", lambda out: [unquote(line.split("#", 1)[1]) for line in out.splitlines() if line]),
        ("xray", lambda out: [item["remarks"] for item in json.loads(out)]),
        (
            "sing_box",
            lambda out: [
                item["tag"]
                for item in json.loads(out)["outbounds"]
                if item.get("type") not in ("direct", "block", "dns", "urltest", "selector")
            ],
        ),
        ("clash_meta", lambda out: [item["name"] for item in json.loads(out)["proxies"]]),
    ):
        op_conf = _build_subscription_config(config_format, templates)
        assert op_conf is not None
        op_out = await process_inbounds_and_tags(op_user, {}, op_conf, templates)
        assert extractor(op_out) == ["Op Alpha-Renamed", "Op Beta-Renamed"]

        other_conf = _build_subscription_config(config_format, templates)
        assert other_conf is not None
        other_out = await process_inbounds_and_tags(other_user, {}, other_conf, templates)
        assert extractor(other_out) == ["Shared Alpha", "Shared Beta", "Shared Gamma"]

    tg_op_conf = _build_subscription_config(TELEGRAM_PAGE_LINKS_FORMAT, templates)
    assert tg_op_conf is not None
    tg_op_out = await process_inbounds_and_tags(op_user, {}, tg_op_conf, templates)
    assert [line for line in tg_op_out.splitlines() if line.startswith("tg://proxy?")] == []

    tg_other_conf = _build_subscription_config(TELEGRAM_PAGE_LINKS_FORMAT, templates)
    assert tg_other_conf is not None
    tg_other_out = await process_inbounds_and_tags(other_user, {}, tg_other_conf, templates)
    assert len([line for line in tg_other_out.splitlines() if line.startswith("tg://proxy?")]) == 1

    tg_renamed_user = _user_with(
        103,
        preferences={"hosts": {"4": {"remark": "Renamed TG", "priority": 0, "enabled": True}}},
        inbounds=["in1", "mt1"],
        proxy_settings={
            "vless": {"id": "33333333-3333-3333-3333-333333333333"},
            "mtproto": {"secret": "00112233445566778899aabbccddeeff"},
        },
    )
    tg_renamed_conf = _build_subscription_config(TELEGRAM_PAGE_LINKS_FORMAT, templates)
    assert tg_renamed_conf is not None
    tg_renamed_out = await process_inbounds_and_tags(tg_renamed_user, {}, tg_renamed_conf, templates)
    assert len([line for line in tg_renamed_out.splitlines() if line.startswith("tg://proxy?")]) == 1


class _AwaitableRole:
    def __init__(self, role: AdminRoleData):
        self._role = role

    @property
    def role(self):
        async def _load():
            return self._role

        return _load()


@pytest.mark.asyncio
async def test_validated_user_drops_disallowed_preferences_without_mutating_db_admin():
    prefs = {"hosts": {"1": {"remark": "Private", "priority": 0, "enabled": True}}}

    def _make_db_user(role: AdminRoleData):
        db_admin = SimpleNamespace(
            id=5,
            username="reseller1",
            role=role,
            host_preferences=prefs,
            custom_variables=[],
            awaitable_attrs=_AwaitableRole(role),
        )
        return SimpleNamespace(
            id=9,
            username="alice",
            status=UserStatus.active,
            used_traffic=0,
            data_limit=None,
            expire=None,
            on_hold_expire_duration=None,
            on_hold_timeout=None,
            data_limit_reset_strategy="no_reset",
            lifetime_used_traffic=0,
            created_at="2026-01-01T00:00:00Z",
            note=None,
            sub_revoked_at=None,
            sub_updated_at=None,
            sub_last_user_agent=None,
            online_at=None,
            hwid_limit=None,
            proxy_settings={},
            next_plan=None,
            admin=db_admin,
            inbounds=AsyncMock(return_value=["in1"]),
        )

    allowed_role = AdminRoleData(
        is_owner=False, features=RoleFeatures(can_use_my_hosts=True), permissions=RolePermissions()
    )
    allowed_user = await SubscriptionOperation.validated_user(_make_db_user(allowed_role))
    assert allowed_user.admin.host_preferences == prefs

    disabled_feature_role = AdminRoleData(
        is_owner=False, features=RoleFeatures(can_use_my_hosts=False), permissions=RolePermissions()
    )
    db_user_disabled = _make_db_user(disabled_feature_role)
    validated_disabled = await SubscriptionOperation.validated_user(db_user_disabled)
    assert validated_disabled.admin.host_preferences is None
    assert db_user_disabled.admin.host_preferences == prefs

    host_editor_role = AdminRoleData(
        is_owner=False,
        features=RoleFeatures(can_use_my_hosts=True),
        permissions=RolePermissions.model_validate({"hosts": {"update": True}}),
    )
    db_user_editor = _make_db_user(host_editor_role)
    validated_editor = await SubscriptionOperation.validated_user(db_user_editor)
    assert validated_editor.admin.host_preferences is None
    assert db_user_editor.admin.host_preferences == prefs


@pytest.mark.asyncio
async def test_subscription_cache_does_not_collide_between_different_admin_preferences():
    config_cache.clear_sub_config_cache()
    try:
        user_a = _user_with(20, preferences={"hosts": {"1": {"remark": "Admin A", "priority": 0}}})
        user_b = _user_with(20, preferences={"hosts": {"1": {"remark": "Admin B", "priority": 0}}})
        key_a = config_cache.make_sub_config_key(user_a, "links", False, False)
        key_b = config_cache.make_sub_config_key(user_b, "links", False, False)

        factory_a = AsyncMock(return_value="rendered-a")
        factory_b = AsyncMock(return_value="rendered-b")

        val_a = await config_cache.get_or_create_sub_config(key_a, factory_a)
        val_b = await config_cache.get_or_create_sub_config(key_b, factory_b)

        assert val_a == "rendered-a"
        assert val_b == "rendered-b"
        assert factory_a.await_count == 1
        assert factory_b.await_count == 1
    finally:
        config_cache.clear_sub_config_cache()
