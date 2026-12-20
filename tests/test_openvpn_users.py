"""OpenVPN users: how credentials are issued and reach the node, and the concurrent-connection limit."""

import asyncio
import re
from datetime import UTC, datetime
from types import SimpleNamespace

import pytest

from app.db.models import CoreType
from app.models.protocol import ProxyProtocol
from app.models.proxy import (
    HysteriaSettings,
    OpenVPNSettings,
    ProxyTable,
    ShadowsocksSettings,
    settings_digest,
)
from app.node import user as node_user_module
from app.utils.openvpn import prepare_openvpn_credentials, username_for_user

OPENVPN_ONLY = frozenset({ProxyProtocol.openvpn})
TAG = "ovpn-udp"


def _serialize(settings: dict, inbounds=None):
    return node_user_module._serialize_user_for_node(
        7, settings, inbounds if inbounds is not None else [TAG], OPENVPN_ONLY
    )


class TestSettings:
    def test_defaults_issue_nothing_until_a_write_path_does(self):
        settings = OpenVPNSettings()

        assert settings.username is None
        assert settings.password is None
        assert settings.max_concurrent_connections == 0

    def test_the_limit_is_a_uint32_and_never_a_bool(self):
        assert OpenVPNSettings(max_concurrent_connections=5).max_concurrent_connections == 5
        for bad in (-1, 4294967296, True, "3", 1.5):
            with pytest.raises(ValueError):
                OpenVPNSettings(max_concurrent_connections=bad)

    @pytest.mark.parametrize("value", [0, 3, 4294967295])
    def test_the_limit_accepts_any_uint32(self, value):
        assert OpenVPNSettings(max_concurrent_connections=value).max_concurrent_connections == value

    def test_the_limit_is_strict_like_the_mtproto_limits(self):
        # Nothing is coerced: a form that sends "3" or null gets a validation error, not a silent default.
        for bad in (None, " 3 ", "3"):
            with pytest.raises(ValueError):
                OpenVPNSettings(max_concurrent_connections=bad)

    def test_a_username_must_fit_the_node_pattern(self):
        for good in ("u7", "user.name", "a_b-c", "x@y", "A" * 64):
            assert OpenVPNSettings(username=good).username == good
        for bad in ("a b", "a\nb", "a/b", "a:b", "é", "x" * 65, 7):
            with pytest.raises(ValueError):
                OpenVPNSettings(username=bad)

    def test_an_empty_password_means_no_password(self):
        for blank in (None, "", "   "):
            assert OpenVPNSettings(password=blank).password is None
        assert OpenVPNSettings(password=" s3cret ").password == "s3cret"

    def test_an_empty_username_means_no_username(self):
        assert OpenVPNSettings(username="").username is None
        assert OpenVPNSettings(username="   ").username is None

    def test_a_password_cannot_carry_a_line_break(self):
        for bad in ("a\nb", "a\rb", "\n"):
            with pytest.raises(ValueError):
                OpenVPNSettings(password=bad)

    def test_a_new_random_password_is_long_and_printable(self):
        from app.utils.openvpn import generate_openvpn_password

        for _ in range(5):
            password = generate_openvpn_password()
            assert 24 <= len(password) <= 64
            assert password.isascii() and password.isprintable()
            assert all(not char.isspace() for char in password)

    def test_settings_dump_contains_the_stored_fields_only(self):
        dumped = OpenVPNSettings(username="u7", password="pw", max_concurrent_connections=2).model_dump()

        assert dumped == {"username": "u7", "password": "pw", "max_concurrent_connections": 2}


class TestUsername:
    def test_the_username_is_the_users_panel_username(self):
        assert username_for_user("owner") == "owner"
        assert username_for_user("ali.v2") == "ali.v2"

    def test_every_name_the_panel_allows_is_valid_for_the_node(self):
        """The panel's character class is the node's; a valid panel name is a valid OpenVPN name up to
        the node's cap of 64 characters."""
        import re

        for name in ("a", "owner", "ali-v2", "user_name", "name@host", "first.last", "x" * 64):
            assert re.fullmatch(r"[A-Za-z0-9_.@-]{1,64}", username_for_user(name)), name

    def test_a_name_longer_than_the_node_accepts_is_refused_with_a_clear_message(self):
        with pytest.raises(ValueError, match="64 characters or fewer.*OpenVPN"):
            username_for_user("x" * 65)

    @pytest.mark.parametrize("name", ["", "   ", "has space", "tab\there", "semi;colon", "sl/ash"])
    def test_a_name_the_node_would_refuse_is_refused_here(self, name):
        with pytest.raises(ValueError, match="OpenVPN"):
            username_for_user(name)

    def test_two_users_never_share_a_username(self):
        # The panel's usernames are unique, and the OpenVPN name is that username, one for one.
        names = {username_for_user(name) for name in ("ali", "sara", "owner", "ali.v2")}

        assert names == {"ali", "sara", "owner", "ali.v2"}


class TestSerializeForNode:
    def test_a_user_with_credentials_is_sent_on_the_openvpn_field(self):
        proto = _serialize({"openvpn": {"username": "u7", "password": "pw", "max_concurrent_connections": 3}})

        assert proto.email == "7"
        assert list(proto.inbounds) == [TAG]
        assert proto.proxies.HasField("open_vpn") and not proto.proxies.HasField("mtproto")
        assert proto.proxies.open_vpn.username == "u7"
        assert proto.proxies.open_vpn.password == "pw"
        assert proto.proxies.open_vpn.max_concurrent_connections == 3

    def test_a_user_without_credentials_is_sent_without_the_openvpn_field(self):
        for settings in (
            {},
            {"openvpn": {}},
            {"openvpn": {"username": "u7"}},
            {"openvpn": {"password": "pw"}},
            {"openvpn": {"username": "u7", "password": ""}},
            {"openvpn": {"username": "bad name", "password": "pw"}},
            {"openvpn": "not-an-object"},
        ):
            proto = _serialize(settings)
            assert not proto.proxies.HasField("open_vpn"), settings
            assert proto.email == "7"

    def test_a_removed_user_keeps_its_credentials_with_no_inbounds(self):
        proto = _serialize({"openvpn": {"username": "u7", "password": "pw"}}, inbounds=[])

        assert list(proto.inbounds) == []
        assert proto.proxies.open_vpn.username == "u7"

    def test_an_invalid_limit_falls_back_to_unlimited_instead_of_failing_the_user(self):
        proto = _serialize({"openvpn": {"username": "u7", "password": "pw", "max_concurrent_connections": True}})
        assert proto.proxies.open_vpn.max_concurrent_connections == 0
        proto = _serialize({"openvpn": {"username": "u7", "password": "pw", "max_concurrent_connections": 10**12}})
        assert proto.proxies.open_vpn.max_concurrent_connections == 0

    def test_openvpn_is_left_out_when_the_core_does_not_allow_it(self):
        proto = node_user_module._serialize_user_for_node(
            7, {"openvpn": {"username": "u7", "password": "pw"}}, [TAG], frozenset({ProxyProtocol.mtproto})
        )

        assert not proto.proxies.HasField("open_vpn")


def _core(config: dict, core_type=CoreType.openvpn) -> SimpleNamespace:
    # Stands in for a core_configs row: prepare_openvpn_credentials reads only these attributes.
    return SimpleNamespace(id=9, name="core", config=config, type=core_type, exclude_inbound_tags=set())


def _openvpn_core() -> SimpleNamespace:
    return _core({"instances": [{"tag": TAG, "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"}]})


def _xray_core() -> SimpleNamespace:
    return _core({"inbounds": [{"tag": "x", "protocol": "vless"}]}, core_type=CoreType.xray)


class TestPrepareCredentials:
    async def _prepare(self, proxy_settings: ProxyTable, cores, group_tags, *, current=None, username="ali"):
        groups = [SimpleNamespace(is_disabled=False, inbounds=[SimpleNamespace(tag=tag) for tag in group_tags])]
        return await prepare_openvpn_credentials(
            None, proxy_settings, username=username, groups=groups, cores=cores, current_password=current
        )

    async def test_a_user_in_an_openvpn_group_gets_the_panel_username_and_a_password(self):
        settings = await self._prepare(ProxyTable(), [_openvpn_core()], {TAG})

        assert settings.openvpn.username == "ali"
        assert settings.openvpn.password and len(settings.openvpn.password) >= 24

    async def test_a_user_without_openvpn_access_gets_nothing(self):
        settings = await self._prepare(ProxyTable(), [_openvpn_core()], {"some-xray-tag"})

        assert settings.openvpn.username is None and settings.openvpn.password is None

    async def test_an_existing_password_is_kept_and_never_regenerated(self):
        before = ProxyTable.model_validate(
            {"openvpn": {"username": "ali", "password": "keep-me", "max_concurrent_connections": 2}}
        )

        after = await self._prepare(before, [_openvpn_core()], {TAG})

        assert after.openvpn.password == "keep-me"
        assert after.openvpn.max_concurrent_connections == 2
        assert after.openvpn.username == "ali"

    async def test_a_supplied_password_is_accepted_when_the_user_has_access(self):
        before = ProxyTable.model_validate({"openvpn": {"username": "ali", "password": "new-password"}})

        after = await self._prepare(before, [_openvpn_core()], {TAG}, current="old")

        assert after.openvpn.password == "new-password"
        assert after.openvpn.username == "ali"

    async def test_a_stored_name_from_before_follows_the_panel_username(self):
        """A user renamed in the panel keeps the password and gets the panel's name for them, so the node
        drops the old one."""
        before = ProxyTable.model_validate({"openvpn": {"username": "pg-7", "password": "keep-me"}})

        after = await self._prepare(before, [_openvpn_core()], {TAG})

        assert after.openvpn == OpenVPNSettings(username="ali", password="keep-me")

    async def test_a_user_who_lost_access_loses_the_credentials(self):
        before = ProxyTable.model_validate({"openvpn": {"username": "ali", "password": "pw"}})

        after = await self._prepare(before, [_openvpn_core()], {"some-xray-tag"})

        assert after.openvpn.username is None and after.openvpn.password is None

    async def test_no_openvpn_core_at_all_issues_nothing(self):
        settings = await self._prepare(ProxyTable(), [_xray_core()], {TAG})

        assert settings.openvpn.username is None

    async def test_the_group_tags_are_what_the_user_can_reach(self):
        settings = await self._prepare(ProxyTable(), [_openvpn_core()], {TAG, "other"})

        assert settings.openvpn.username == "ali"

    async def test_a_name_the_node_would_refuse_is_refused_before_anything_is_issued(self):
        """The panel allows 128 characters; the node caps the OpenVPN name at 64. The write is refused
        with the reason, so the admin renames the user, and no credential is issued meanwhile."""
        with pytest.raises(ValueError, match="64 characters or fewer"):
            await self._prepare(ProxyTable(), [_openvpn_core()], {TAG}, username="x" * 65)

    async def test_a_name_the_node_would_refuse_is_nothing_to_a_user_without_openvpn_access(self):
        """The cap only matters for a user who would get OpenVPN credentials."""
        settings = await self._prepare(ProxyTable(), [_openvpn_core()], {"some-xray-tag"}, username="x" * 65)

        assert settings.openvpn.username is None


class TestRevocationAndRemoval:
    def test_revoking_rotates_the_password_and_keeps_the_limit(self):
        from app.db.crud.user import build_revoked_proxy_settings

        db_user = SimpleNamespace(
            proxy_settings={"openvpn": {"username": "u7", "password": "old", "max_concurrent_connections": 4}}
        )

        revoked = build_revoked_proxy_settings(db_user)

        assert revoked["openvpn"]["password"] is None
        assert revoked["openvpn"]["max_concurrent_connections"] == 4

    def test_removal_payload_keeps_the_credentials_so_the_node_knows_what_to_kill(self):
        from app.node.user import _serialize_user_for_node

        proto = _serialize_user_for_node(7, {"openvpn": {"username": "u7", "password": "pw"}}, [], OPENVPN_ONLY)

        assert list(proto.inbounds) == []
        assert proto.proxies.open_vpn.username == "u7"


class TestRemovalPayloadCarriesTheCredentials:
    """A removed user's sessions are ended by the node, which needs the credentials to find them."""

    @pytest.mark.parametrize("remove", ["remove_user", "remove_user_awaited"])
    async def test_a_removal_built_from_a_response_still_carries_the_password(self, remove, monkeypatch):
        import app.node.sync as node_sync
        from app.models.user import UserNotificationResponse

        sent: list = []
        monkeypatch.setattr(node_sync, "_dispatch_user_update", lambda proto: sent.append(proto) or _done())
        response = UserNotificationResponse.model_validate(
            {
                "id": 7,
                "username": "u",
                "status": "active",
                "used_traffic": 0,
                "created_at": datetime.now(UTC),
                "proxy_settings": {
                    "openvpn": {"username": "pg-7", "password": "the-password", "max_concurrent_connections": 2}
                },
            }
        )
        assert response.model_dump_json() and "the-password" in response.model_dump_json()

        await getattr(node_sync, remove)(response)
        await asyncio.sleep(0)

        assert len(sent) == 1
        assert list(sent[0].inbounds) == []
        assert sent[0].proxies.open_vpn.username == "pg-7"
        assert sent[0].proxies.open_vpn.password == "the-password"
        assert sent[0].proxies.open_vpn.max_concurrent_connections == 2

    async def test_a_response_without_openvpn_is_removed_as_before(self, monkeypatch):
        import app.node.sync as node_sync
        from app.models.user import UserNotificationResponse

        sent: list = []
        monkeypatch.setattr(node_sync, "_dispatch_user_update", lambda proto: sent.append(proto) or _done())
        response = UserNotificationResponse.model_validate(
            {"id": 8, "username": "u", "status": "active", "used_traffic": 0, "created_at": datetime.now(UTC)}
        )

        await node_sync.remove_user(response)
        await asyncio.sleep(0)

        assert not sent[0].proxies.HasField("open_vpn")


async def _done() -> None:
    return None


class TestSubscriptionCacheKey:
    """The subscription cache is keyed on a digest of the credentials, never on the credentials themselves."""

    def _key_material(self, password: str | None) -> str:
        settings = ProxyTable(openvpn=OpenVPNSettings(username="pg-7", password=password))
        return settings_digest(settings)

    def test_the_key_is_a_digest_and_holds_no_credential(self):
        material = self._key_material("a-password-nobody-should-see")

        assert re.fullmatch(r"[0-9a-f]{64}", material), material
        for secret in ("a-password-nobody-should-see", "pg-7"):
            assert secret not in material

    def test_other_protocols_secrets_are_digest_too(self):
        settings = ProxyTable(
            shadowsocks=ShadowsocksSettings(password="ss-password-0123456789", method="aes-128-gcm"),
            hysteria=HysteriaSettings(auth="hysteria-auth"),
        )

        material = settings_digest(settings)

        assert "ss-password-0123456789" not in material
        assert "hysteria-auth" not in material

    def test_a_rotated_password_changes_the_key(self):
        assert self._key_material("first-password") != self._key_material("second-password")

    def test_the_key_is_stable_for_the_same_settings(self):
        settings = ProxyTable(openvpn=OpenVPNSettings(username="pg-7", password="same-password"))

        assert settings_digest(settings) == settings_digest(settings)

    def test_equal_settings_give_equal_keys(self):
        first = ProxyTable(openvpn=OpenVPNSettings(username="pg-7", password="one"))
        second = ProxyTable.model_validate(first.model_dump())

        assert settings_digest(first) == settings_digest(second)

    def test_the_dump_carries_the_password_and_so_does_the_digest_change_with_it(self):
        """An admin's user response is the full model: the dump carries the password, so a key built from
        it changes when the password is rotated."""
        assert "one" in ProxyTable(openvpn=OpenVPNSettings(username="pg-7", password="one")).model_dump_json()
        assert self._key_material("one") != self._key_material("two")

    def test_an_object_without_the_openvpn_attribute_is_keyed_on_its_dump(self):
        settings = SimpleNamespace(model_dump_json=lambda: '{"vless": {}}')

        assert settings_digest(settings) == settings_digest(settings)


def test_the_subscription_cache_key_carries_no_plaintext_password():
    from app.subscription.config_cache import make_sub_config_key

    settings = ProxyTable(openvpn=OpenVPNSettings(username="pg-7", password="plaintext-in-the-key"))
    user = SimpleNamespace(
        id=7, expire=None, status="active", data_limit=None, inbounds=["ovpn-udp"], proxy_settings=settings, admin=None
    )

    key = make_sub_config_key(user, "openvpn", False, False)

    assert "plaintext-in-the-key" not in repr(key)
    assert key[-1] == settings_digest(settings)
