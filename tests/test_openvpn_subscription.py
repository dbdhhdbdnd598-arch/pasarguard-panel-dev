"""The OpenVPN subscription: one .ovpn with the credentials inline for OpenVPN 3 and 2.6+, and the two-file
zip OpenVPN 2.4/2.5 need, holding only this user's credentials."""

import hashlib
import io
import re
import zipfile
from typing import ClassVar

import pytest

from app.models.subscription import SubscriptionInboundData, TCPTransportConfig, TLSConfig
from app.operation.subscription import SubscriptionOperation
from app.subscription.openvpn import (
    OpenVPNConfiguration,
    auth_file_for,
    openvpn_files,
    openvpn_profile,
)

CA = "-----BEGIN CERTIFICATE-----\nMIIBkTCB+wIJAKl\n-----END CERTIFICATE-----\n"
TLS_CRYPT = (
    "-----BEGIN OpenVPN Static key V1-----\n"
    + ("0123456789abcdef0123456789abcdef\n" * 16)
    + "-----END OpenVPN Static key V1-----\n"
)
USERNAME = "pg-42"
PASSWORD = "S3cret-OpenVPN-Pass"


def _inbound(
    *,
    tag: str = "ovpn-udp",
    network: str = "udp",
    port: int | list[int] = 1194,
    address="198.51.100.7",
    remark: str = "NL",
    cipher: str = "AES-256-GCM",
    auth: str = "SHA256",
    tun_mtu: int = 0,
    redirect_gateway: bool = False,
    dns_servers: list[str] | None = None,
    ca_cert: str = CA,
    tls_crypt_key: str = TLS_CRYPT,
    priority: int = 0,
) -> SubscriptionInboundData:
    return SubscriptionInboundData(
        remark=remark,
        inbound_tag=tag,
        protocol="openvpn",
        address=address if isinstance(address, list) else [address],
        port=port if isinstance(port, list) else [port],
        network=network,
        tls_config=TLSConfig(tls="tls"),
        transport_config=TCPTransportConfig(path="", host=[]),
        openvpn_cipher=cipher,
        openvpn_auth=auth,
        openvpn_tun_mtu=tun_mtu,
        openvpn_redirect_gateway=redirect_gateway,
        openvpn_dns_servers=dns_servers or [],
        openvpn_ca_cert=ca_cert,
        openvpn_tls_crypt_key=tls_crypt_key,
        priority=priority,
    )


def _settings(password: str | None = PASSWORD, **extra) -> dict:
    return {"username": USERNAME, "password": password, "max_concurrent_connections": 0} | extra


AUTH_FILE_SUFFIX = ".auth.txt"


def _conf(variant: str = "split") -> OpenVPNConfiguration:
    return OpenVPNConfiguration(variant=variant)


def _render(conf: OpenVPNConfiguration) -> dict[str, bytes]:
    data = conf.render()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert archive.testzip() is None
        return {name: archive.read(name) for name in archive.namelist()}


def _unzip_names(conf: OpenVPNConfiguration) -> list[str]:
    with zipfile.ZipFile(io.BytesIO(conf.render())) as archive:
        return archive.namelist()


def _profile(*inbounds: SubscriptionInboundData, settings: dict | None = None, protocol: str = "udp") -> str:
    """The one-file profile for one transport, rendered from hosts on 198.51.100.7 and 203.0.113.9."""
    return openvpn_profile(
        [(address, inbound) for address, inbound in zip(("198.51.100.7", "203.0.113.9"), inbounds)],
        settings or _settings(),
        protocol=protocol,
    )


def _one(*inbounds: SubscriptionInboundData, settings: dict | None = None) -> str:
    """What the default download serves for the udp transport: a plain .ovpn, not an archive."""
    conf = _conf(variant="inline")
    for address, inbound in zip(("198.51.100.7", "203.0.113.9"), inbounds):
        conf.add(inbound.remark, address, inbound, settings or _settings())
    return conf.render().decode()


class TestOneFileProfile:
    """The default: one .ovpn that OpenVPN 3 and 2.6+ import from a URL, credentials and all."""

    def test_the_credentials_are_inline_at_the_end(self):
        profile = _one(_inbound())

        assert profile.endswith(f"<auth-user-pass>\n{USERNAME}\n{PASSWORD}\n</auth-user-pass>\n")

    def test_no_auth_file_is_referenced(self):
        assert "auth-user-pass " not in _one(_inbound())
        assert AUTH_FILE_SUFFIX not in _one(_inbound())

    def test_the_remote_targets_the_host_and_port(self):
        assert re.search(r"^remote 198\.51\.100\.7 1194 udp$", _one(_inbound()), re.MULTILINE)

    def test_the_ca_and_tls_crypt_key_are_inline(self):
        profile = _one(_inbound())

        assert f"<ca>\n{CA}</ca>" in profile
        assert f"<tls-crypt>\n{TLS_CRYPT}</tls-crypt>" in profile
        assert profile.count("<ca>") == 1 and profile.count("<tls-crypt>") == 1

    def test_the_ca_and_tls_crypt_come_before_the_connection_blocks(self):
        """OpenVPN ignores an option that follows a <connection> block for the remotes in those blocks
        ("ignored by previous <connection> blocks"), so every inherited option precedes them."""
        profile = _one(_inbound(), _inbound(remark="DE", port=1195))

        assert profile.index("</tls-crypt>") < profile.index("<connection>")

    def test_several_hosts_become_connection_blocks_the_client_fails_over_across(self):
        profile = _one(_inbound(), _inbound(remark="DE", port=1195))

        assert profile.count("<connection>") == 2
        assert "remote 198.51.100.7 1194 udp" in profile and "remote 203.0.113.9 1195 udp" in profile

    def test_the_tcp_profile_is_served_for_a_tcp_instance(self):
        profile = _profile(_inbound(network="tcp", port=443), protocol="tcp")

        assert re.search(r"^proto tcp$", profile, re.MULTILINE)
        assert re.search(r"^remote 198\.51\.100\.7 443 tcp$", profile, re.MULTILINE)

    def test_cipher_auth_and_tun_mtu_match_the_server(self):
        profile = _profile(_inbound(cipher="CHACHA20-POLY1305", auth="SHA512", tun_mtu=1400))

        assert re.search(r"^cipher CHACHA20-POLY1305$", profile, re.MULTILINE)
        assert re.search(r"^auth SHA512$", profile, re.MULTILINE)
        assert re.search(r"^tun-mtu 1400$", profile, re.MULTILINE)

    def test_redirect_gateway_and_dns_come_from_the_server_not_the_profile(self):
        """The node pushes `redirect-gateway def1` and `dhcp-option DNS` when the instance has them, and
        `client` implies `pull`; a second copy here could disagree with the server."""
        profile = _one(_inbound(redirect_gateway=True, dns_servers=["1.1.1.1"]))

        assert "redirect-gateway" not in profile
        assert "dhcp-option" not in profile
        assert re.search(r"^client$", profile, re.MULTILINE)

    def test_the_client_directives_a_vpn_app_needs(self):
        profile = _one(_inbound())

        for line in ("client", "dev tun", "nobind", "remote-cert-tls server", "verb 3"):
            assert re.search(rf"^{re.escape(line)}$", profile, re.MULTILINE), line

    def test_the_client_keeps_its_password_so_it_can_reconnect_on_its_own(self):
        """auth-nocache makes the app forget the password after the first connection. The next automatic
        reconnect then fails with "missing password" and the user is left disconnected until they reconnect
        by hand (OpenVPN Connect, Android, 2026-12-21). The credentials travel in the inline <auth-user-pass>
        block either way, so the line bought nothing."""
        profile = _one(_inbound())
        assert "auth-nocache" not in profile
        assert "<auth-user-pass>" in profile

    def test_no_server_key_or_private_key(self):
        profile = _one(_inbound())

        assert "PRIVATE KEY" not in profile and "BEGIN EC" not in profile

    def test_a_host_without_ca_or_tls_crypt_key_is_skipped(self):
        assert _one(_inbound(ca_cert="")) == ""

    def test_a_user_without_credentials_gets_nothing(self):
        assert _one(_inbound(), settings=_settings(password=None)) == ""

    def test_nothing_at_all_renders_an_empty_body(self):
        assert _conf().render() == b""

    def test_only_this_users_credentials_are_written(self):
        profile = _one(_inbound())

        assert USERNAME in profile and PASSWORD in profile
        assert "pg-43" not in profile

    def test_a_credential_that_would_break_the_inline_block_is_refused(self):
        with pytest.raises(ValueError):
            _profile(_inbound(), settings=_settings(password="line1\nline2"))
        with pytest.raises(ValueError):
            _profile(_inbound(), settings=_settings(password="x</auth-user-pass>"))

    def test_an_unknown_transport_is_refused(self):
        with pytest.raises(ValueError):
            _profile(_inbound(), protocol="http")


class TestRender:
    def test_one_ovpn_per_protocol_with_an_auth_file_beside_it(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(), _settings())
        conf.add("DE", "203.0.113.9", _inbound(tag="ovpn-tcp", network="tcp", port=443, remark="DE"), _settings())

        names = sorted(_unzip_names(conf))

        assert names == sorted(["openvpn-udp.ovpn", "openvpn-udp.auth.txt", "openvpn-tcp.ovpn", "openvpn-tcp.auth.txt"])

    def test_the_ovpn_remotes_the_host_address_and_port(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(port=1194), _settings())

        ovpn = _render(conf)["openvpn-udp.ovpn"].decode()

        assert re.search(r"^remote 198\.51\.100\.7 1194 udp$", ovpn, re.MULTILINE)

    def test_a_host_port_overrides_the_inbound_port(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(port=443), _settings())

        assert re.search(r"^remote 198\.51\.100\.7 443 udp$", _render(conf)["openvpn-udp.ovpn"].decode(), re.MULTILINE)

    def test_several_hosts_of_one_protocol_become_connection_blocks_the_client_fails_over_across(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(port=1194), _settings())
        conf.add("DE", "203.0.113.9", _inbound(remark="DE", port=1195), _settings())

        ovpn = _render(conf)["openvpn-udp.ovpn"].decode()

        assert ovpn.count("<connection>") == 2
        assert "remote 198.51.100.7 1194 udp" in ovpn and "remote 203.0.113.9 1195 udp" in ovpn

    def test_the_client_directives_openvpn_2_needs(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(), _settings())

        ovpn = _render(conf)["openvpn-udp.ovpn"].decode()

        for line in ("client", "dev tun", "proto udp", "remote-cert-tls server", "verb 3"):
            assert re.search(rf"^{re.escape(line)}$", ovpn, re.MULTILINE), line
        assert "nobind" in ovpn
        assert "auth-nocache" not in ovpn

    def test_cipher_and_auth_match_the_server(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(cipher="CHACHA20-POLY1305", auth="SHA512"), _settings())

        ovpn = _render(conf)["openvpn-udp.ovpn"].decode()

        assert re.search(r"^cipher CHACHA20-POLY1305$", ovpn, re.MULTILINE)
        assert re.search(r"^auth SHA512$", ovpn, re.MULTILINE)

    def test_the_ca_and_tls_crypt_key_are_inline(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(), _settings())

        ovpn = _render(conf)["openvpn-udp.ovpn"].decode()

        assert f"<ca>\n{CA}</ca>" in ovpn
        assert f"<tls-crypt>\n{TLS_CRYPT}</tls-crypt>" in ovpn
        assert ovpn.count("<ca>") == 1 and ovpn.count("<tls-crypt>") == 1

    def test_no_inline_auth_user_pass_block(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(), _settings())

        ovpn = _render(conf)["openvpn-udp.ovpn"].decode()

        # OpenVPN 2.4 and 2.5 (OpenWrt) refuse "auth-user-pass is not expected to be inline".
        assert "<auth-user-pass>" not in ovpn
        assert PASSWORD not in ovpn
        assert re.search(rf"^auth-user-pass {re.escape(auth_file_for('openvpn-udp.ovpn'))}$", ovpn, re.MULTILINE)

    def test_the_auth_file_holds_the_username_on_the_first_line_and_the_password_on_the_second(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(), _settings())

        auth = _render(conf)["openvpn-udp.auth.txt"].decode()

        assert auth == f"{USERNAME}\n{PASSWORD}\n"

    def test_the_auth_file_is_shared_by_both_protocols(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(), _settings())
        conf.add("DE", "203.0.113.9", _inbound(tag="ovpn-tcp", network="tcp", port=443), _settings())

        files = _render(conf)

        assert files["openvpn-udp.auth.txt"] == files["openvpn-tcp.auth.txt"] == f"{USERNAME}\n{PASSWORD}\n".encode()

    def test_tun_mtu_is_written_to_the_client_because_the_server_does_not_push_it(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(tun_mtu=1400), _settings())

        ovpn = _render(conf)["openvpn-udp.ovpn"].decode()

        assert re.search(r"^tun-mtu 1400$", ovpn, re.MULTILINE)

    def test_dns_and_redirect_gateway_are_not_written_because_the_server_pushes_them(self):
        conf = _conf()
        conf.add(
            "NL",
            "198.51.100.7",
            _inbound(dns_servers=["1.1.1.1"], redirect_gateway=True),
            _settings(),
        )

        ovpn = _render(conf)["openvpn-udp.ovpn"].decode()

        # The node renders `push "dhcp-option DNS ..."` and `push "redirect-gateway ..."`; the client
        # takes them from the server through `pull`, so a second copy here could disagree with it.
        assert "dhcp-option" not in ovpn
        assert "redirect-gateway" not in ovpn
        assert re.search(r"^pull$", ovpn, re.MULTILINE) is None  # implied by `client`

    def test_no_server_key_or_private_key_in_any_file(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(), _settings())

        files = _render(conf)

        for name, content in files.items():
            assert b"PRIVATE KEY" not in content, name
            assert b"BEGIN EC" not in content, name

    def test_a_host_without_ca_or_tls_crypt_key_is_skipped(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(ca_cert=""), _settings())

        assert conf.render() == b""

    def test_a_user_without_credentials_gets_no_files(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(), _settings(password=None))

        assert conf.render() == b""

    def test_nothing_at_all_renders_an_empty_body(self):
        assert _conf().render() == b""

    def test_an_ipv6_address_is_written_bare_not_bracketed(self):
        conf = _conf()
        conf.add("NL", "2001:db8::1", _inbound(address="2001:db8::1"), _settings())

        assert re.search(r"^remote 2001:db8::1 1194 udp$", _render(conf)["openvpn-udp.ovpn"].decode(), re.MULTILINE)


class TestOnlyThisUsersCredentials:
    def test_the_files_contain_this_users_credentials_and_no_other(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(), _settings())

        blob = conf.render()
        with zipfile.ZipFile(io.BytesIO(blob)) as archive:
            joined = b"".join(archive.read(name) for name in archive.namelist())

        assert USERNAME.encode() in joined and PASSWORD.encode() in joined
        assert b"pg-43" not in joined

    def test_credentials_are_never_in_the_ovpn_itself_only_in_the_auth_file(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(), _settings())

        files = _render(conf)

        assert PASSWORD.encode() not in files["openvpn-udp.ovpn"]
        assert USERNAME.encode() not in files["openvpn-udp.ovpn"]


class TestSplitVariantStaysAsItWas:
    """`?variant=split` is the OpenWrt / OpenVPN 2.4 / 2.5 way. Nothing about it changes, to the byte — except
    once: on 2026-12-21 `auth-nocache` was dropped from both .ovpn files, because it made the app forget the
    password and every automatic reconnect then died with "missing password". The digests below are of the files
    since then; the two auth files never changed."""

    GOLDEN: ClassVar[dict[str, str]] = {
        "openvpn-tcp.auth.txt": "1bc091c865b55a66ba0bd1ed8c9de0dd30a64939e9a59cb6355191b0e86ae3ee",
        "openvpn-tcp.ovpn": "bbf076dcba7f9a0d39d6066b433ade10a2277fbefad4121b5e610af0947e8aa1",
        "openvpn-udp.auth.txt": "1bc091c865b55a66ba0bd1ed8c9de0dd30a64939e9a59cb6355191b0e86ae3ee",
        "openvpn-udp.ovpn": "8c427be61e5873e912f7b883f42b42af92c553f7d2c3955e30ce6caa7af5372e",
    }

    def test_every_file_in_the_zip_is_byte_identical_to_the_first_release(self):
        conf = _conf()
        conf.add("NL", "198.51.100.7", _inbound(), _settings())
        conf.add("DE", "203.0.113.9", _inbound(tag="ovpn-tcp", network="tcp", port=443, remark="DE"), _settings())

        files = _render(conf)

        assert set(files) == set(self.GOLDEN)
        for name, digest in self.GOLDEN.items():
            assert hashlib.sha256(files[name]).hexdigest() == digest, name


class TestDownloadFileName:
    """The username is an admin's choice; the file name that goes into a header is reduced to what both the
    header and every file system accept."""

    @pytest.mark.parametrize(
        ("filename", "expected"),
        [
            ("ali-openvpn.ovpn", "ali-openvpn"),
            ('we"ird-openvpn.ovpn', "we-ird-openvpn"),
            ("line\r\nbreak-openvpn.ovpn", "line-break-openvpn"),
            ("  -spaced-  -openvpn.ovpn", "spaced---openvpn"),
            ("---.ovpn", "openvpn"),
            ("یوزر-openvpn.ovpn", "openvpn"),
        ],
    )
    def test_it_holds_only_characters_a_header_and_a_file_system_accept(self, filename, expected):
        assert SubscriptionOperation.download_file_stem(filename) == expected


class TestFormatsCannotLeakAnOpenvpnHost:
    @pytest.mark.parametrize(
        "module, cls, collected",
        [
            ("app.subscription.links", "StandardLinks", lambda c: c.links),
            ("app.subscription.outline", "OutlineConfiguration", lambda c: list(c.config)),
            ("app.subscription.wireguard", "WireGuardConfiguration", lambda c: c.configs),
        ],
    )
    def test_a_link_based_format_collects_nothing_for_an_openvpn_host(self, module, cls, collected):
        import importlib

        conf = importlib.import_module(module).__dict__[cls]()
        conf.add("NL", "198.51.100.7", _inbound(), _settings())

        # Each format renders from what add() collects; an OpenVPN host leaves that empty.
        assert collected(conf) == []
        assert USERNAME not in repr(vars(conf)) and PASSWORD not in repr(vars(conf))

    @pytest.mark.parametrize(
        "module, cls, kwargs, collected",
        [
            (
                "app.subscription.singbox",
                "SingBoxConfiguration",
                {"singbox_template_content": "{}"},
                lambda c: c.config.get("outbounds", []),
            ),
            (
                "app.subscription.clash",
                "ClashConfiguration",
                {"clash_template_content": "{}"},
                lambda c: c.data.get("proxies", []),
            ),
            (
                "app.subscription.clash",
                "ClashMetaConfiguration",
                {"clash_template_content": "{}"},
                lambda c: c.data.get("proxies", []),
            ),
        ],
    )
    def test_a_template_based_format_collects_nothing_for_an_openvpn_host(self, module, cls, kwargs, collected):
        import importlib

        conf = importlib.import_module(module).__dict__[cls](**kwargs)
        conf.add("NL", "198.51.100.7", _inbound(), _settings())

        assert collected(conf) == []
        assert USERNAME not in repr(vars(conf)) and PASSWORD not in repr(vars(conf))

    def test_no_link_handler_is_registered_for_openvpn(self):
        from app.subscription.clash import ClashConfiguration
        from app.subscription.links import StandardLinks
        from app.subscription.singbox import SingBoxConfiguration

        for cls in (StandardLinks, SingBoxConfiguration, ClashConfiguration):
            assert "openvpn" not in cls().protocol_handlers


class TestOpenvpnFilesHelper:
    def test_groups_hosts_by_protocol_and_names_the_files(self):
        files = openvpn_files(
            [
                ("198.51.100.7", _inbound()),
                ("203.0.113.9", _inbound(remark="DE")),
                ("8.8.8.8", _inbound(tag="t", network="tcp", port=443)),
            ],
            _settings(),
        )

        assert set(files) == {"openvpn-udp.ovpn", "openvpn-udp.auth.txt", "openvpn-tcp.ovpn", "openvpn-tcp.auth.txt"}

    def test_a_value_that_would_break_the_config_is_refused(self):
        with pytest.raises(ValueError):
            openvpn_files([("198.51.100.7\nscript-security 2", _inbound())], _settings())

    def test_a_credential_that_would_break_the_auth_file_is_refused(self):
        with pytest.raises(ValueError):
            openvpn_files([("198.51.100.7", _inbound())], _settings(password="line1\nline2"))
        with pytest.raises(ValueError):
            openvpn_files([("198.51.100.7", _inbound())], _settings(username=""))


class TestCacheKeyIncludesThePassword:
    """A rotated password must not keep serving the cached .ovpn: the key has to change with it."""

    @staticmethod
    def _user(password: str | None):
        from datetime import UTC, datetime

        from app.models.user import UsersResponseWithInbounds

        return UsersResponseWithInbounds.model_validate(
            {
                "id": 42,
                "username": "u",
                "status": "active",
                "used_traffic": 0,
                "created_at": datetime.now(UTC),
                "inbounds": ["ovpn-udp"],
                "proxy_settings": {
                    "openvpn": {"username": "pg-42", "password": password, "max_concurrent_connections": 1}
                },
            }
        )

    def test_the_key_changes_when_the_password_changes(self):
        from app.subscription.config_cache import make_sub_config_key

        base = self._user("old-password")
        rotated = base.model_copy(deep=True)
        rotated.proxy_settings.openvpn.password = "new-password"

        assert make_sub_config_key(base, "openvpn", False, False) != make_sub_config_key(
            rotated, "openvpn", False, False
        )

    def test_the_key_is_stable_while_the_password_is(self):
        from app.subscription.config_cache import make_sub_config_key

        base = self._user("same")
        twin = base.model_copy(deep=True)

        assert make_sub_config_key(base, "openvpn", False, False) == make_sub_config_key(twin, "openvpn", False, False)

    def test_the_key_changes_when_the_session_limit_changes(self):
        from app.subscription.config_cache import make_sub_config_key

        base = self._user("pw")
        changed = base.model_copy(deep=True)
        changed.proxy_settings.openvpn.max_concurrent_connections = 5

        assert make_sub_config_key(base, "openvpn", False, False) != make_sub_config_key(
            changed, "openvpn", False, False
        )
