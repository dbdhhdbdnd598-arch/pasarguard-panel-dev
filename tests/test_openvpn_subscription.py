"""The OpenVPN subscription: a zip of .ovpn files that OpenVPN 2.x accepts, holding only this user's credentials."""

import io
import re
import zipfile

import pytest

from app.models.subscription import SubscriptionInboundData, TCPTransportConfig, TLSConfig
from app.subscription.openvpn import OpenVPNConfiguration, auth_file_for, openvpn_files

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


def _conf() -> OpenVPNConfiguration:
    return OpenVPNConfiguration()


def _render(conf: OpenVPNConfiguration) -> dict[str, bytes]:
    data = conf.render()
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        assert archive.testzip() is None
        return {name: archive.read(name) for name in archive.namelist()}


def _unzip_names(conf: OpenVPNConfiguration) -> list[str]:
    with zipfile.ZipFile(io.BytesIO(conf.render())) as archive:
        return archive.namelist()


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

        for line in ("client", "dev tun", "proto udp", "remote-cert-tls server", "auth-nocache", "verb 3"):
            assert re.search(rf"^{re.escape(line)}$", ovpn, re.MULTILINE), line
        assert "nobind" in ovpn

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
