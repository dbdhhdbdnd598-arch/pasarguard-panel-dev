"""The OpenVPN core: the server configuration model, its validation, and the PKI the panel generates.

The allow-lists are not retyped here: ``tests/openvpn_node_contract.py`` reads them out of the node's
``backend/openvpn/config.go``, so the two sides cannot drift apart silently.
"""

import json
import re
from datetime import timedelta

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.core.openvpn import (
    _UNSET_SERVER_SETTINGS,
    ALLOWED_AUTHS,
    ALLOWED_CIPHERS,
    ALLOWED_TLS_GROUPS,
    ALLOWED_TLS_VERSIONS_MIN,
    MAX_INSTANCES,
    MAX_RENEG_SEC,
    MAX_SOCKET_BUFFER,
    MIN_SOCKET_BUFFER,
    OpenVPNConfig,
    OpenVPNKeyStore,
    SealedKeyError,
    generate_openvpn_pki,
    node_config,
    seal_pki,
)
from app.db.models import CoreType
from app.models.protocol import ProxyProtocol
from tests.openvpn_node_contract import (
    NODE_ALLOWED_AUTHS,
    NODE_ALLOWED_CIPHERS,
    node_accepts_config,
    old_node_accepts_config,
)

_PEM_CERT = re.compile(r"-----BEGIN CERTIFICATE-----\n.*?-----END CERTIFICATE-----\n", re.DOTALL)
_PEM_KEY = re.compile(r"-----BEGIN (?:EC )?PRIVATE KEY-----\n.*?-----END (?:EC )?PRIVATE KEY-----\n", re.DOTALL)
_TLS_CRYPT = re.compile(
    r"-----BEGIN OpenVPN Static key V1-----\n(?:[0-9a-f]{32}\n){16}-----END OpenVPN Static key V1-----\n"
)
_SECRET = "0f" * 32
_PKI_FIELDS = {"ca_cert", "server_cert", "server_key", "tls_crypt_key"}


def _instance(**overrides) -> dict:
    instance = {"tag": "ovpn-udp", "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"}
    instance.update(overrides)
    return instance


def _instances(*instances: dict) -> list[dict]:
    return list(instances) or [_instance()]


def _plain_pki() -> dict[str, str]:
    return generate_openvpn_pki()


def _sealed_pki(store: OpenVPNKeyStore | None = None) -> dict[str, str]:
    return seal_pki(_plain_pki(), store or OpenVPNKeyStore(_SECRET))


def _config(instances: list[dict] | None = None, pki: dict[str, str] | None = None, **overrides) -> dict:
    config = {"instances": _instances(*(instances or [])), "pki": pki if pki is not None else _sealed_pki()}
    config.update(overrides)
    return config


@pytest.fixture
def store() -> OpenVPNKeyStore:
    return OpenVPNKeyStore(_SECRET)


class TestPKI:
    def test_has_the_four_pieces_the_node_requires(self):
        assert set(_plain_pki()) == _PKI_FIELDS

    def test_each_piece_is_exactly_one_pem_block_of_the_right_label(self):
        pki = _plain_pki()

        assert _PEM_CERT.fullmatch(pki["ca_cert"])
        assert _PEM_CERT.fullmatch(pki["server_cert"])
        assert _PEM_KEY.fullmatch(pki["server_key"])
        assert pki["server_key"].startswith("-----BEGIN EC PRIVATE KEY-----\n")
        assert _TLS_CRYPT.fullmatch(pki["tls_crypt_key"])

    def test_ca_is_a_self_signed_ca_and_signs_the_server_certificate(self):
        pki = _plain_pki()
        ca = x509.load_pem_x509_certificate(pki["ca_cert"].encode())
        server = x509.load_pem_x509_certificate(pki["server_cert"].encode())

        assert ca.issuer == ca.subject
        assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is True
        assert server.issuer == ca.subject
        assert server.extensions.get_extension_for_class(x509.BasicConstraints).value.ca is False
        usages = server.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        assert list(usages) == [ExtendedKeyUsageOID.SERVER_AUTH]
        ca.public_key().verify(
            server.signature, server.tbs_certificate_bytes, ec.ECDSA(server.signature_hash_algorithm)
        )

    def test_keys_are_p384_and_both_certificates_are_signed_with_sha384(self):
        pki = _plain_pki()
        ca = x509.load_pem_x509_certificate(pki["ca_cert"].encode())
        server = x509.load_pem_x509_certificate(pki["server_cert"].encode())
        key = serialization.load_pem_private_key(pki["server_key"].encode(), password=None)

        assert isinstance(key.curve, ec.SECP384R1)
        assert isinstance(ca.public_key().curve, ec.SECP384R1)
        assert ca.signature_hash_algorithm.name == "sha384"
        assert server.signature_hash_algorithm.name == "sha384"

    def test_server_certificate_carries_a_san_not_only_a_cn(self):
        server = x509.load_pem_x509_certificate(_plain_pki()["server_cert"].encode())

        san = server.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert san.get_values_for_type(x509.DNSName) == ["server"]
        assert server.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value == "server"

    def test_server_certificate_is_valid_from_yesterday_for_about_ten_years(self):
        pki = _plain_pki()
        server = x509.load_pem_x509_certificate(pki["server_cert"].encode())
        ca = x509.load_pem_x509_certificate(pki["ca_cert"].encode())

        lifetime = server.not_valid_after_utc - server.not_valid_before_utc
        assert timedelta(days=3650) <= lifetime <= timedelta(days=3651)
        assert server.not_valid_before_utc < ca.not_valid_before_utc + timedelta(days=1)
        assert server.not_valid_after_utc <= ca.not_valid_after_utc

    def test_the_server_key_matches_the_server_certificate(self):
        pki = _plain_pki()
        server = x509.load_pem_x509_certificate(pki["server_cert"].encode())
        key = serialization.load_pem_private_key(pki["server_key"].encode(), password=None)

        assert key.public_key().public_numbers() == server.public_key().public_numbers()

    def test_the_ca_private_key_is_never_handed_out(self):
        pki = _plain_pki()

        keys = [value for value in pki.values() if "PRIVATE KEY" in value]
        assert len(keys) == 1
        serialization.load_pem_private_key(keys[0].encode(), password=None)
        ca = x509.load_pem_x509_certificate(pki["ca_cert"].encode())
        assert keys[0] != pki["server_cert"]
        assert serialization.load_pem_private_key(keys[0].encode(), password=None).public_key().public_numbers() != (
            ca.public_key().public_numbers()
        )

    def test_each_generation_is_fresh(self):
        first, second = _plain_pki(), _plain_pki()

        assert all(first[field] != second[field] for field in _PKI_FIELDS)

    def test_every_generation_is_accepted_by_the_node_validator(self):
        for _ in range(3):
            assert node_accepts_config({"instances": [_instance()], "pki": _plain_pki()}) == ""


class TestKeyStore:
    def test_a_sealed_key_is_an_opaque_token(self, store):
        token = store.seal(_plain_pki()["server_key"])

        assert not token.startswith("-----BEGIN")
        assert "PRIVATE KEY" not in token
        assert token == token.strip() and "\n" not in token

    def test_a_sealed_key_opens_back_to_the_same_pem(self, store):
        key = _plain_pki()["server_key"]

        assert store.open(store.seal(key)) == key

    def test_a_token_cannot_be_opened_with_another_secret(self):
        token = OpenVPNKeyStore("a" * 64).seal(_plain_pki()["server_key"])

        with pytest.raises(SealedKeyError, match="cannot be opened"):
            OpenVPNKeyStore("b" * 64).open(token)

    def test_a_tampered_token_is_refused(self, store):
        token = store.seal(_plain_pki()["server_key"])

        with pytest.raises(SealedKeyError, match="cannot be opened"):
            store.open(token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB"))

    def test_sealing_is_randomised_so_the_same_key_gives_different_tokens(self, store):
        key = _plain_pki()["server_key"]

        assert store.seal(key) != store.seal(key)

    def test_the_store_needs_a_secret_at_least_as_long_as_the_jwt_key(self):
        key = _plain_pki()["server_key"]
        store = OpenVPNKeyStore("a" * 64)

        assert store.open(store.seal(key)) == key
        with pytest.raises(ValueError):
            OpenVPNKeyStore("too-short")
        with pytest.raises(ValueError):
            store.seal("not a pem block")


class TestConfigInbounds:
    def test_one_inbound_per_instance_with_its_port_and_protocol(self):
        core = OpenVPNConfig(
            _config([_instance(), _instance(tag="ovpn-tcp", protocol="tcp", port=443, network="10.9.0.0/24")])
        )

        assert core.type == CoreType.openvpn
        assert core.protocols == frozenset((ProxyProtocol.openvpn,))
        assert core.inbounds == ["ovpn-udp", "ovpn-tcp"]
        udp = core.inbounds_by_tag["ovpn-udp"]
        assert udp["protocol"] == "openvpn"
        assert udp["network"] == "udp"
        assert udp["port"] == udp["listen_port"] == 1194
        assert core.inbounds_by_tag["ovpn-tcp"]["network"] == "tcp"

    def test_the_defaults_match_the_node(self):
        inbound = OpenVPNConfig(_config()).inbounds_by_tag["ovpn-udp"]

        assert inbound["cipher"] == "AES-256-GCM"
        assert inbound["auth"] == "SHA256"
        assert inbound["keepalive"] == "10 60"
        assert inbound["tun_mtu"] == 0
        assert inbound["redirect_gateway"] is False
        assert inbound["dns_servers"] == []
        assert inbound["max_clients"] == 0

    def test_inbound_metadata_carries_what_a_client_needs_and_no_private_key(self):
        inbound = OpenVPNConfig(_config()).inbounds_by_tag["ovpn-udp"]

        assert _PEM_CERT.fullmatch(inbound["ca_cert"])
        assert _TLS_CRYPT.fullmatch(inbound["tls_crypt_key"])
        assert not any("PRIVATE KEY" in str(value) or value == inbound.get("server_key") for value in inbound.values())
        assert "server_key" not in inbound

    def test_protocol_case_and_whitespace_are_normalised_like_the_node(self):
        core = OpenVPNConfig(_config([_instance(protocol=" UDP ")]))

        assert core["instances"][0]["protocol"] == "udp"
        assert core.inbounds_by_tag["ovpn-udp"]["network"] == "udp"


class TestConfigAllowLists:
    @pytest.mark.parametrize("cipher", sorted(NODE_ALLOWED_CIPHERS))
    def test_every_cipher_the_node_allows_is_accepted(self, cipher):
        core = OpenVPNConfig(_config([_instance(cipher=cipher)]))

        assert core.inbounds_by_tag["ovpn-udp"]["cipher"] == cipher

    @pytest.mark.parametrize("auth", sorted(NODE_ALLOWED_AUTHS))
    def test_every_auth_the_node_allows_is_accepted(self, auth):
        core = OpenVPNConfig(_config([_instance(auth=auth)]))

        assert core.inbounds_by_tag["ovpn-udp"]["auth"] == auth

    def test_the_panel_allow_lists_equal_the_node_allow_lists(self):
        assert sorted(ALLOWED_CIPHERS) == sorted(NODE_ALLOWED_CIPHERS)
        assert sorted(ALLOWED_AUTHS) == sorted(NODE_ALLOWED_AUTHS)

    def test_node_contract_snapshot_matches_the_node_source(self):
        from tests.openvpn_node_contract import (
            NODE_ALLOWED_TLS_GROUPS,
            NODE_ALLOWED_TLS_VERSIONS_MIN,
            NODE_MAX_INSTANCES,
            NODE_MAX_PREFIX_BITS,
            NODE_MAX_RENEG_SEC,
            NODE_MAX_SOCKET_BUFFER,
            NODE_MAX_TUN_MTU,
            NODE_MIN_PREFIX_BITS,
            NODE_MIN_SOCKET_BUFFER,
            NODE_MIN_TUN_MTU,
            node_contract_from_source,
            node_source_available,
        )

        if not node_source_available():
            pytest.skip("node source not checked out beside this repository")
        live = node_contract_from_source()
        assert live["ciphers"] == NODE_ALLOWED_CIPHERS
        assert live["auths"] == NODE_ALLOWED_AUTHS
        assert live["min_tun_mtu"] == NODE_MIN_TUN_MTU == 576
        assert live["max_tun_mtu"] == NODE_MAX_TUN_MTU == 9000
        assert live["min_prefix_bits"] == NODE_MIN_PREFIX_BITS == 24
        assert live["max_prefix_bits"] == NODE_MAX_PREFIX_BITS == 30
        assert live["max_instances"] == NODE_MAX_INSTANCES == MAX_INSTANCES
        assert live["tls_versions_min"] == NODE_ALLOWED_TLS_VERSIONS_MIN
        assert live["tls_groups"] == NODE_ALLOWED_TLS_GROUPS
        assert set(live["tls_versions_min"]) == set(ALLOWED_TLS_VERSIONS_MIN)
        assert set(live["tls_groups"]) == set(ALLOWED_TLS_GROUPS)
        assert live["max_reneg_sec"] == NODE_MAX_RENEG_SEC == MAX_RENEG_SEC == 86400
        assert live["min_socket_buffer"] == NODE_MIN_SOCKET_BUFFER == MIN_SOCKET_BUFFER
        assert live["max_socket_buffer"] == NODE_MAX_SOCKET_BUFFER == MAX_SOCKET_BUFFER == 1 << 24

    @pytest.mark.parametrize("cipher", ["BF-CBC", "none", " aes-256-gcm", "AES-256-GCM\nscript-security 2"])
    def test_rejects_a_cipher_outside_the_node_contract(self, cipher):
        with pytest.raises((ValueError, TypeError)):
            OpenVPNConfig(_config([_instance(cipher=cipher)]))

    @pytest.mark.parametrize(
        "field, raw, stored",
        [
            ("cipher", " AES-128-GCM ", "AES-128-GCM"),
            ("cipher", "", "AES-256-GCM"),
            ("cipher", None, "AES-256-GCM"),
            ("auth", " SHA384", "SHA384"),
            ("auth", "", "SHA256"),
            ("protocol", "TCP", "tcp"),
            ("tag", " ovpn-udp ", "ovpn-udp"),
            ("tag", "-leading.is.ok_", "-leading.is.ok_"),
            ("keepalive", " 30 120 ", "30 120"),
            ("keepalive", "", "10 60"),
            ("keepalive", None, "10 60"),
            ("network", " 10.8.0.0/24 ", "10.8.0.0/24"),
            ("dns_servers", [" 1.1.1.1 ", "2001:db8::1"], ["1.1.1.1", "2001:db8::1"]),
        ],
    )
    def test_normalises_the_way_the_node_does_before_comparing(self, field, raw, stored):
        core = OpenVPNConfig(_config([_instance(**{field: raw})]))

        instance = core["instances"][0]
        assert instance[field] == stored
        assert node_accepts_config(json.loads(core.to_str()) | {"pki": _plain_pki()}) == ""

    def test_defaults_are_written_out_so_the_node_and_the_panel_render_the_same_server(self):
        instance = OpenVPNConfig(_config([_instance()]))["instances"][0]

        assert set(instance) == {
            "tag",
            "protocol",
            "port",
            "network",
            "cipher",
            "auth",
            "keepalive",
            "max_clients",
            "dns_servers",
            "redirect_gateway",
            "tun_mtu",
            "client_to_client",
            "tcp_nodelay",
            "reneg_sec",
            "sndbuf",
            "rcvbuf",
            "verb",
            "tls_version_min",
            "tls_groups",
        }
        assert instance["cipher"] == "AES-256-GCM" and instance["auth"] == "SHA256"
        # The server-side settings are written out too, each at its default: the node refuses a field it
        # does not know and writes the ones it knows, so both sides must agree on every one of them.
        assert instance["client_to_client"] is False
        assert instance["tcp_nodelay"] is None  # not set: the node writes tcp-nodelay unless turned off
        assert instance["reneg_sec"] == 0 and instance["sndbuf"] == 0 and instance["rcvbuf"] == 0
        assert instance["verb"] == 0  # 0 means the node's own default (3)
        assert instance["tls_version_min"] == "" and instance["tls_groups"] == []


class TestConfigRejects:
    @pytest.mark.parametrize(
        "field, value",
        [
            ("cipher", "BF-CBC"),
            ("cipher", "none"),
            ("cipher", "aes-256-gcm"),
            ("cipher", "AES-256-GCM\nscript-security 2"),
            ("cipher", 256),
            ("auth", "SHA1"),
            ("auth", "MD5"),
            ("auth", "sha256"),
            ("auth", "SHA256\nup /tmp/x"),
            ("protocol", "udp-server"),
            ("protocol", "tcp-client"),
            ("protocol", "icmp"),
            ("tag", "ovpn udp"),
            ("tag", "a\nb"),
            ("tag", "a/b"),
            ("tag", "a:b"),
            ("tag", "a;b"),
            ("tag", ""),
            ("tag", "x" * 65),
            ("tag", 7),
            ("port", 0),
            ("port", 65536),
            ("port", -1),
            ("port", "1194"),
            ("port", 1194.0),
            ("port", True),
            ("network", "10.8.0.1/24"),
            ("network", "10.8.0.0/23"),
            ("network", "10.8.0.0/31"),
            ("network", "fd00::/64"),
            ("network", "10.8.0.0"),
            ("network", 24),
            ("keepalive", "10"),
            ("keepalive", "60 10"),
            ("keepalive", "0 60"),
            ("keepalive", "10 0"),
            ("keepalive", "a b"),
            ("keepalive", "10 60 5"),
            ("keepalive", ["10", "60"]),
            ("tun_mtu", 575),
            ("tun_mtu", 9001),
            ("tun_mtu", -1),
            ("tun_mtu", 1500.0),
            ("tun_mtu", "1500"),
            ("max_clients", -1),
            ("max_clients", 1.5),
            ("max_clients", "10"),
            ("max_clients", True),
            ("dns_servers", ["not-an-ip"]),
            ("dns_servers", ["8.8.8.8\nscript-security 2"]),
            ("client_to_client", "yes"),
            ("client_to_client", 1),
            ("tcp_nodelay", "true"),
            ("tcp_nodelay", 0),
            ("reneg_sec", -1),
            ("reneg_sec", 86401),
            ("reneg_sec", "3600"),
            ("sndbuf", 1),
            ("sndbuf", 1 << 25),
            ("sndbuf", 1.5),
            ("rcvbuf", 65535),
            ("verb", 12),
            ("verb", -1),
            ("verb", True),
            ("tls_version_min", "1.0"),
            ("tls_version_min", "1.3-or-1.2"),
            ("tls_version_min", ["1.2"]),
            ("tls_groups", "secp384r1"),
            ("tls_groups", ["secp384r1;drop"]),
            ("tls_groups", ["bogus-curve"]),
            ("tls_groups", [13]),
            ("dns_servers", "8.8.8.8"),
            ("dns_servers", [8808]),
            ("dns_servers", ["8.8.8.8:53"]),
            ("redirect_gateway", "yes"),
            ("redirect_gateway", 1),
            ("redirect_gateway", "true"),
        ],
    )
    def test_rejects_every_field_outside_the_node_contract(self, field, value):
        with pytest.raises((ValueError, TypeError)):
            OpenVPNConfig(_config([_instance(**{field: value})]))

    def test_an_injection_attempt_is_refused_here_and_would_be_by_the_node(self):
        attempts = [
            {"cipher": "AES-256-GCM\nscript-security 2"},
            {"tag": "a\nscript-security 2"},
            {"network": "10.8.0.0/24\nscript-security 2"},
        ]
        for attempt in attempts:
            with pytest.raises((ValueError, TypeError)):
                OpenVPNConfig(_config([_instance(**attempt)]))
            assert node_accepts_config({"instances": [_instance(**attempt)], "pki": _plain_pki()}) != ""

    def test_rejects_unknown_fields_like_the_node_does(self):
        with pytest.raises(ValueError, match=r"instances\[0\]\.script-security"):
            OpenVPNConfig(_config([_instance(**{"script-security": 2})]))

    def test_rejects_top_level_fields_the_node_does_not_know(self):
        with pytest.raises(ValueError, match="management"):
            OpenVPNConfig(_config(management="127.0.0.1 7505"))

    def test_rejects_a_missing_or_empty_instance_list(self):
        for config in (
            {"pki": _sealed_pki()},
            {"instances": {}, "pki": _sealed_pki()},
            {"instances": [], "pki": _sealed_pki()},
        ):
            with pytest.raises((ValueError, TypeError)):
                OpenVPNConfig(config)

    def test_rejects_more_than_sixteen_instances(self):
        instances = [_instance(tag=f"i{n}", port=1194 + n, network=f"10.{n}.0.0/24") for n in range(MAX_INSTANCES + 1)]

        with pytest.raises(ValueError, match=str(MAX_INSTANCES)):
            OpenVPNConfig(_config(instances))

    def test_accepts_sixteen_instances(self):
        instances = [_instance(tag=f"i{n}", port=1194 + n, network=f"10.{n}.0.0/24") for n in range(MAX_INSTANCES)]

        assert len(OpenVPNConfig(_config(instances)).inbounds) == MAX_INSTANCES

    def test_rejects_duplicate_tags(self):
        with pytest.raises(ValueError, match="tag"):
            OpenVPNConfig(_config([_instance(), _instance(port=1195)]))

    def test_rejects_duplicate_ports_even_across_protocols(self):
        with pytest.raises(ValueError, match="port"):
            OpenVPNConfig(_config([_instance(), _instance(tag="b", protocol="tcp")]))

    def test_rejects_overlapping_networks(self):
        with pytest.raises(ValueError, match="overlap"):
            OpenVPNConfig(_config([_instance(), _instance(tag="b", port=1195, network="10.8.0.0/25")]))

    def test_rejects_xray_only_excludes_and_fallbacks(self):
        with pytest.raises(ValueError, match="exclude_inbound_tags"):
            OpenVPNConfig(_config(), exclude_inbound_tags={"x"})
        with pytest.raises(ValueError, match="fallbacks_inbound_tags"):
            OpenVPNConfig(_config(), fallbacks_inbound_tags={"x"})

    def test_rejects_a_pki_with_a_missing_or_malformed_piece(self):
        good = _sealed_pki()
        broken = [{k: v for k, v in good.items() if k != field} for field in _PKI_FIELDS]
        broken += [
            good | {"ca_cert": good["server_cert"] + good["ca_cert"]},
            good | {"server_cert": "not a certificate"},
            good | {"server_key": _plain_pki()["server_key"]},
            good | {"tls_crypt_key": good["tls_crypt_key"].replace("V1", "V2")},
            good | {"tls_crypt_key": ""},
            good | {"extra": "x"},
        ]
        for pki in broken:
            with pytest.raises((ValueError, TypeError)):
                OpenVPNConfig(_config(pki=pki))

    @pytest.mark.parametrize("protocol", ["udp", "tcp"])
    def test_every_valid_instance_passes_the_node_validator(self, protocol):
        config = _config([_instance(protocol=protocol)], pki=_plain_pki())

        assert node_accepts_config(config) == ""
        OpenVPNConfig(config | {"pki": _sealed_pki()})  # the same shape, sealed, is accepted by the panel


class TestStoredForm:
    def test_the_stored_form_holds_the_server_key_sealed_and_never_the_pem(self, store):
        plain = _plain_pki()
        core = OpenVPNConfig(_config(pki=_sealed_pki(store) | {"server_key": store.seal(plain["server_key"])}))

        stored = json.dumps(core.to_json())
        sealed = json.loads(core.to_str())["pki"]["server_key"]

        assert "EC PRIVATE KEY" not in stored
        assert plain["server_key"] not in stored
        assert store.open(sealed) == plain["server_key"]
        assert sealed != plain["server_key"]

    def test_to_str_is_the_stored_form_and_to_json_wraps_it(self, store):
        core = OpenVPNConfig(_config(pki=_sealed_pki(store)))

        assert json.loads(core.to_str()) == dict(core)
        document = core.to_json()
        assert document["type"] == CoreType.openvpn
        assert document["config"] == dict(core)
        assert document["exclude_inbound_tags"] == []
        assert document["fallbacks_inbound_tags"] == []
        assert document["inbounds"] == ["ovpn-udp"]
        assert set(document["inbounds_by_tag"]) == {"ovpn-udp"}

    def test_from_json_round_trips_without_validating(self, store):
        core = OpenVPNConfig(_config(pki=_sealed_pki(store)))

        restored = OpenVPNConfig.from_json(json.loads(json.dumps(core.to_json())))

        assert restored.inbounds == core.inbounds
        assert restored.inbounds_by_tag == core.inbounds_by_tag
        assert dict(restored) == dict(core)

    def test_the_pki_is_not_part_of_the_inbound_metadata(self, store):
        core = OpenVPNConfig(_config(pki=_sealed_pki(store)))

        assert "pki" not in core.inbounds_by_tag["ovpn-udp"]
        assert "server_key" not in core.inbounds_by_tag["ovpn-udp"]


class TestNodeConfig:
    async def test_the_node_receives_the_server_key_opened(self, store):
        core = OpenVPNConfig(_config(pki=_sealed_pki(store)))

        sent = json.loads(node_config(core, store))

        assert _PEM_KEY.fullmatch(sent["pki"]["server_key"])
        assert sent["pki"]["server_key"].startswith("-----BEGIN EC PRIVATE KEY-----")
        assert node_accepts_config(sent) == ""

    async def test_the_node_payload_equals_the_stored_form_except_for_the_key(self, store):
        core = OpenVPNConfig(_config(pki=_sealed_pki(store)))

        sent = json.loads(node_config(core, store))
        stored = json.loads(core.to_str())

        # ...and the server-side settings the admin left alone are not sent (see
        # test_a_node_from_before_the_server_settings_accepts_what_an_untouched_core_sends).
        assert {k: v for k, v in sent.items() if k != "pki" and k != "instances"} == {
            k: v for k, v in stored.items() if k != "pki" and k != "instances"
        }
        for sent_instance, stored_instance in zip(sent["instances"], stored["instances"], strict=True):
            assert sent_instance == {k: v for k, v in stored_instance.items() if k in sent_instance}
            assert set(stored_instance) - set(sent_instance) <= set(_UNSET_SERVER_SETTINGS)
        assert sent["pki"] | {"server_key": stored["pki"]["server_key"]} == stored["pki"]

    async def test_nothing_but_the_server_key_is_unsealed(self, store):
        core = OpenVPNConfig(_config(pki=_sealed_pki(store)))

        sent = json.loads(node_config(core, store))

        assert sent["pki"]["ca_cert"] == core["pki"]["ca_cert"]

    async def test_a_sealed_key_from_another_installation_cannot_be_sent(self):
        core = OpenVPNConfig(_config(pki=_sealed_pki(OpenVPNKeyStore("a" * 64))))

        with pytest.raises(SealedKeyError, match="cannot be opened"):
            node_config(core, OpenVPNKeyStore("b" * 64))

    # --- a node from before the server-side settings (2e7debc) must still be startable ---

    async def test_a_node_from_before_the_server_settings_accepts_what_an_untouched_core_sends(self, store):
        """The client installed a node from the earlier release and then upgraded only the panel: its
        node refuses a field it does not know, so a core nobody touched sends none of the new ones."""
        core = OpenVPNConfig(_config(pki=_sealed_pki(store)))

        sent = json.loads(node_config(core, store))

        assert old_node_accepts_config(sent) == ""
        assert node_accepts_config(sent) == ""
        for field in (
            "client_to_client",
            "tcp_nodelay",
            "reneg_sec",
            "sndbuf",
            "rcvbuf",
            "verb",
            "tls_version_min",
            "tls_groups",
        ):
            assert field not in sent["instances"][0], field

    async def test_a_server_setting_the_admin_did_set_is_sent(self, store):
        """A setting the admin chose is the point of the feature: it is sent, and a node too old for it
        says so in its own words rather than being sent something behind the admin's back."""
        core = OpenVPNConfig(
            _config([_instance(reneg_sec=7200, tcp_nodelay=False, tls_groups=["X25519"])], pki=_sealed_pki(store))
        )

        sent = json.loads(node_config(core, store))

        assert sent["instances"][0]["reneg_sec"] == 7200
        assert sent["instances"][0]["tcp_nodelay"] is False
        assert sent["instances"][0]["tls_groups"] == ["X25519"]
        assert node_accepts_config(sent) == ""
        assert old_node_accepts_config(sent).startswith("openvpn config: json: unknown field")
        assert "reneg_sec" in old_node_accepts_config(sent)

    async def test_turning_tcp_nodelay_off_is_sent_and_leaving_it_alone_is_not(self, store):
        """tcp-nodelay is on by default on the new node, and not a directive at all on the old one. Left
        alone it is not sent, so both nodes do what they do; turned off it is sent, so the new node stops
        writing it."""
        untouched = json.loads(node_config(OpenVPNConfig(_config(pki=_sealed_pki(store))), store))
        turned_off = json.loads(
            node_config(OpenVPNConfig(_config([_instance(tcp_nodelay=False)], pki=_sealed_pki(store))), store)
        )

        assert "tcp_nodelay" not in untouched["instances"][0]
        assert turned_off["instances"][0]["tcp_nodelay"] is False
