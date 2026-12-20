from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import os
import re
from copy import deepcopy
from datetime import UTC, datetime, timedelta

import commentjson
from cryptography import x509
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

from app.models.core import CoreType
from app.models.protocol import ProxyProtocol

_OPENVPN_PROTOCOLS = frozenset(("udp", "tcp"))
# The only values the panel may choose. They are the node's allow-lists (backend/openvpn/config.go):
# the node writes them into the file OpenVPN parses after matching them exactly, and refuses anything else.
ALLOWED_CIPHERS = frozenset(("AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305"))
ALLOWED_AUTHS = frozenset(("SHA256", "SHA384", "SHA512"))
DEFAULT_CIPHER = "AES-256-GCM"
DEFAULT_AUTH = "SHA256"
DEFAULT_KEEPALIVE = "10 60"
MIN_TUN_MTU = 576
MAX_TUN_MTU = 9000
MIN_PREFIX_BITS = 24
MAX_PREFIX_BITS = 30
MAX_INSTANCES = 16
# The server-side settings, with the bounds the node enforces (validateServerSettings in its config.go).
ALLOWED_TLS_VERSIONS_MIN = frozenset(("1.2", "1.3"))
# The modern groups OpenSSL knows under these names. An unknown one would fail the TLS handshake at run
# time, which is why both sides refuse it here rather than at connect.
ALLOWED_TLS_GROUPS = frozenset(
    (
        "X25519",
        "X448",
        "secp256r1",
        "secp384r1",
        "secp521r1",
        "prime256v1",
        "brainpoolP256r1",
        "brainpoolP384r1",
        "brainpoolP512r1",
    )
)
MAX_RENEG_SEC = 86400
MIN_SOCKET_BUFFER = 65536
MAX_SOCKET_BUFFER = 1 << 24
MAX_VERB = 11
# The tag is the inbound's name panel-wide and the node's tun-device and log label.
_TAG_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")
_KEEPALIVE_PATTERN = re.compile(r"^([0-9]+)\s+([0-9]+)$")
_UINT32_MAX = 4294967295
_PKI_FIELDS = ("ca_cert", "server_cert", "server_key", "tls_crypt_key")
_INSTANCE_FIELDS = frozenset(
    (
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
    )
)
_SERVER_SETTING_FIELDS = frozenset(
    (
        "client_to_client",
        "tcp_nodelay",
        "reneg_sec",
        "sndbuf",
        "rcvbuf",
        "verb",
        "tls_version_min",
        "tls_groups",
    )
)
_CONFIG_FIELDS = frozenset(("instances", "pki"))
_PEM_CERT = re.compile(r"^-----BEGIN CERTIFICATE-----\n[A-Za-z0-9+/=\s]+-----END CERTIFICATE-----\n?$")
_PEM_EC_KEY = re.compile(r"^-----BEGIN EC PRIVATE KEY-----\n[A-Za-z0-9+/=\s]+-----END EC PRIVATE KEY-----\n?$")
_PEM_TLS_CRYPT = re.compile(
    r"^-----BEGIN OpenVPN Static key V1-----\n(?:[0-9a-f]{32}\n){16}-----END OpenVPN Static key V1-----\n?$"
)
_SEALED_KEY_PREFIX = "sealed:"
# The server key is stored sealed. This label is what the Fernet token is wrapped in so a stored value
# is recognisable as sealed rather than as a PEM block that lost its header.
_SEALED_KEY_PATTERN = re.compile(r"^sealed:[A-Za-z0-9_=-]+$")
_CERTIFICATE_LIFETIME = timedelta(days=3650)
_CERTIFICATE_BACKDATE = timedelta(days=1)
_SERVER_COMMON_NAME = "server"


class SealedKeyError(ValueError):
    """A stored server key that is not sealed, or that this installation cannot open."""


class OpenVPNKeyStore:
    """Seals and opens the OpenVPN server key with a key derived from the panel's JWT secret.

    Fernet gives the token integrity as well as confidentiality: a token cut short or edited is refused
    when it is opened, not turned into a different key. The JWT secret never leaves the database in
    plaintext form for this purpose; only this derived key is held in memory.
    """

    def __init__(self, secret: str):
        if not isinstance(secret, str) or len(secret) < 32:
            raise ValueError("OpenVPN key store needs the panel secret of at least 32 characters")
        self._fernet = Fernet(
            base64.urlsafe_b64encode(hashlib.sha256(b"openvpn-server-key:" + secret.encode()).digest())
        )

    def seal(self, server_key: str) -> str:
        if not server_key.startswith("-----BEGIN"):
            raise SealedKeyError("only a PEM server key can be sealed")
        return _SEALED_KEY_PREFIX + self._fernet.encrypt(server_key.encode()).decode()

    def open(self, token: str) -> str:
        if not token.startswith(_SEALED_KEY_PREFIX):
            raise SealedKeyError("the stored OpenVPN server key is not sealed")
        try:
            return self._fernet.decrypt(token[len(_SEALED_KEY_PREFIX) :].encode()).decode()
        except Exception as exc:
            # InvalidToken carries no key material, so chaining it is safe and keeps the cause visible.
            raise SealedKeyError("the stored OpenVPN server key cannot be opened") from exc


def generate_openvpn_pki() -> dict[str, str]:
    """A fresh CA, server certificate, server key and tls-crypt key, as the four PEM blocks the node embeds.

    The CA's private key exists only inside this function: it is never returned, so it cannot be stored
    or sent anywhere. There are no per-user certificates, so nothing ever has to be signed later.
    """
    now = datetime.now(UTC)
    ca_key = ec.generate_private_key(ec.SECP384R1())
    ca_name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PasarGuard OpenVPN CA")])
    ca_cert = (
        x509.CertificateBuilder()
        .subject_name(ca_name)
        .issuer_name(ca_name)
        .public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _CERTIFICATE_BACKDATE)
        .not_valid_after(now + _CERTIFICATE_LIFETIME)
        .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA384())
    )

    server_key = ec.generate_private_key(ec.SECP384R1())
    server_cert = (
        x509.CertificateBuilder()
        .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, _SERVER_COMMON_NAME)]))
        .issuer_name(ca_name)
        .public_key(server_key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - _CERTIFICATE_BACKDATE)
        .not_valid_after(now + _CERTIFICATE_LIFETIME)
        # A CN alone is not a valid identity for modern TLS clients; the SAN is what they verify.
        .add_extension(x509.SubjectAlternativeName([x509.DNSName(_SERVER_COMMON_NAME)]), critical=False)
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
        .add_extension(
            x509.KeyUsage(
                digital_signature=True,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=True,
                key_cert_sign=False,
                crl_sign=False,
                encipher_only=False,
                decipher_only=False,
            ),
            critical=True,
        )
        .sign(ca_key, hashes.SHA384())
    )

    return {
        "ca_cert": ca_cert.public_bytes(serialization.Encoding.PEM).decode(),
        "server_cert": server_cert.public_bytes(serialization.Encoding.PEM).decode(),
        # SEC1 ("EC PRIVATE KEY"): one of the two encodings the node accepts, and the one OpenVPN loads.
        "server_key": server_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.TraditionalOpenSSL,
            encryption_algorithm=serialization.NoEncryption(),
        ).decode(),
        "tls_crypt_key": _tls_crypt_key(),
    }


def _tls_crypt_key() -> str:
    """The exact layout of ``openvpn --genkey secret``: 256 random bytes as 16 lines of 32 hex characters."""
    hex_key = os.urandom(256).hex()
    lines = [hex_key[start : start + 32] for start in range(0, len(hex_key), 32)]
    return "-----BEGIN OpenVPN Static key V1-----\n" + "\n".join(lines) + "\n-----END OpenVPN Static key V1-----\n"


def _unknown_fields(value: dict, allowed: frozenset[str], where: str) -> str | None:
    extra = sorted(set(value) - allowed)
    return f"{where}.{extra[0]}" if extra else None


def _integer(field: str, value, *, minimum: int, maximum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise TypeError(f"{field} must be an integer between {minimum} and {maximum}")
    if not minimum <= value <= maximum:
        raise ValueError(f"{field} must be an integer between {minimum} and {maximum}, got {value}")
    return value


def _choice(field: str, value, allowed: frozenset[str], default: str) -> str:
    if value is None:
        return default
    if not isinstance(value, str):
        raise TypeError(f"{field} must be one of {', '.join(sorted(allowed))}")
    value = value.strip()
    if not value:
        return default
    # No case folding: the node compares the string exactly, and so does OpenVPN.
    if value not in allowed:
        raise ValueError(f"{field} must be one of {', '.join(sorted(allowed))}, got {value!r}")
    return value


def _validate_tag(field: str, value) -> str:
    if not isinstance(value, str):
        raise TypeError(f"{field} must be 1..64 characters from [A-Za-z0-9_.-]")
    value = value.strip()
    if not _TAG_PATTERN.fullmatch(value):
        raise ValueError(f"{field} must be 1..64 characters from [A-Za-z0-9_.-], got {value!r}")
    return value


def _validate_network(field: str, value) -> ipaddress.IPv4Network:
    if not isinstance(value, str):
        raise TypeError(f"{field} must be an IPv4 CIDR such as 10.8.0.0/24")
    try:
        network = ipaddress.ip_network(value.strip(), strict=True)
    except ValueError as exc:
        raise ValueError(f"{field} must be an IPv4 CIDR such as 10.8.0.0/24, got {value!r}") from exc
    if network.version != 4:
        raise ValueError(f"{field} must be an IPv4 CIDR (IPv6 is not supported), got {value!r}")
    if not MIN_PREFIX_BITS <= network.prefixlen <= MAX_PREFIX_BITS:
        raise ValueError(
            f"{field} must have between {MIN_PREFIX_BITS} and {MAX_PREFIX_BITS} prefix bits, got /{network.prefixlen}"
        )
    return network


def _validate_keepalive(field: str, value) -> str:
    if value is None:
        return DEFAULT_KEEPALIVE
    if not isinstance(value, str):
        raise TypeError(f'{field} must be two positive integers "<interval> <timeout>"')
    value = value.strip()
    if not value:
        return DEFAULT_KEEPALIVE
    match = _KEEPALIVE_PATTERN.fullmatch(value)
    if match is None or int(match.group(1)) <= 0 or int(match.group(2)) < int(match.group(1)):
        raise ValueError(f'{field} must be two positive integers "<interval> <timeout>", got {value!r}')
    return f"{int(match.group(1))} {int(match.group(2))}"


def _validate_dns_servers(field: str, value) -> list[str]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise TypeError(f"{field} must be a list of IP addresses")
    servers = []
    for entry in value:
        if isinstance(entry, bool) or not isinstance(entry, (str, int)):
            raise TypeError(f"{field} must be a list of IP addresses")
        text = str(entry).strip()
        try:
            # ip_address, like the node's net.ParseIP, accepts a bare address and nothing else (no CIDR, no port).
            address = ipaddress.ip_address(text)
        except ValueError:
            raise ValueError(f"{field} holds {text!r}, which is not an IP address") from None
        servers.append(address.compressed)
    return servers


def _validate_certificate(field: str, value, *, issuer: x509.Certificate | None = None) -> x509.Certificate:
    if not isinstance(value, str) or not _PEM_CERT.fullmatch(value):
        raise ValueError(f"{field} must hold exactly one CERTIFICATE block")
    try:
        certificate = x509.load_pem_x509_certificate(value.encode())
    except ValueError as exc:
        raise ValueError(f"{field} does not hold a valid certificate") from exc
    if issuer is not None and certificate.issuer != issuer.subject:
        raise ValueError(f"{field} is not issued by pki.ca_cert")
    return certificate


def _validate_plain_server_key(value) -> None:
    """The server key as the panel generates it, and as the node accepts it: an EC key in a SEC1 block."""
    if not isinstance(value, str) or not _PEM_EC_KEY.fullmatch(value):
        raise ValueError("pki.server_key must hold exactly one EC PRIVATE KEY block")
    try:
        key = serialization.load_pem_private_key(value.encode(), password=None)
    except ValueError as exc:
        raise ValueError("pki.server_key does not hold a valid private key") from exc
    if not isinstance(key, ec.EllipticCurvePrivateKey):
        raise TypeError("pki.server_key must be an EC private key; the node refuses other key types")


def openvpn_public_pki(pki: dict) -> dict[str, str]:
    """The PKI pieces a client receives: the CA, the server certificate and the tls-crypt key.

    The server key is never among them, sealed or not.
    """
    return {field: pki[field] for field in ("ca_cert", "server_cert", "tls_crypt_key")}


def seal_pki(pki: dict, key_store: OpenVPNKeyStore) -> dict[str, str]:
    """Validate a freshly generated PKI and return it in its stored form, the server key sealed.

    This is the boundary between the two shapes the PKI has: the plain one, which exists only while
    it is generated and when the node is started, and the sealed one, which is the only one stored.
    """
    if not isinstance(pki, dict) or set(pki) != set(_PKI_FIELDS):
        raise ValueError("pki must hold exactly ca_cert, server_cert, server_key and tls_crypt_key")
    ca = _validate_certificate("pki.ca_cert", pki["ca_cert"])
    _validate_certificate("pki.server_cert", pki["server_cert"], issuer=ca)
    _validate_plain_server_key(pki["server_key"])
    tls_crypt_key = pki["tls_crypt_key"]
    if not isinstance(tls_crypt_key, str) or not _PEM_TLS_CRYPT.fullmatch(tls_crypt_key):
        raise ValueError("pki.tls_crypt_key must hold exactly one OpenVPN Static key V1 block of 16 lines")
    return {**pki, "server_key": key_store.seal(pki["server_key"])}


class OpenVPNConfig(dict):
    def __init__(
        self,
        config: dict | str | None = None,
        exclude_inbound_tags: set[str] | None = None,
        fallbacks_inbound_tags: set[str] | None = None,
        skip_validation: bool = False,
    ):
        if config is None:
            config = {}
        if isinstance(config, str):
            config = commentjson.loads(config)
        if isinstance(config, dict):
            config = deepcopy(config)

        super().__init__(config)

        self._type = CoreType.openvpn
        self.exclude_inbound_tags = set(exclude_inbound_tags or set())
        self.fallbacks_inbound_tags = set(fallbacks_inbound_tags or set())
        self._inbounds: list[str] = []
        self._inbounds_by_tag: dict[str, dict] = {}

        if skip_validation:
            return

        self._validate()
        self._resolve_inbounds()

    @property
    def type(self) -> str:
        return self._type

    def _validate(self):
        if self.exclude_inbound_tags:
            raise ValueError("exclude_inbound_tags is only supported for xray cores")
        if self.fallbacks_inbound_tags:
            raise ValueError("fallbacks_inbound_tags is only supported for xray cores")
        if unknown := _unknown_fields(self, _CONFIG_FIELDS, "config"):
            raise ValueError(f"{unknown} is not supported; the node refuses any field it does not know")

        instances = self.get("instances")
        if not isinstance(instances, list):
            raise TypeError("instances must be a list of server instances")
        if not instances:
            raise ValueError("instances needs at least one server instance")
        if len(instances) > MAX_INSTANCES:
            raise ValueError(f"instances allows at most {MAX_INSTANCES} instances")

        self["instances"] = [self._validate_instance(instance, index) for index, instance in enumerate(instances)]
        self._validate_cross_instance()
        self["pki"] = self._validate_pki(self.get("pki"))

    def _validate_instance(self, instance, index: int) -> dict:
        field = f"instances[{index}]"
        if not isinstance(instance, dict):
            raise TypeError(f"{field} must be an object")
        if unknown := _unknown_fields(instance, _INSTANCE_FIELDS, field):
            raise ValueError(f"{unknown} is not supported; the node refuses any field it does not know")

        protocol = instance.get("protocol")
        if not isinstance(protocol, str):
            raise TypeError(f'{field}.protocol must be "udp" or "tcp"')
        protocol = protocol.strip().lower()
        if protocol not in _OPENVPN_PROTOCOLS:
            raise ValueError(f'{field}.protocol must be "udp" or "tcp", got {protocol!r}')

        dns_servers = _validate_dns_servers(f"{field}.dns_servers", instance.get("dns_servers"))
        redirect_gateway = instance.get("redirect_gateway", False)
        if not isinstance(redirect_gateway, bool):
            raise TypeError(f"{field}.redirect_gateway must be true or false")
        server_settings = self._validate_server_settings(field, instance)

        return {
            "tag": _validate_tag(f"{field}.tag", instance.get("tag")),
            "protocol": protocol,
            "port": _integer(f"{field}.port", instance.get("port"), minimum=1, maximum=65535),
            "network": str(_validate_network(f"{field}.network", instance.get("network"))),
            "cipher": _choice(f"{field}.cipher", instance.get("cipher"), ALLOWED_CIPHERS, DEFAULT_CIPHER),
            "auth": _choice(f"{field}.auth", instance.get("auth"), ALLOWED_AUTHS, DEFAULT_AUTH),
            "keepalive": _validate_keepalive(f"{field}.keepalive", instance.get("keepalive")),
            "max_clients": _integer(
                f"{field}.max_clients", instance.get("max_clients", 0), minimum=0, maximum=_UINT32_MAX
            ),
            "dns_servers": dns_servers,
            "redirect_gateway": redirect_gateway,
            "tun_mtu": _integer(f"{field}.tun_mtu", instance.get("tun_mtu", 0), minimum=0, maximum=MAX_TUN_MTU)
            if instance.get("tun_mtu", 0) == 0
            else _integer(f"{field}.tun_mtu", instance.get("tun_mtu"), minimum=MIN_TUN_MTU, maximum=MAX_TUN_MTU),
            **server_settings,
        }

    @staticmethod
    def _validate_server_settings(field: str, instance: dict) -> dict:
        """The server-side settings, each with the bounds the node enforces and the two lists whose values
        must be known before they are written into server.conf."""
        client_to_client = instance.get("client_to_client", False)
        if not isinstance(client_to_client, bool):
            raise TypeError(f"{field}.client_to_client must be true or false")
        tcp_nodelay = instance.get("tcp_nodelay")
        if tcp_nodelay is not None and not isinstance(tcp_nodelay, bool):
            raise TypeError(f"{field}.tcp_nodelay must be true, false or null")
        reneg_sec = _integer(f"{field}.reneg_sec", instance.get("reneg_sec", 0), minimum=0, maximum=MAX_RENEG_SEC)
        buffers = {
            name: _integer(f"{field}.{name}", instance.get(name, 0), minimum=0, maximum=MAX_SOCKET_BUFFER)
            for name in ("sndbuf", "rcvbuf")
        }
        for name, value in buffers.items():
            if value != 0 and value < MIN_SOCKET_BUFFER:
                raise ValueError(
                    f"{field}.{name} must be an integer between {MIN_SOCKET_BUFFER} and {MAX_SOCKET_BUFFER}, "
                    f"or 0 to leave it to the system, got {value}"
                )
        verb = _integer(f"{field}.verb", instance.get("verb", 0), minimum=0, maximum=MAX_VERB)
        tls_version_min = instance.get("tls_version_min")
        if tls_version_min is not None:
            tls_version_min = _choice(f"{field}.tls_version_min", tls_version_min, ALLOWED_TLS_VERSIONS_MIN, "")
        tls_groups = instance.get("tls_groups")
        if tls_groups is None:
            tls_groups = []
        if not isinstance(tls_groups, list) or not all(isinstance(group, str) for group in tls_groups):
            raise TypeError(f"{field}.tls_groups must be a list of group names")
        for group in tls_groups:
            if group.strip() not in ALLOWED_TLS_GROUPS:
                raise ValueError(
                    f"{field}.tls_groups holds {group!r}; the known groups are {', '.join(sorted(ALLOWED_TLS_GROUPS))}"
                )
        return {
            "client_to_client": client_to_client,
            # None means "not set": the node writes tcp-nodelay unless the admin turned it off.
            "tcp_nodelay": tcp_nodelay,
            "reneg_sec": reneg_sec,
            **buffers,
            "verb": verb,
            "tls_version_min": tls_version_min or "",
            "tls_groups": [group.strip() for group in tls_groups],
        }

    def _validate_cross_instance(self):
        tags: set[str] = set()
        ports: set[int] = set()
        networks: list[ipaddress.IPv4Network] = []
        for instance in self["instances"]:
            tag, port = instance["tag"], instance["port"]
            if tag in tags:
                raise ValueError(f'instances has a duplicate tag "{tag}"')
            if port in ports:
                raise ValueError(f"instances has a duplicate port {port} (instance {tag!r})")
            tags.add(tag)
            ports.add(port)
            network = ipaddress.ip_network(instance["network"])
            for other in networks:
                if network.overlaps(other):
                    raise ValueError(f'networks of instances "{other}" and "{tag}" overlap')
            networks.append(network)

    def _validate_pki(self, pki) -> dict[str, str]:
        if not isinstance(pki, dict):
            raise TypeError("pki must be an object with the panel-generated certificate material")
        if unknown := _unknown_fields(pki, frozenset(_PKI_FIELDS), "pki"):
            raise ValueError(f"{unknown} is not supported; the node refuses any field it does not know")
        for field in _PKI_FIELDS:
            if field not in pki:
                raise ValueError(f"pki.{field} is required; generate the PKI before saving the core")

        ca = _validate_certificate("pki.ca_cert", pki["ca_cert"])
        _validate_certificate("pki.server_cert", pki["server_cert"], issuer=ca)
        server_key = pki["server_key"]
        # Only the sealed form is stored. A plain key that reaches this check would end up in the
        # database and in every NATS snapshot unencrypted, so it is refused, never sealed on the fly.
        if not isinstance(server_key, str) or not _SEALED_KEY_PATTERN.fullmatch(server_key):
            raise ValueError("pki.server_key must be the sealed server key (seal_pki gives this form)")
        tls_crypt_key = pki["tls_crypt_key"]
        if not isinstance(tls_crypt_key, str) or not _PEM_TLS_CRYPT.fullmatch(tls_crypt_key):
            raise ValueError("pki.tls_crypt_key must hold exactly one OpenVPN Static key V1 block of 16 lines")
        return {field: pki[field] for field in _PKI_FIELDS}

    def _resolve_inbounds(self):
        pki = self["pki"]
        for instance in self["instances"]:
            tag = instance["tag"]
            self._inbounds.append(tag)
            # The client needs the CA and the tls-crypt key but never the server key.
            self._inbounds_by_tag[tag] = {
                "tag": tag,
                "protocol": "openvpn",
                "network": instance["protocol"],
                "tls": "tls",
                "listen_port": instance["port"],
                "port": instance["port"],
                "cipher": instance["cipher"],
                "auth": instance["auth"],
                "keepalive": instance["keepalive"],
                "tun_mtu": instance["tun_mtu"],
                "redirect_gateway": instance["redirect_gateway"],
                "dns_servers": list(instance["dns_servers"]),
                "max_clients": instance["max_clients"],
                "ca_cert": pki["ca_cert"],
                "tls_crypt_key": pki["tls_crypt_key"],
            }

    def to_str(self, **json_kwargs) -> str:
        return json.dumps(self, **json_kwargs)

    @property
    def inbounds_by_tag(self) -> dict:
        return self._inbounds_by_tag

    @property
    def inbounds(self) -> list[str]:
        return self._inbounds

    @property
    def protocols(self) -> frozenset[ProxyProtocol]:
        return frozenset((ProxyProtocol.openvpn,))

    def to_json(self) -> dict:
        return {
            "type": self.type,
            "config": dict(self),
            "exclude_inbound_tags": [],
            "fallbacks_inbound_tags": [],
            "inbounds": self.inbounds,
            "inbounds_by_tag": self.inbounds_by_tag,
        }

    @classmethod
    def from_json(cls, data: dict) -> OpenVPNConfig:
        instance = cls(config=data.get("config", {}), skip_validation=True)
        if "inbounds" in data:
            instance._inbounds = data["inbounds"]
        if "inbounds_by_tag" in data:
            instance._inbounds_by_tag = data["inbounds_by_tag"]
        return instance

    def copy(self):
        return deepcopy(self)


def node_config(core: OpenVPNConfig, key_store: OpenVPNKeyStore) -> str:
    """The config string the node is started with: the stored one, with the server key opened.

    The node needs the key as a PEM block to embed in its server config; this is the only place the
    sealed key is opened, and the result goes to the node and nowhere else.
    """
    config = dict(core)
    config["pki"] = {**config["pki"], "server_key": key_store.open(config["pki"]["server_key"])}
    config["instances"] = [_without_unset_server_settings(instance) for instance in config["instances"]]
    return json.dumps(config)


# The value each server-side setting is stored at when the admin left it alone. A setting at that value is
# left out of what is sent to the node: a node from before 2e7debc refuses a field it does not know
# ("json: unknown field \"client_to_client\""), and the node after it does the same for a field that is
# absent as for one sent at its default. So a core nobody touched starts on both, and the moment the
# admin sets a setting it is sent, and a node too old for it says so in its own words.
_UNSET_SERVER_SETTINGS = {
    "client_to_client": False,
    "tcp_nodelay": None,
    "reneg_sec": 0,
    "sndbuf": 0,
    "rcvbuf": 0,
    "verb": 0,
    "tls_version_min": "",
    "tls_groups": [],
}


def _without_unset_server_settings(instance: dict) -> dict:
    return {field: value for field, value in instance.items() if value != _UNSET_SERVER_SETTINGS.get(field, object())}
