"""The node's OpenVPN contract as this test suite knows it.

The values below are a snapshot of ``backend/openvpn/config.go`` on the node's ``openvpn`` branch. The
node repository is not checked out beside this one in CI, so the snapshot is what the tests run against
and ``test_node_contract_snapshot_is_current`` verifies it against the real source wherever that source
is available: set ``PASARGUARD_NODE_DIR`` or keep the node checkout beside this repository.
"""

import os
import re
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
NODE_CONFIG_GO = (
    Path(os.environ.get("PASARGUARD_NODE_DIR") or _REPO_ROOT.parent / "pasarguard-node-dev")
    / "backend"
    / "openvpn"
    / "config.go"
)

# --- snapshot of the node's allow-lists (allowedCiphers / allowedAuths) ---
NODE_ALLOWED_CIPHERS = ("AES-256-GCM", "AES-128-GCM", "CHACHA20-POLY1305")
NODE_ALLOWED_AUTHS = ("SHA256", "SHA384", "SHA512")
# --- snapshot of the node's bounds (const block) ---
NODE_MIN_TUN_MTU = 576
NODE_MAX_TUN_MTU = 9000
NODE_MIN_PREFIX_BITS = 24
NODE_MAX_PREFIX_BITS = 30
NODE_MAX_INSTANCES = 16
NODE_TAG_PATTERN = r"^[A-Za-z0-9_.-]{1,64}$"
# --- the server-side settings (node 2e7debc) ---
NODE_ALLOWED_TLS_VERSIONS_MIN = ("1.2", "1.3")
NODE_ALLOWED_TLS_GROUPS = (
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
NODE_MAX_RENEG_SEC = 86400
NODE_MIN_SOCKET_BUFFER = 65536
NODE_MAX_SOCKET_BUFFER = 16777216  # 1 << 24 in the node's source


def _read_node_source() -> str | None:
    if not NODE_CONFIG_GO.is_file():
        return None
    return NODE_CONFIG_GO.read_text(encoding="utf-8")


def node_source_available() -> bool:
    return _read_node_source() is not None


def _string_list(source: str, name: str) -> tuple[str, ...]:
    match = re.search(rf"{name}\s*=\s*\[\]string\{{([^}}]*)\}}", source)
    if match is None:
        raise AssertionError(f"{name} not found in {NODE_CONFIG_GO}")
    return tuple(re.findall(r'"([^"]*)"', match.group(1)))


def _int_const(source: str, name: str) -> int:
    match = re.search(rf"^\s*{name}\s*=\s*(\d+)", source, re.MULTILINE)
    if match is None:
        raise AssertionError(f"{name} not found in {NODE_CONFIG_GO}")
    return int(match.group(1))


def _int_expr(source: str, name: str) -> int:
    """An int constant the node writes as a shift (``1 << 24``), evaluated."""
    match = re.search(rf"^\s*{name}\s*=\s*(.+)$", source, re.MULTILINE)
    if match is None:
        raise AssertionError(f"{name} not found in {NODE_CONFIG_GO}")
    expression = match.group(1).strip()
    if not re.fullmatch(r"[0-9\s<]+", expression):
        raise AssertionError(f"{name} = {expression!r} is not a plain int or shift")
    return eval(expression.replace("<<", "<<"))


def node_contract_from_source() -> dict:
    """The allow-lists and bounds exactly as the node's source declares them."""
    source = _read_node_source()
    assert source is not None, f"node source not found at {NODE_CONFIG_GO}"
    return {
        "ciphers": _string_list(source, "allowedCiphers"),
        "auths": _string_list(source, "allowedAuths"),
        "min_tun_mtu": _int_const(source, "minTunMTU"),
        "max_tun_mtu": _int_const(source, "maxTunMTU"),
        "min_prefix_bits": _int_const(source, "minPrefixBits"),
        "max_prefix_bits": _int_const(source, "maxPrefixBits"),
        "max_instances": _int_const(source, "maxInstances"),
        "tls_versions_min": _string_list(source, "allowedTLSVersionsMin"),
        "tls_groups": _string_list(source, "allowedTLSGroups"),
        "max_reneg_sec": _int_const(source, "maxRenegSec"),
        "min_socket_buffer": _int_const(source, "minSocketBuffer"),
        # the node writes this one as a shift; read the shifted amount and compute it
        "max_socket_buffer": _int_expr(source, "maxSocketBuffer"),
    }


# --- the node before 2e7debc: the server-side settings did not exist, and the node refuses any field it
# does not know ("json: unknown field \"client_to_client\""). A node the client installed from the release
# before that commit is still out there, so what the panel sends must also pass THIS.
NODE_FIELDS_BEFORE_SERVER_SETTINGS = frozenset(
    {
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
    }
)


def old_node_accepts_config(config: dict) -> str:
    """``""`` when a node from before the server-side settings would accept the config: only the unknown
    fields matter here, the rest was validated the same way then."""
    if not isinstance(config, dict) or not isinstance(config.get("instances"), list):
        return "not a config"
    for index, inst in enumerate(config["instances"]):
        unknown = set(inst) - NODE_FIELDS_BEFORE_SERVER_SETTINGS
        if unknown:
            return f"openvpn config: json: unknown field {min(unknown)!r}"
    return ""


def node_accepts_config(config: dict) -> str:
    """Apply the node's validation rules to a panel config; ``""`` when the node would accept it.

    This mirrors ``NewConfig`` in ``backend/openvpn/config.go`` rule for rule for the rules that are a
    pure function of the config: it is what lets the panel's tests say "the node accepts what we send"
    without a node binary. Rules that need the running OpenVPN (key sizes, live sockets) are not here.
    """
    from ipaddress import ip_network

    try:
        if not isinstance(config, dict) or not isinstance(config.get("instances"), list):
            return "openvpn config needs at least one instance"
        unknown_top = set(config) - {"instances", "pki"}
        if unknown_top:
            return f"openvpn config: unknown field {min(unknown_top)}"
        if not 0 < len(config["instances"]) <= NODE_MAX_INSTANCES:
            return "openvpn config needs at least one instance"
        instance_fields = {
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
        tags: set[str] = set()
        ports: set[int] = set()
        networks = []
        for index, inst in enumerate(config["instances"]):
            if not isinstance(inst, dict):
                return f"instances[{index}] is null"
            unknown = set(inst) - instance_fields
            if unknown:
                return f"openvpn config: unknown field {min(unknown)}"
            tag = (inst.get("tag") or "").strip()
            if not re.fullmatch(NODE_TAG_PATTERN, tag):
                return f"instances[{index}].tag"
            if tag in tags:
                return f"duplicate instance tag {tag!r}"
            tags.add(tag)
            protocol = (inst.get("protocol") or "").strip().lower()
            if protocol not in ("udp", "tcp"):
                return f"instances[{index}].protocol"
            port = inst.get("port")
            if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
                return f"instances[{index}].port"
            if port in ports:
                return f"duplicate port {port}"
            ports.add(port)
            network = (inst.get("network") or "").strip()
            try:
                prefix = ip_network(network, strict=True)
            except ValueError:
                return f"instances[{index}].network"
            if prefix.version != 4 or not NODE_MIN_PREFIX_BITS <= prefix.prefixlen <= NODE_MAX_PREFIX_BITS:
                return f"instances[{index}].network"
            networks.append(prefix)
            cipher = (inst.get("cipher") or "").strip() or "AES-256-GCM"
            if cipher not in NODE_ALLOWED_CIPHERS:
                return f"instances[{index}].cipher"
            auth = (inst.get("auth") or "").strip() or "SHA256"
            if auth not in NODE_ALLOWED_AUTHS:
                return f"instances[{index}].auth"
            keepalive = (inst.get("keepalive") or "").strip() or "10 60"
            parts = keepalive.split()
            if len(parts) != 2 or not all(p.isdigit() and int(p) > 0 for p in parts) or int(parts[1]) < int(parts[0]):
                return f"instances[{index}].keepalive"
            max_clients = inst.get("max_clients", 0)
            if isinstance(max_clients, bool) or not isinstance(max_clients, int) or max_clients < 0:
                return f"instances[{index}].max_clients"
            tun_mtu = inst.get("tun_mtu", 0)
            if isinstance(tun_mtu, bool) or not isinstance(tun_mtu, int):
                return f"instances[{index}].tun_mtu"
            if tun_mtu != 0 and not NODE_MIN_TUN_MTU <= tun_mtu <= NODE_MAX_TUN_MTU:
                return f"instances[{index}].tun_mtu"
            for dns in inst.get("dns_servers") or []:
                try:
                    from ipaddress import ip_address

                    ip_address(str(dns).strip())
                except ValueError:
                    return f"instances[{index}].dns_servers"
            redirect = inst.get("redirect_gateway", False)
            if not isinstance(redirect, bool):
                return f"instances[{index}].redirect_gateway"
            # the server-side settings (validateServerSettings in the node)
            c2c = inst.get("client_to_client", False)
            if not isinstance(c2c, bool):
                return f"instances[{index}].client_to_client"
            nodelay = inst.get("tcp_nodelay")
            if nodelay is not None and not isinstance(nodelay, bool):
                return f"instances[{index}].tcp_nodelay"
            reneg = inst.get("reneg_sec", 0)
            if isinstance(reneg, bool) or not isinstance(reneg, int) or not 0 <= reneg <= NODE_MAX_RENEG_SEC:
                return f"instances[{index}].reneg_sec"
            for name in ("sndbuf", "rcvbuf"):
                value = inst.get(name, 0)
                if (
                    isinstance(value, bool)
                    or not isinstance(value, int)
                    or (value != 0 and not NODE_MIN_SOCKET_BUFFER <= value <= NODE_MAX_SOCKET_BUFFER)
                ):
                    return f"instances[{index}].{name}"
            verb = inst.get("verb", 0)
            if isinstance(verb, bool) or not isinstance(verb, int) or not 0 <= verb <= 11:
                return f"instances[{index}].verb"
            tls_min = (inst.get("tls_version_min") or "").strip()
            if tls_min and tls_min not in NODE_ALLOWED_TLS_VERSIONS_MIN:
                return f"instances[{index}].tls_version_min"
            groups = inst.get("tls_groups") or []
            if not isinstance(groups, list):
                return f"instances[{index}].tls_groups"
            for group in groups:
                if not isinstance(group, str) or group.strip() not in NODE_ALLOWED_TLS_GROUPS:
                    return f"instances[{index}].tls_groups"
        for i, a in enumerate(networks):
            for b in networks[i + 1 :]:
                if a.overlaps(b):
                    return "networks of instances overlap"
        pki = config.get("pki")
        if not isinstance(pki, dict):
            return "openvpn config is missing pki"
        if set(pki) - {"ca_cert", "server_cert", "server_key", "tls_crypt_key"}:
            return "openvpn config: unknown field in pki"
        return _pki_error(pki)
    except (TypeError, AttributeError) as exc:  # a non-string where the node's JSON decode would already fail
        return f"malformed config: {exc}"


_PEM_BLOCK = {
    "ca_cert": ("CERTIFICATE", r"-----BEGIN CERTIFICATE-----\n.*?-----END CERTIFICATE-----\n?"),
    "server_cert": ("CERTIFICATE", r"-----BEGIN CERTIFICATE-----\n.*?-----END CERTIFICATE-----\n?"),
    "server_key": (None, r"-----BEGIN (?:EC )?PRIVATE KEY-----\n.*?-----END (?:EC )?PRIVATE KEY-----\n?"),
    "tls_crypt_key": (
        "OpenVPN Static key V1",
        r"-----BEGIN OpenVPN Static key V1-----\n.*?-----END OpenVPN Static key V1-----\n?",
    ),
}


def _pki_error(pki: dict) -> str:
    for field, (label, pattern) in _PEM_BLOCK.items():
        value = pki.get(field)
        if not isinstance(value, str):
            return f"pki.{field}"
        body = value.strip()
        matches = re.fullmatch(pattern, body, re.DOTALL)
        if matches is None:
            return f"pki.{field}"
        if label is not None and label not in body.splitlines()[0]:
            return f"pki.{field}"
        if field == "server_key" and "BEGIN RSA PRIVATE KEY" in body:
            return "pki.server_key"
    # The node parses the certificates and the key for real; here the PEM shape is what is checked.
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization

    try:
        ca = x509.load_pem_x509_certificate(pki["ca_cert"].encode())
        server = x509.load_pem_x509_certificate(pki["server_cert"].encode())
        serialization.load_pem_private_key(pki["server_key"].encode(), password=None)
    except Exception as exc:
        return f"pki does not parse: {exc}"
    if server.issuer != ca.subject:
        return "pki.server_cert is not issued by pki.ca_cert"
    return ""
