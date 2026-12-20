import io
import re
import zipfile

from app.models.subscription import SubscriptionInboundData

# The two ways a client can receive the credentials. OpenVPN 2.4 and 2.5, which OpenWrt ships, refuse an inline
# "<auth-user-pass>" block with "is not expected to be inline"; OpenVPN 3, OpenVPN Connect and 2.6+ take it, and
# only that form is one file, which is what a VPN app imports from a URL.
INLINE_VARIANT = "inline"
SPLIT_VARIANT = "split"
VARIANTS = (INLINE_VARIANT, SPLIT_VARIANT)
OPENVPN_TRANSPORTS = ("udp", "tcp")

# The credentials file of the split variant: the same name as the .ovpn, so the two travel together. The name
# is relative, so the two files must sit in the folder OpenVPN is started from.
AUTH_FILE_SUFFIX = ".auth.txt"


def auth_file_for(config_name: str) -> str:
    """The credentials file a ``.ovpn`` points at: the same name, so the two travel together."""
    return config_name.removesuffix(".ovpn") + AUTH_FILE_SUFFIX


# A remote is "remote <address> <port> <proto>", and the address is written as one bare token: no
# whitespace, and nothing that could open a quote, start a comment or begin another directive.
_REMOTE_ADDRESS = re.compile(r"^[A-Za-z0-9.:_-]+$")


def _single_line(value, what: str) -> str:
    if not isinstance(value, str) or not value or any(char in value for char in "\r\n\x00"):
        raise ValueError(f"the OpenVPN {what} would break the client config")
    return value


def _inline_credentials(username: str, password: str) -> list[str]:
    """The credentials as an inline block. The block ends at its closing tag, so neither line may carry one."""
    for value, what in ((username, "username"), (password, "password")):
        if re.search(r"</?auth-user-pass", value, re.IGNORECASE):
            raise ValueError(f"the OpenVPN {what} would close the inline block early")
    return ["<auth-user-pass>", username, password, "</auth-user-pass>"]


def _pem_block(value: str, directive: str) -> str:
    """One PEM block and nothing else: the inline form ends at the first closing tag, so a second block
    or trailing text would be read as config directives."""
    if not isinstance(value, str) or not value.strip() or "\x00" in value:
        raise ValueError(f"the OpenVPN {directive} block would break the client config")
    body = value.strip()
    lines = body.splitlines()
    begins = [line for line in lines if line.startswith("-----BEGIN ")]
    if len(begins) != 1 or lines[0] != begins[0] or not lines[-1].startswith("-----END "):
        raise ValueError(f"the OpenVPN {directive} block must hold exactly one PEM block")
    label = begins[0][len("-----BEGIN ") : -len("-----")]
    if lines[-1] != f"-----END {label}-----":
        raise ValueError(f"the OpenVPN {directive} block must hold exactly one PEM block")
    if f"</{directive}>" in body:
        raise ValueError(f"the OpenVPN {directive} block would close its inline block early")
    return body


def _single_port(port) -> int:
    """The one port a host was resolved to. A list is what the host data holds before share.py picks one."""
    if isinstance(port, list):
        if len(port) != 1:
            raise ValueError("an OpenVPN remote needs exactly one port")
        port = port[0]
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("the OpenVPN host port must be an integer between 1 and 65535")
    return port


def _validate(remotes: list[tuple[str, int]], protocol: str) -> None:
    if protocol not in OPENVPN_TRANSPORTS:
        raise ValueError("an OpenVPN client config carries one transport, udp or tcp")
    if not remotes:
        raise ValueError("an OpenVPN client config needs at least one remote")
    for address, port in remotes:
        # The address is an admin's host value; anything that is not one bare token is refused.
        if not _REMOTE_ADDRESS.fullmatch(address):
            raise ValueError(f"the OpenVPN host address {address!r} is not a valid remote")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("the OpenVPN host port must be an integer between 1 and 65535")


def _client_lines(*, protocol: str, cipher: str, auth: str, tun_mtu: int) -> list[str]:
    """The directives every profile starts with.

    Cipher, auth and tun MTU are written because the server does not push them and both ends must agree; DNS
    and redirect-gateway are pushed by the server, so they are not repeated.
    """
    # auth-nocache: the client asks for the credentials again rather than keeping them in memory.
    lines = [
        "client",
        "dev tun",
        "nobind",
        "remote-cert-tls server",
        "auth-nocache",
        f"proto {protocol}",
        f"cipher {cipher}",
        f"auth {auth}",
    ]
    if tun_mtu:
        lines.append(f"tun-mtu {tun_mtu}")
    lines.append("verb 3")
    return lines


def _connection_blocks(remotes: list[tuple[str, int]], protocol: str) -> list[str]:
    """``<connection>`` blocks, which an OpenVPN client tries in order and fails over between on its own."""
    lines: list[str] = []
    for address, port in remotes:
        lines += ["", "<connection>", f"remote {address} {port} {protocol}", "</connection>"]
    return lines


def _pem_blocks(ca_cert: str, tls_crypt_key: str) -> list[str]:
    lines: list[str] = []
    for directive, block in (("ca", ca_cert), ("tls-crypt", tls_crypt_key)):
        lines += ["", f"<{directive}>", _pem_block(block, directive), f"</{directive}>"]
    return lines


def render_ovpn(
    *,
    protocol: str,
    remotes: list[tuple[str, int]],
    cipher: str,
    auth: str,
    tun_mtu: int,
    ca_cert: str,
    tls_crypt_key: str,
    auth_file: str,
) -> str:
    """One client config of the split variant, for one transport protocol: the credentials in a file beside it.

    Kept exactly as first released: ``<connection>`` blocks come before ``<ca>`` and ``<tls-crypt>``, which
    OpenVPN reports as "ignored by previous <connection> blocks". The one-file profile puts them right.
    """
    _validate(remotes, protocol)
    if not re.fullmatch(r"[A-Za-z0-9._-]+", auth_file):
        raise ValueError("the OpenVPN auth file name must be a plain file name")

    lines = _client_lines(protocol=protocol, cipher=cipher, auth=auth, tun_mtu=tun_mtu)
    lines += _connection_blocks(remotes, protocol)
    lines += _pem_blocks(ca_cert, tls_crypt_key)
    lines += ["", f"auth-user-pass {auth_file}"]
    return "\n".join(lines) + "\n"


def render_ovpn_inline(
    *,
    protocol: str,
    remotes: list[tuple[str, int]],
    cipher: str,
    auth: str,
    tun_mtu: int,
    ca_cert: str,
    tls_crypt_key: str,
    username: str,
    password: str,
) -> str:
    """One client config of the inline variant: a single file, the credentials inside it.

    Every option a ``<connection>`` block inherits precedes the blocks. OpenVPN applies to those blocks only
    what comes before the first one, so ``<ca>`` and ``<tls-crypt>`` cannot follow them.
    """
    _validate(remotes, protocol)

    lines = _client_lines(protocol=protocol, cipher=cipher, auth=auth, tun_mtu=tun_mtu)
    lines += _pem_blocks(ca_cert, tls_crypt_key)
    lines += _connection_blocks(remotes, protocol)
    lines += ["", *_inline_credentials(username, password)]
    return "\n".join(lines) + "\n"


def _credentials(settings: dict) -> tuple[str, str]:
    username = _single_line(settings.get("username"), "username")
    password = _single_line(settings.get("password"), "password")
    if not username.strip() or not password.strip():
        raise ValueError("the OpenVPN credentials are incomplete")
    return username, password


def _by_protocol(
    remotes: list[tuple[str, SubscriptionInboundData]],
) -> tuple[dict[str, list[tuple[str, int]]], dict[str, SubscriptionInboundData]]:
    """The remotes grouped by transport, each with the inbound whose server settings the profile repeats."""
    by_protocol: dict[str, list[tuple[str, int]]] = {}
    first_by_protocol: dict[str, SubscriptionInboundData] = {}
    for address, inbound in remotes:
        if inbound.protocol != "openvpn" or not inbound.openvpn_ca_cert or not inbound.openvpn_tls_crypt_key:
            continue
        by_protocol.setdefault(inbound.network, []).append((address, _single_port(inbound.port)))
        first_by_protocol.setdefault(inbound.network, inbound)
    return by_protocol, first_by_protocol


def openvpn_files(remotes: list[tuple[str, SubscriptionInboundData]], settings: dict) -> dict[str, str]:
    """The split variant: one ``.ovpn`` per transport and the auth file they point at.

    Each entry of ``remotes`` is the address a host was resolved to and its inbound with a single port.
    ``settings`` is the user's ``openvpn`` proxy settings; only that user's username and password are
    written, and only into the auth file.
    """
    username, password = _credentials(settings)
    by_protocol, first_by_protocol = _by_protocol(remotes)

    files: dict[str, str] = {}
    for protocol, peers in by_protocol.items():
        inbound = first_by_protocol[protocol]
        config_name = f"openvpn-{protocol}.ovpn"
        files[config_name] = render_ovpn(
            protocol=protocol,
            remotes=peers,
            cipher=inbound.openvpn_cipher,
            auth=inbound.openvpn_auth,
            tun_mtu=inbound.openvpn_tun_mtu,
            ca_cert=inbound.openvpn_ca_cert,
            tls_crypt_key=inbound.openvpn_tls_crypt_key,
            auth_file=auth_file_for(config_name),
        )
        # Each .ovpn points at its own file, so extracting only one of the pair still works.
        files[auth_file_for(config_name)] = f"{username}\n{password}\n"
    return files


def openvpn_profile(
    remotes: list[tuple[str, SubscriptionInboundData]], settings: dict, *, protocol: str = "udp"
) -> str:
    """The inline variant for one transport: one ``.ovpn`` with the user's credentials in it, or nothing.

    An unknown transport, one the user has no host on, or a user without credentials all yield ``""``, so
    the caller answers 404 rather than an empty file a VPN app would reject.
    """
    if protocol not in OPENVPN_TRANSPORTS:
        raise ValueError("an OpenVPN client config carries one transport, udp or tcp")
    username, password = _credentials(settings)
    by_protocol, first_by_protocol = _by_protocol(remotes)
    if protocol not in by_protocol:
        return ""
    inbound = first_by_protocol[protocol]
    return render_ovpn_inline(
        protocol=protocol,
        remotes=by_protocol[protocol],
        cipher=inbound.openvpn_cipher,
        auth=inbound.openvpn_auth,
        tun_mtu=inbound.openvpn_tun_mtu,
        ca_cert=inbound.openvpn_ca_cert,
        tls_crypt_key=inbound.openvpn_tls_crypt_key,
        username=username,
        password=password,
    )


def zip_files(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


class OpenVPNConfiguration:
    """Collects a user's OpenVPN hosts and renders them for one transport, in one of the two variants.

    Other protocols are ignored, so a mixed group cannot put anything but this user's OpenVPN access
    into the output. ``render`` returns ``b""`` when there is nothing to serve.
    """

    def __init__(self, variant: str = INLINE_VARIANT, protocol: str = "udp"):
        if variant not in VARIANTS:
            raise ValueError(f"unknown OpenVPN variant {variant!r}")
        self.variant = variant
        self.protocol = protocol
        self.proxy_remarks: list[str] = []
        self.remotes: list[tuple[str, SubscriptionInboundData]] = []
        self.settings: dict = {}

    def add(self, remark: str, address: str, inbound: SubscriptionInboundData, settings: dict):
        if inbound.protocol != "openvpn":
            return
        self.settings = settings
        self.remotes.append((address, inbound))
        self.proxy_remarks.append(remark)

    def render(self) -> bytes:
        if not self.remotes or not (self.settings.get("username") and self.settings.get("password")):
            return b""
        if self.variant == SPLIT_VARIANT:
            files = openvpn_files(self.remotes, self.settings)
            return zip_files(files) if files else b""
        return openvpn_profile(self.remotes, self.settings, protocol=self.protocol).encode()
