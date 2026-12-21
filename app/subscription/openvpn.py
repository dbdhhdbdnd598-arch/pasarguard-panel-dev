import io
import json
import re
import zipfile

from app.models.host import OPENVPN_REMOTE_ADDRESS
from app.models.subscription import SubscriptionInboundData

# The two ways a client can receive the credentials. OpenVPN 2.4 and 2.5, which OpenWrt ships, refuse an inline
# "<auth-user-pass>" block with "is not expected to be inline"; OpenVPN 3, OpenVPN Connect and 2.6+ take it, and
# only that form is one file, which is what a VPN app imports from a URL.
INLINE_VARIANT = "inline"
SPLIT_VARIANT = "split"
# One file per core the user can reach, as a zip.
ALL_VARIANT = "all"
VARIANTS = (INLINE_VARIANT, SPLIT_VARIANT, ALL_VARIANT)
OPENVPN_TRANSPORTS = ("udp", "tcp")

# The credentials file of the split variant: the same name as the .ovpn, so the two travel together. The name
# is relative, so the two files must sit in the folder OpenVPN is started from.
AUTH_FILE_SUFFIX = ".auth.txt"
# What a core name may keep in a file name; anything else becomes a hyphen, as for the download file name.
_FILE_SAFE = re.compile(r"[^A-Za-z0-9._-]+")


def profile_file_stem(core_name: str) -> str:
    """The core's name as a file-name slug: lower case, file-system safe, ``openvpn`` when nothing is left."""
    stem = _FILE_SAFE.sub("-", core_name.lower()).strip("-.")
    return stem or "openvpn"


def auth_file_for(config_name: str) -> str:
    """The credentials file a ``.ovpn`` points at: the same name, so the two travel together."""
    return config_name.removesuffix(".ovpn") + AUTH_FILE_SUFFIX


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


def _check_remote(address, port, protocol: str) -> None:
    """Refuse anything OpenVPN could not read as ``remote <address> <port> <protocol>`` on one line."""
    if not isinstance(address, str) or not OPENVPN_REMOTE_ADDRESS.fullmatch(address):
        raise ValueError(f"the OpenVPN host address {address!r} is not a valid remote")
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("the OpenVPN host port must be an integer between 1 and 65535")
    if protocol not in OPENVPN_TRANSPORTS:
        raise ValueError("an OpenVPN client config carries one transport, udp or tcp")


def host_remotes(inbound: SubscriptionInboundData, addresses="") -> list[tuple[str, int, str]]:
    """Every way to reach one OpenVPN host, as ``(address, port, protocol)`` in the order the client tries
    them: every address of the host, on the host's port or its instance's listen port, over the
    instance's transport, in sorted order. Never one address picked at random: a .ovpn holds all of them
    and the OpenVPN client chooses. One host is one way in: one inbound, so one transport and one port;
    what it may have several of is addresses.

    ``addresses`` is what the pipeline hands over with the host. For an OpenVPN host that is the list of
    all of them; a single string is a caller that resolved the host to one address, and then that one is
    used. It does not check the remotes: an address may still hold ``{SERVER_IP}``, which the pipeline
    fills in before the file is written. ``_check_remote`` is what refuses what cannot be written.
    """
    port = _single_port(inbound.port)
    if isinstance(addresses, str):
        addresses = [addresses]
    return [(address, port, inbound.network) for address in sorted(addresses)]


def _validate(remotes: list[tuple[str, int]], protocol: str) -> None:
    if protocol not in OPENVPN_TRANSPORTS:
        raise ValueError("an OpenVPN client config carries one transport, udp or tcp")
    if not remotes:
        raise ValueError("an OpenVPN client config needs at least one remote")
    for address, port in remotes:
        # The address is an admin's host value; anything that is not one bare token is refused.
        if not OPENVPN_REMOTE_ADDRESS.fullmatch(address):
            raise ValueError(f"the OpenVPN host address {address!r} is not a valid remote")
        if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
            raise ValueError("the OpenVPN host port must be an integer between 1 and 65535")


# The host's overrides as (field, directive): a number written as "<directive> <n>", a flag as "<directive>".
# Where OpenVPN 2.6 accepts each one was read off the binary, not the manual: these are refused with
# "option 'x' cannot be used in this context ([CONNECTION-OPTIONS])" inside a <connection> block, so they
# are the file's own, written once. The file's own are only written for a one-host file: two hosts in one
# file could set them differently, and a value of one host must not govern the other's connection.
_OPENVPN_FILE_NUMBERS = (
    ("reneg_sec", "reneg-sec"),
    ("ping_restart", "ping-restart"),
)
_OPENVPN_FILE_FLAGS = ("remote_random", "persist_tun", "persist_key", "route_nopull")

# These are accepted inside a <connection> block, and outside one they are IGNORED as soon as the file
# has a <connection> block ("Option 'connect-timeout' in [CMD-LINE] is ignored by previous <connection>
# blocks"): they are per-connection, so each host's go into each of its own blocks.
_OPENVPN_CONNECTION_NUMBERS = (
    ("tun_mtu", "tun-mtu"),
    ("mssfix", "mssfix"),
    ("connect_retry", "connect-retry"),
    ("connect_timeout", "connect-timeout"),
)
_OPENVPN_CONNECTION_FLAGS = ("float",)


def _file_override_lines(overrides: dict | None) -> list[str]:
    """The host's own settings that OpenVPN takes at the file level; nothing for a host that set none."""
    if not overrides:
        return []
    lines = [f"{directive} {overrides[field]}" for field, directive in _OPENVPN_FILE_NUMBERS if overrides.get(field)]
    lines += [field.replace("_", "-") for field in _OPENVPN_FILE_FLAGS if overrides.get(field) is True]
    return lines


def _connection_override_lines(overrides: dict | None) -> list[str]:
    """The host's own settings that OpenVPN takes inside a <connection> block."""
    if not overrides:
        return []
    lines = [
        f"{directive} {overrides[field]}" for field, directive in _OPENVPN_CONNECTION_NUMBERS if overrides.get(field)
    ]
    lines += [field.replace("_", "-") for field in _OPENVPN_CONNECTION_FLAGS if overrides.get(field) is True]
    return lines


def _client_lines(
    *, protocol: str, cipher: str, auth: str, tun_mtu: int, file_overrides: dict | None = None
) -> list[str]:
    """The directives every profile starts with.

    Cipher, auth and tun MTU are written because the server does not push them and both ends must agree; DNS
    and redirect-gateway are pushed by the server, so they are not repeated. ``file_overrides`` are the host's
    own settings that OpenVPN takes at the file level (see ``_file_override_lines``); the ones it takes per
    connection are written into each <connection> block by ``_blocks``. A host's ``tun_mtu`` is the client's
    MTU, so it is written there and takes the place of the server's.
    """
    # No auth-nocache: it makes the app forget the password after the first connection, so the next automatic
    # reconnect dies with "missing password" and the user stays off until they reconnect by hand. The
    # credentials sit in the inline <auth-user-pass> block either way, so the line protected nothing.
    lines = [
        "client",
        "dev tun",
        "nobind",
        "remote-cert-tls server",
        f"proto {protocol}",
        f"cipher {cipher}",
        f"auth {auth}",
    ]
    if tun_mtu and not (file_overrides or {}).get("tun_mtu"):
        lines.append(f"tun-mtu {tun_mtu}")
    lines += _file_override_lines(file_overrides)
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


def _credentials(settings: dict) -> tuple[str, str]:
    username = _single_line(settings.get("username"), "username")
    password = _single_line(settings.get("password"), "password")
    if not username.strip() or not password.strip():
        raise ValueError("the OpenVPN credentials are incomplete")
    return username, password


# One way to reach a host, with the host it belongs to: the address and port written as the remote, the
# transport written in its <connection> block, and the inbound whose server settings and PKI the file repeats.
Remote = tuple[str, int, str, SubscriptionInboundData]


def _expand(remotes: list[tuple[str, SubscriptionInboundData]]) -> list[Remote]:
    """Every ``(address, inbound)`` of a host as one Remote per way to reach that host.

    A host without a CA or tls-crypt key is left out, as it always was. A remote that cannot be carried
    raises ``ValueError``: OpenVPN would refuse the whole file over it, and a caller that renders one file
    must know rather than get a file with a host missing.
    """
    expanded: list[Remote] = []
    for resolved, inbound in remotes:
        if inbound.protocol != "openvpn" or not inbound.openvpn_ca_cert or not inbound.openvpn_tls_crypt_key:
            continue
        expanded.extend(
            (address, port, protocol, inbound) for address, port, protocol in host_remotes(inbound, resolved)
        )
    return expanded


def _check_remotes(remotes: list[Remote]) -> None:
    """Refuse a remote that cannot be written, before any file is built from it."""
    for address, port, protocol, _ in remotes:
        _check_remote(address, port, protocol)


def _blocks(remotes: list[Remote]) -> list[str]:
    """The ``<connection>`` blocks, in the given order.

    ``proto`` is written inside a block only when the file mixes transports, which is the one thing the
    file's own ``proto`` cannot say. A file of one transport is written as it always was: the block holds
    the remote alone, and the file's ``proto`` applies to it.
    """
    _check_remotes(remotes)
    with_proto = len({protocol for _, _, protocol, _ in remotes}) > 1
    lines: list[str] = []
    for address, port, protocol, inbound in remotes:
        block = [f"remote {address} {port} {protocol}"]
        if with_proto:
            block.append(f"proto {protocol}")
        block += _connection_override_lines(inbound.openvpn_overrides)
        lines += ["", "<connection>", *block, "</connection>"]
    return lines


def _server(remotes: list[Remote]) -> SubscriptionInboundData:
    """The inbound whose server settings a file repeats: the first host's. A file never mixes cores, so the
    PKI is the same in all of them; cipher, auth and MTU are the core's too."""
    return remotes[0][3]


def _transport_of(remotes: list[Remote]) -> str:
    """The file's own ``proto``: the one transport all of its remotes use, or udp when they are mixed.
    A block that carries its own ``proto`` overrides it for that remote."""
    protocols = {protocol for _, _, protocol, _ in remotes}
    return protocols.pop() if len(protocols) == 1 else "udp"


def _profile(remotes: list[Remote], username: str, password: str) -> str:
    """One ``.ovpn`` with the credentials inline: the PKI first, then a <connection> block per remote."""
    inbound = _server(remotes)
    hosts = {id(remote[3]) for remote in remotes}
    lines = _client_lines(
        protocol=_transport_of(remotes),
        cipher=inbound.openvpn_cipher,
        auth=inbound.openvpn_auth,
        tun_mtu=inbound.openvpn_tun_mtu,
        file_overrides=inbound.openvpn_overrides if len(hosts) == 1 else None,
    )
    lines += _pem_blocks(inbound.openvpn_ca_cert, inbound.openvpn_tls_crypt_key)
    lines += _blocks(remotes)
    lines += ["", *_inline_credentials(username, password)]
    return "\n".join(lines) + "\n"


def openvpn_files(remotes: list[tuple[str, SubscriptionInboundData]], settings: dict) -> dict[str, str]:
    """The split variant: one ``.ovpn`` per transport and the auth file they point at.

    ``settings`` is the user's ``openvpn`` proxy settings; only that user's username and password are
    written, and only into the auth file. Kept as first released, to the byte.
    """
    username, password = _credentials(settings)
    by_protocol: dict[str, list[Remote]] = {}
    for remote in _expand(remotes):
        by_protocol.setdefault(remote[2], []).append(remote)

    files: dict[str, str] = {}
    for protocol, peers in by_protocol.items():
        inbound = _server(peers)
        config_name = f"openvpn-{protocol}.ovpn"
        files[config_name] = render_ovpn(
            protocol=protocol,
            remotes=[(address, port) for address, port, _, _ in peers],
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
    """The inline variant for one route: one ``.ovpn`` with the user's credentials in it, or nothing.

    ``protocol`` is the route's transport, udp for the default and ``tcp`` for ``-tcp``. A host is in the
    file when its inbound speaks that transport, with every one of its addresses as a remote: the
    ``-tcp`` route never carries a udp remote. A route the user has no remote for, or a user without
    credentials, yields ``""``, so the caller answers 404 rather than an empty file a VPN app would reject.
    """
    if protocol not in OPENVPN_TRANSPORTS:
        raise ValueError("an OpenVPN client config carries one transport, udp or tcp")
    username, password = _credentials(settings)
    peers = [remote for remote in _expand(remotes) if remote[2] == protocol]
    if not peers:
        return ""
    return _profile(peers, username, password)


def openvpn_core_profiles(
    remotes: list[tuple[str, SubscriptionInboundData]],
    settings: dict,
    *,
    core_id: int | None = None,
    core_names: dict[int, str] | None = None,
) -> dict[str, str]:
    """One ``.ovpn`` per core the user can reach, or only the asked-for core's.

    Each file holds every address of every host of its core as a <connection> block, under the core's own
    CA and tls-crypt key; a file that mixed cores would carry a CA OpenVPN rejects for the other cores'
    servers. Files are named ``openvpn-<core name>.ovpn`` (the name as a slug; ``openvpn`` when the core has
    no name), or ``<username>-openvpn-<core name>.ovpn`` with a username. A core the user cannot reach, or a
    user without credentials, gives nothing.
    """
    if not (settings.get("username") and settings.get("password")):
        return {}
    username, password = _credentials(settings)
    by_core: dict[int, list[Remote]] = {}
    for remote in _expand(remotes):
        core = remote[3].openvpn_core_id
        if core is not None:
            by_core.setdefault(core, []).append(remote)
    if core_id is not None:
        by_core = {core_id: by_core[core_id]} if core_id in by_core else {}
    user_slug = _FILE_SAFE.sub("-", username).strip("-.")
    slugs = {cid: profile_file_stem((core_names or {}).get(cid, "")) for cid in by_core}
    # Cores can share a name, or have none that survives as a slug: the core's id keeps their files apart.
    named = [slug for slug in slugs.values() if slug != "openvpn"]
    slugs = {
        cid: str(cid) if slug == "openvpn" else (f"{slug}-{cid}" if named.count(slug) > 1 else slug)
        for cid, slug in slugs.items()
    }
    return {
        f"{user_slug}-openvpn-{slugs[cid]}.ovpn": _profile(peers, username, password) for cid, peers in by_core.items()
    }


def _host_files(
    remotes: list[tuple[str, SubscriptionInboundData]], settings: dict
) -> tuple[dict[str, str], dict[int, str]]:
    """The ``.ovpn`` of every OpenVPN host the user can reach, as the zip's ``{file name: text}`` and as
    ``{host id: text}`` for the hosts that have an id. Built once, so the two can never disagree.

    Each file holds that host alone: every address of it as a <connection> block under the PKI of the
    host's own core (a file never carries another core's CA), the credentials inline. Files are named
    ``<username>-openvpn-<host>-<udp|tcp>.ovpn``, the host being the user's host remark made a slug, or
    the inbound's tag when the remark keeps nothing of a file name. Hosts that would share a name are
    told apart by their inbound tag, then by their id, so no name depends on the order of the hosts and no
    two hosts ever share a file.
    """
    if not (settings.get("username") and settings.get("password")):
        return {}, {}
    username, password = _credentials(settings)
    user_slug = _FILE_SAFE.sub("-", username).strip("-.")

    # Each host once, in the order it came, with all of its remotes. Hosts are cached objects shared by
    # reference, so identity tells two remotes of one host apart from two hosts named alike.
    hosts: list[tuple[SubscriptionInboundData, list[Remote]]] = []
    by_inbound: dict[int, int] = {}
    for remote in _expand(remotes):
        inbound = remote[3]
        if id(inbound) not in by_inbound:
            by_inbound[id(inbound)] = len(hosts)
            hosts.append((inbound, []))
        hosts[by_inbound[id(inbound)]][1].append(remote)

    def stem_of(inbound: SubscriptionInboundData) -> str:
        return _FILE_SAFE.sub("-", (inbound.remark or "").lower()).strip("-.") or profile_file_stem(inbound.inbound_tag)

    def transport_of(remotes_: list[Remote]) -> str:
        """The one transport the host is reached over: one host is one inbound, so all of its remotes share it."""
        return remotes_[0][2]

    # A file is named <user>-openvpn-<stem>-<transport>.ovpn: the remark made a slug, then the transport.
    stems = [stem_of(inbound) for inbound, _ in hosts]
    suffixes = [f"-{transport_of(remotes_)}" for _, remotes_ in hosts]

    # Two hosts can share a remark, an inbound and even a transport, so a name that is already taken is
    # refined until it is free: first with the inbound tag, the way it has always been done, then with the
    # host's id. The result never collides and never raises, so a host is never dropped from the zip and
    # nothing about a host is ever put in an error message. Every host that shares a bare name takes the
    # same refinements, so no name depends on the order of the hosts.
    bare: dict[str, int] = {}
    for name in (f"{stem}{suffix}" for stem, suffix in zip(stems, suffixes)):
        bare[name] = bare.get(name, 0) + 1
    tagged: dict[str, int] = {}
    for (inbound, _), stem, suffix in zip(hosts, stems, suffixes):
        name = f"{stem}{suffix}"
        if bare[name] > 1:
            name = f"{stem}-{profile_file_stem(inbound.inbound_tag)}{suffix}"
            tagged[name] = tagged.get(name, 0) + 1

    def file_name(inbound: SubscriptionInboundData, stem: str, suffix: str) -> str:
        name = f"{stem}{suffix}"
        if bare[name] > 1:
            name = f"{stem}-{profile_file_stem(inbound.inbound_tag)}{suffix}"
            if tagged[name] > 1 and inbound.id is not None:
                name = f"{stem}-{profile_file_stem(inbound.inbound_tag)}-{inbound.id}{suffix}"
        candidate = name
        taken = 2
        while f"{user_slug}-openvpn-{candidate}.ovpn" in files:
            # Same remark, same tag and no id to tell them apart: the next free number is all that is left.
            candidate = f"{name}-{taken}"
            taken += 1
        return candidate

    files: dict[str, str] = {}
    by_id: dict[int, str] = {}
    for (inbound, remotes_), stem, suffix in zip(hosts, stems, suffixes):
        name = file_name(inbound, stem, suffix)
        text = _profile(remotes_, username, password)
        files[f"{user_slug}-openvpn-{name}.ovpn"] = text
        if inbound.id is not None and inbound.id not in by_id:
            by_id[inbound.id] = text
    return files, by_id


def openvpn_server_profiles(remotes: list[tuple[str, SubscriptionInboundData]], settings: dict) -> dict[str, str]:
    """One ``.ovpn`` per OpenVPN host the user can reach, every core: the zip's contents (see ``_host_files``)."""
    return _host_files(remotes, settings)[0]


def openvpn_host_profiles(remotes: list[tuple[str, SubscriptionInboundData]], settings: dict) -> dict[int, str]:
    """Every host's own ``.ovpn`` by the host's id: ``{host id: file text}``.

    The very files the zip holds for those hosts, built in one pass with them, so a host reached alone
    serves the text the zip would have given for it. The subscription page links each host by id. A host
    the pipeline handed over without an id (an older release's cache) is not in the map; it is still in
    the zip.
    """
    return _host_files(remotes, settings)[1]


def openvpn_host_index(remotes: list[tuple[str, SubscriptionInboundData]], settings: dict) -> dict[int, dict]:
    """The hosts a user can reach, by id: ``{host id: {"name", "tag", "core_id"}}``, for the page that
    lists each host with the link to its own file. Only what a page shows; nothing of the file."""
    if not (settings.get("username") and settings.get("password")):
        return {}
    index: dict[int, dict] = {}
    for remote in _expand(remotes):
        inbound = remote[3]
        if inbound.id is None or inbound.id in index:
            continue
        index[inbound.id] = {
            "name": inbound.remark or inbound.inbound_tag,
            "tag": inbound.inbound_tag,
            "core_id": inbound.openvpn_core_id,
        }
    return index


def zip_files(files: dict[str, str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name, content in files.items():
            archive.writestr(name, content)
    return buffer.getvalue()


class OpenVPNConfiguration:
    """Collects a user's OpenVPN hosts and renders them, in one of the variants.

    Other protocols are ignored, so a mixed group cannot put anything but this user's OpenVPN access
    into the output. ``render`` returns ``b""`` when there is nothing to serve.
    """

    def __init__(
        self,
        variant: str = INLINE_VARIANT,
        protocol: str = "udp",
        core_id: int | None = None,
        host_id: int | None = None,
        host_ids_only: bool = False,
    ):
        if variant not in VARIANTS:
            raise ValueError(f"unknown OpenVPN variant {variant!r}")
        self.variant = variant
        self.protocol = protocol
        # Set for the subscription page's index: render() lists the host ids instead of a profile.
        self.host_ids_only = host_ids_only
        # Set for a per-core file: the profile holds that core's servers only.
        self.core_id = core_id
        # Set for a per-host file: the profile is that host's own .ovpn, the file the zip holds for it.
        self.host_id = host_id
        self.proxy_remarks: list[str] = []
        self.remotes: list[tuple[str, SubscriptionInboundData]] = []
        self.settings: dict = {}

    def add(self, remark: str, address: str, inbound: SubscriptionInboundData, settings: dict):
        """Add a host. ``address`` is what the pipeline resolved the host to for the other formats; an
        OpenVPN host is reached through all of its addresses, never that one."""
        if inbound.protocol != "openvpn":
            return
        if not inbound.openvpn_ca_cert or not inbound.openvpn_tls_crypt_key:
            return
        try:
            for remote in host_remotes(inbound, address):
                _check_remote(*remote)
        except ValueError, KeyError, TypeError, AttributeError:
            # One remote that cannot be written would make OpenVPN refuse the whole file; the other hosts
            # are still served. Raised for a bad address, port or transport.
            return
        self.settings = settings
        self.remotes.append((address, inbound))
        self.proxy_remarks.append(remark)

    def _route_remotes(self) -> list[Remote]:
        """What the default and ``-tcp`` routes hold: the hosts reached over the route's transport,
        every address of each. One host is one inbound, so one transport; a host never sits on two routes."""
        remotes = _expand(self.remotes)
        return [remote for remote in remotes if remote[2] == self.protocol]

    def render(self, core_names: dict[int, str] | None = None) -> bytes:
        if not self.remotes or not (self.settings.get("username") and self.settings.get("password")):
            return b""
        if self.host_ids_only:
            # The hosts the user can reach, by id, as JSON: what the page lists each host from.
            return json.dumps(openvpn_host_index(self.remotes, self.settings)).encode()
        if self.host_id is not None:
            # One host's own file: the text the zip of all hosts holds for it, and nothing of another host.
            return openvpn_host_profiles(self.remotes, self.settings).get(self.host_id, "").encode()
        if self.core_id is not None:
            files = openvpn_core_profiles(self.remotes, self.settings, core_id=self.core_id, core_names=core_names)
            return files[next(iter(files))].encode() if files else b""
        if self.variant == ALL_VARIANT:
            files = openvpn_server_profiles(self.remotes, self.settings)
            return zip_files(files) if files else b""
        if self.variant == SPLIT_VARIANT:
            files = openvpn_files(self.remotes, self.settings)
            return zip_files(files) if files else b""
        peers = self._route_remotes()
        if not peers:
            return b""
        return _profile(peers, *_credentials(self.settings)).encode()
