import io
import json
import re
import unicodedata
import zipfile

from app.models.host import WIREGUARD_MAX_KEEPALIVE_SECONDS
from app.models.subscription import SubscriptionInboundData

from .base import BaseSubscription, uri_host

# Windows device names, reserved with any extension ("NUL.conf", "con.x.conf").
_WINDOWS_RESERVED_NAMES = frozenset(
    {"CON", "PRN", "AUX", "NUL", *(f"COM{i}" for i in range(1, 10)), *(f"LPT{i}" for i in range(1, 10))}
)
# The WireGuard Android app rejects tunnel names longer than 15 characters.
_ANDROID_NAME_LIMIT = 15
_NAME_LIMIT = 64


class WireGuardConfiguration(BaseSubscription):
    def __init__(self, *, index_only: bool = False):
        self.proxy_remarks = []
        # (remark, file text, host id); the host id is None for a host the pipeline handed over without one.
        self.configs: list[tuple[str, str, int | None]] = []
        # Set for a per-host file: render() gives that host's own .conf instead of the zip.
        self.host_id: int | None = None
        # Set for the subscription page's index: render() lists the hosts by id instead of a file.
        self.index_only = index_only

    def _render_config(self, config_dict: dict[str, dict[str, str]]) -> str:
        """Render a structured dictionary to WireGuard .conf format."""
        output = []
        for section, params in config_dict.items():
            output.append(f"[{section}]")
            for key, value in params.items():
                if value is not None:
                    output.append(f"{key} = {value}")
            output.append("")
        return "\n".join(output).strip()

    def add(self, remark: str, address: str, inbound: SubscriptionInboundData, settings: dict):
        components = self._build_wireguard_components(remark, address, inbound, settings)
        if not components:
            return

        payload = components["payload"]

        # Structured configuration data
        config_data = {
            "Interface": {
                "PrivateKey": components["private_key"],
                "Address": ", ".join(components["peer_ips"]),
            },
            "Peer": {
                "PublicKey": payload["publickey"],
                "AllowedIPs": payload["allowedips"].replace(",", ", "),
                "Endpoint": f"{uri_host(address)}:{inbound.port}",
            },
        }

        # Optional Interface settings
        if mtu := payload.get("mtu"):
            config_data["Interface"]["MTU"] = str(mtu)
        if dns_servers := payload.get("dns"):
            if isinstance(dns_servers, str):
                config_data["Interface"]["DNS"] = dns_servers.replace(",", ", ")
            else:
                config_data["Interface"]["DNS"] = ", ".join(dns_servers)

        # Optional Peer settings
        if preshared_key := payload.get("presharedkey"):
            config_data["Peer"]["PresharedKey"] = preshared_key
        keepalive = payload.get("keepalive")
        if isinstance(keepalive, int) and not isinstance(keepalive, bool) and keepalive > 0:
            config_data["Peer"]["PersistentKeepalive"] = str(min(keepalive, WIREGUARD_MAX_KEEPALIVE_SECONDS))

        config_content = self._render_config(config_data)
        self.configs.append((remark, config_content, getattr(inbound, "id", None)))

    def host_configs(self) -> dict[int, str]:
        """Every host's own ``.conf`` by the host's id: ``{host id: file text}``.

        The very files the zip holds for those hosts, built in one pass with them, so a host reached
        alone serves the text the zip would have given for it. The subscription page links each host by
        id. A host without an id (an older release's cache) is not in the map; it is still in the zip.
        """
        return {host_id: content for _, content, host_id in self.configs if host_id is not None}

    def host_config(self, host_id: int) -> str:
        """One host's own ``.conf``, or ``""`` when the user cannot reach that host."""
        return self.host_configs().get(host_id, "")

    def host_index(self) -> dict[int, dict]:
        """The hosts a user can reach, by id: ``{host id: {"name", "tag"}}``, for the page that lists each
        host with the link to its own file."""
        index: dict[int, dict] = {}
        for remark, _, host_id in self.configs:
            if host_id is not None and host_id not in index:
                index[host_id] = {"name": remark, "tag": remark}
        return index

    def render(self) -> bytes:
        if self.index_only:
            return json.dumps(self.host_index()).encode()
        if self.host_id is not None:
            # One host's own file: the text the zip of all hosts holds for it, and nothing of another host.
            # Empty for a host the user cannot reach; the route turns that into a 404.
            return self.host_config(self.host_id).encode()
        zip_buffer = io.BytesIO()
        used_names: set[str] = set()
        with zipfile.ZipFile(zip_buffer, "w", zipfile.ZIP_DEFLATED) as zip_file:
            for remark, config_content, _ in self.configs:
                zip_file.writestr(self._archive_name(remark, used_names), config_content)

        zip_buffer.seek(0)
        return zip_buffer.getvalue()

    @staticmethod
    def _archive_name(remark: str, used_names: set[str]) -> str:
        """Turn a host remark into a unique, flat ``.conf`` file name for the archive.

        Clients take the tunnel name from the file name, so spaces become ``_`` as before. Path
        separators, ``..`` and characters invalid in file names are replaced so every entry stays a
        plain file in the extraction folder, Windows device names get a ``_`` prefix, and names that
        collide get ``-2``, ``-3`` suffixes within the length limit.
        """
        name = unicodedata.normalize("NFC", remark or "")
        name = re.sub(r'[\\/:*?"<>| \x00-\x1f\x7f]', "_", name)
        name = name.replace("..", "_").strip(".")[:_NAME_LIMIT] or "config"
        if name.split(".", 1)[0].upper() in _WINDOWS_RESERVED_NAMES:
            name = f"_{name}"[:_NAME_LIMIT]
        # A suffix must not push a name that fits Android's limit past it, or any name past ours.
        limit = _ANDROID_NAME_LIMIT if len(name) <= _ANDROID_NAME_LIMIT else _NAME_LIMIT
        candidate, suffix = name, 1
        # Windows and macOS extract "A.conf" and "a.conf" (and NFC/NFD forms of one name) to one file.
        while (key := unicodedata.normalize("NFC", candidate.casefold())) in used_names:
            suffix += 1
            tail = f"-{suffix}"
            candidate = f"{name[: limit - len(tail)]}{tail}"
        used_names.add(key)
        return f"{candidate}.conf"
