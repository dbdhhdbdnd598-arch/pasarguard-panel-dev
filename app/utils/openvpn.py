from __future__ import annotations

import re
from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db import GetDB
from app.db.crud.wireguard import tags_from_groups
from app.db.models import CoreConfig, CoreType, User
from app.models.proxy import OpenVPNSettings, ProxyTable, generate_openvpn_password

# The node's rule for an OpenVPN username (backend/openvpn/user.go): 1 to 64 characters of this class. It is
# written into management replies and log lines and becomes the session's common name.
_OPENVPN_USERNAME_RE = re.compile(r"[A-Za-z0-9_.@-]{1,64}")
_OPENVPN_USERNAME_MAX = 64


def username_for_user(username: str) -> str:
    """The OpenVPN username of a panel user: their own username in the panel, so they log in with the same
    name everywhere. Usernames are unique in the panel, so no two users can share one.

    Held to the node's rule before it is stored. The panel allows the same characters and up to 128 of
    them, so the only name the node would refuse is one longer than 64 characters.
    """
    name = username.strip() if isinstance(username, str) else ""
    if not _OPENVPN_USERNAME_RE.fullmatch(name):
        raise ValueError(
            f'The username "{username[:80]}" cannot be an OpenVPN username: the VPN server takes '
            f"{_OPENVPN_USERNAME_MAX} characters or fewer from letters, digits and _ . @ -. "
            "Rename the user to give them OpenVPN access."
        )
    return name


async def get_openvpn_cores(db: AsyncSession) -> list[CoreConfig]:
    result = await db.execute(select(CoreConfig).where(CoreConfig.type == CoreType.openvpn))
    return list(result.scalars().all())


async def reachable_openvpn_cores_for_users(db: AsyncSession, users: Iterable[User]) -> dict[int, list[CoreConfig]]:
    """``reachable_openvpn_cores`` for many users at once: one read of the cores, no query per user."""
    users = list(users)
    with_credentials = [
        user
        for user in users
        if (settings := (user.proxy_settings or {}).get("openvpn"))
        and settings.get("username")
        and settings.get("password")
    ]
    if not with_credentials:
        return {}
    cores = sorted(await get_openvpn_cores(db), key=lambda core: core.id)
    by_tag: dict[str, list[CoreConfig]] = {}
    for core in cores:
        for tag in openvpn_core_tags([core]):
            by_tag.setdefault(tag, []).append(core)
    result: dict[int, list[CoreConfig]] = {}
    for user in with_credentials:
        seen: list[CoreConfig] = []
        for group in user.groups:
            for tag in await tags_from_groups([group]):
                for core in by_tag.get(tag, ()):
                    if core not in seen:
                        seen.append(core)
        if seen:
            result[user.id] = seen
    return result


async def reachable_openvpn_cores(db: AsyncSession | None, user: User) -> list[CoreConfig]:
    """The OpenVPN cores whose instances a user can reach, in core order; none without OpenVPN credentials."""
    settings = (user.proxy_settings or {}).get("openvpn")
    if not isinstance(settings, dict) or not (settings.get("username") and settings.get("password")):
        return []
    if db is not None:
        return await _cores_reaching_groups(db, user)
    async with GetDB() as session:
        return await _cores_reaching_groups(session, user)


async def _cores_reaching_groups(db: AsyncSession, user: User) -> list[CoreConfig]:
    cores = sorted(await get_openvpn_cores(db), key=lambda core: core.id)
    if not cores:
        return []
    reachable = await tags_from_groups(await user.awaitable_attrs.groups)
    tags = openvpn_core_tags(cores) & reachable
    return [core for core in cores if openvpn_core_tags([core]) & tags]


async def openvpn_core_names(db: AsyncSession | None = None) -> dict[int, str]:
    """The names of the OpenVPN cores by id, for naming a user's per-core profiles after their cores."""
    if db is not None:
        return {core.id: core.name for core in await get_openvpn_cores(db)}
    from app.db import GetDB

    async with GetDB() as session:
        return {core.id: core.name for core in await get_openvpn_cores(session)}


def openvpn_core_tags(cores: Iterable[CoreConfig]) -> set[str]:
    """Every instance tag of these OpenVPN cores. An instance is one server, so each is an inbound."""
    tags: set[str] = set()
    for core in cores:
        config = core.config or {}
        for instance in config.get("instances") or []:
            if isinstance(instance, dict):
                tag = instance.get("tag")
                if isinstance(tag, str) and tag.strip():
                    tags.add(tag.strip())
    return tags


async def user_has_openvpn_access(db: AsyncSession, groups: Iterable) -> bool:
    openvpn_tags = openvpn_core_tags(await get_openvpn_cores(db))
    return bool(openvpn_tags and openvpn_tags & await tags_from_groups(groups))


async def prepare_openvpn_credentials(
    db: AsyncSession,
    proxy_settings: ProxyTable,
    *,
    username: str,
    groups: Iterable | None = None,
    cores: Iterable[CoreConfig] | None = None,
    current_password: str | None = None,
) -> ProxyTable:
    """Give a user its OpenVPN credentials on a write path (create, modify, template, bulk create, revoke).

    A user who can reach an OpenVPN instance gets their panel username and a password: the one in the
    request if it is new, else the one they had, else a fresh random one. The username is taken from the
    panel on every write, so a stored name that is not the panel username (one issued by an earlier build)
    is replaced with it and the password kept; the node receives the new pair under the same user id and
    drops the old name. A user who cannot reach any instance loses the credentials, so a node stops serving
    them on the next sync. The concurrent-connection limit is the admin's setting and is kept either way.
    """
    if cores is None:
        cores = await get_openvpn_cores(db)
    reachable = await tags_from_groups(groups or [])
    has_access = bool(openvpn_core_tags(cores) & reachable)

    settings = proxy_settings.openvpn
    limit = settings.max_concurrent_connections
    if not has_access:
        proxy_settings.openvpn = OpenVPNSettings(max_concurrent_connections=limit)
        return proxy_settings

    supplied = settings.password
    password = (
        supplied if supplied and supplied != current_password else (current_password or generate_openvpn_password())
    )
    proxy_settings.openvpn = OpenVPNSettings(
        username=username_for_user(username),
        password=password,
        max_concurrent_connections=limit,
    )
    return proxy_settings
