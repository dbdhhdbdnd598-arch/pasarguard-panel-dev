from __future__ import annotations

from collections.abc import Iterable

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.crud.wireguard import tags_from_groups
from app.db.models import CoreConfig, CoreType
from app.models.proxy import OpenVPNSettings, ProxyTable, generate_openvpn_password

_USERNAME_PREFIX = "pg-"


def username_for_user(user_id: int) -> str:
    """The OpenVPN username of a panel user: fixed, unique, and valid for the node.

    The node knows the user by its numeric id (sent as the proto ``email``), so the username is that
    id with a prefix. A client then logs in with a name no other user can be given by a write path.
    """
    return f"{_USERNAME_PREFIX}{int(user_id)}"


async def get_openvpn_cores(db: AsyncSession) -> list[CoreConfig]:
    result = await db.execute(select(CoreConfig).where(CoreConfig.type == CoreType.openvpn))
    return list(result.scalars().all())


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
    user_id: int,
    groups: Iterable | None = None,
    cores: Iterable[CoreConfig] | None = None,
    current_password: str | None = None,
) -> ProxyTable:
    """Give a user its OpenVPN credentials on a write path (create, modify, template, bulk create, revoke).

    A user who can reach an OpenVPN instance gets the panel's username for their id and a password:
    the one in the request if it is new, else the one they had, else a fresh random one. A user who
    cannot reach any instance loses the credentials, so a node stops serving them on the next sync.
    The concurrent-connection limit is the admin's setting and is kept either way.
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
        username=username_for_user(user_id),
        password=password,
        max_concurrent_connections=limit,
    )
    return proxy_settings


def assign_openvpn_usernames(users: Iterable) -> None:
    """Give every user that holds an OpenVPN password its username, once the row has its id.

    A credential is only complete with both parts, so this runs between the insert (which gives the
    id) and the first node sync. It never touches a user without a password, and never renames one
    that already has the panel's name for its id.
    """
    for user in users:
        settings = (user.proxy_settings or {}).get("openvpn")
        if not isinstance(settings, dict) or not settings.get("password"):
            continue
        expected = username_for_user(user.id)
        if settings.get("username") != expected:
            user.proxy_settings = {**user.proxy_settings, "openvpn": {**settings, "username": expected}}
