"""Per-admin host display preferences.

Stored in ``admins.host_preferences`` with the shape::

    {"hosts": {"<host id>": {"remark": str | None, "priority": int | None, "enabled": bool}}}

- ``remark``: ``None`` keeps the shared host remark.
- ``priority``: position in the admin's custom order; omitted until customized so the shared
  (and optional randomized) order stays in effect.
- ``enabled``: ``False`` hides the host from that admin's subscribers without modifying shared records.

Malformed entries are ignored so subscription generation never fails on corrupt preferences.
"""

from sqlalchemy.exc import SQLAlchemyError


def saved_hosts(host_preferences) -> dict[str, dict]:
    """Return usable per-host entries keyed by stringified host ID."""
    if not isinstance(host_preferences, dict):
        return {}
    hosts = host_preferences.get("hosts")
    if not isinstance(hosts, dict):
        return {}
    return {str(host_id): entry for host_id, entry in hosts.items() if isinstance(entry, dict)}


def custom_priority(entry: dict | None) -> int | None:
    value = (entry or {}).get("priority")
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def custom_remark(entry: dict | None) -> str | None:
    value = (entry or {}).get("remark")
    return value if isinstance(value, str) and value.strip() else None


def is_enabled(entry: dict | None) -> bool:
    return (entry or {}).get("enabled", True) is not False


def has_custom_order(host_preferences) -> bool:
    """Return True when at least one visible host has a saved priority."""
    return any(
        custom_priority(entry) is not None and is_enabled(entry) for entry in saved_hosts(host_preferences).values()
    )


def _host_id(host):
    return getattr(host, "id", None)


def _shared_key(host):
    host_id = _host_id(host)
    return (getattr(host, "priority", 0) or 0, host_id if host_id is not None else -1)


def order_hosts[H](hosts: list[H], host_preferences) -> list[H]:
    """Order hosts by saved priority, placing unpositioned hosts after in shared order."""
    saved = saved_hosts(host_preferences)
    if not any(custom_priority(entry) is not None for entry in saved.values()):
        return list(hosts)
    keys: dict[int, tuple[int, int, int]] = {}
    for rank, index in enumerate(sorted(range(len(hosts)), key=lambda i: _shared_key(hosts[i]))):
        host_id = _host_id(hosts[index])
        position = custom_priority(saved.get(str(host_id))) if host_id is not None else None
        keys[index] = (0, position, rank) if position is not None else (1, 0, rank)
    return [hosts[i] for i in sorted(range(len(hosts)), key=lambda i: keys[i])]


def personalize_hosts[H](hosts: list[H], host_preferences) -> list[H]:
    """Apply saved visibility, custom remarks and custom order to host objects."""
    saved = saved_hosts(host_preferences)
    if not saved:
        return hosts
    personalized = []
    for host in hosts:
        host_id = _host_id(host)
        entry = saved.get(str(host_id)) if host_id is not None else None
        if entry is None:
            personalized.append(host)
            continue
        if not is_enabled(entry):
            continue
        remark = custom_remark(entry)
        personalized.append(host.model_copy(update={"remark": remark}) if remark is not None else host)
    if has_custom_order(host_preferences):
        return order_hosts(personalized, host_preferences)
    return personalized


def preferences_cache_key(host_preferences) -> tuple:
    """Build a deterministic hashable summary of preferences for subscription caching."""
    return tuple(
        sorted(
            (host_id, custom_remark(entry), custom_priority(entry), is_enabled(entry))
            for host_id, entry in saved_hosts(host_preferences).items()
        )
    )


def _field(source, name: str):
    """Read a field from a raw JSON dict, a dict-like model, or an attribute-bearing object."""
    if source is None:
        return None
    if isinstance(source, dict):
        return source.get(name)
    getter = getattr(source, "get", None)
    if callable(getter):
        return getter(name)
    return getattr(source, name, None)


def _grants(value) -> bool:
    """Match permission enforcement: truthy grant whose scope (when present) is not NONE (0)."""
    if not value:
        return False
    if isinstance(value, dict) and value.get("scope") is not None:
        scope = value["scope"]
        if isinstance(scope, bool):
            return False
        try:
            return int(scope) != 0
        except TypeError, ValueError:
            return False
    return True


def role_allows_my_hosts(role) -> bool:
    """Return True when a role permits per-admin host personalization.

    Allowed for non-owner roles whose ``can_use_my_hosts`` feature is not disabled and that
    have neither ``hosts.create`` nor ``hosts.update`` granted. A missing role preserves default
    behavior (allowed).
    """
    if role is None:
        return True
    if getattr(role, "is_owner", False):
        return False
    if _field(getattr(role, "features", None), "can_use_my_hosts") is False:
        return False
    hosts = _field(getattr(role, "permissions", None), "hosts")
    return not (_grants(_field(hosts, "create")) or _grants(_field(hosts, "update")))


async def drop_disallowed_preferences(db_user, user) -> None:
    """Clear preferences on the serialized user admin model when its role disallows personalization.

    Does not modify database state. Detached admins whose role cannot be loaded keep existing behavior.
    """
    admin = getattr(db_user, "admin", None)
    admin_model = getattr(user, "admin", None)
    if admin is None or admin_model is None or not getattr(admin_model, "host_preferences", None):
        return
    try:
        role = await admin.awaitable_attrs.role
    except SQLAlchemyError:
        return
    if not role_allows_my_hosts(role):
        admin_model.host_preferences = None
