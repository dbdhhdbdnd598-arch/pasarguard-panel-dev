"""Per-admin host personalization endpoints."""

from fastapi import APIRouter, Depends, HTTPException, Response, status
from pydantic import BaseModel, Field, field_validator
from sqlalchemy import select

from app.core.host_preferences import (
    custom_remark,
    is_enabled,
    order_hosts,
    role_allows_my_hosts,
    saved_hosts,
)
from app.db import AsyncSession, get_db
from app.db.models import Admin, Group, ProxyInbound
from app.models.admin import AdminDetails
from app.models.host import HostListQuery, validate_format_variables
from app.operation import OperatorType
from app.operation.host import HostOperation
from app.utils import responses

from .authentication import get_current

host_operator = HostOperation(operator_type=OperatorType.API)
router = APIRouter(tags=["Host"], responses={401: responses._401, 403: responses._403})


class HostPreference(BaseModel):
    """Host view as personalized for an admin's subscribers."""

    id: int
    remark: str
    default_remark: str
    priority: int
    default_priority: int
    is_customized: bool = False
    enabled: bool = True


class HostPreferenceUpdate(BaseModel):
    id: int
    remark: str | None = Field(default=None, min_length=1, max_length=256)
    priority: int | None = Field(default=None, ge=0, le=1000000)
    enabled: bool = True

    @field_validator("remark")
    @classmethod
    def validate_remark(cls, value: str | None) -> str | None:
        if value is None:
            return None
        value = value.strip()
        if not value:
            raise ValueError("Custom host remark cannot be empty")
        return validate_format_variables(value)


class AdminHostPreferences(BaseModel):
    """Personalized host entries for an admin, visible to the owner."""

    username: str
    hosts: list[HostPreference]


def can_personalize_hosts(admin: AdminDetails) -> bool:
    """Only non-owner admins whose role enables personalization and lacks shared host edit permissions.

    Evaluated against the admin's role rather than an API key's narrowed permissions, refusing
    custom-permission keys outright so a restricted key cannot alter host visibility.
    """
    if admin.id is None or admin.is_owner or admin.custom_api_key_id is not None:
        return False
    return role_allows_my_hosts(admin.role)


async def _personalizing_account(db: AsyncSession, admin: AdminDetails, *, write: bool) -> Admin:
    if not can_personalize_hosts(admin):
        features = admin.role.features if admin.role is not None else None
        if features is not None and features.can_use_my_hosts is False and not admin.is_owner:
            raise HTTPException(status_code=403, detail="My Hosts is switched off for your role")
        raise HTTPException(status_code=403, detail="My Hosts is only for admins who cannot edit the shared hosts")
    if admin.is_limited and (write or (admin.role is not None and admin.role.disabled_when_limited)):
        raise HTTPException(status_code=403, detail="Admin is limited")
    account = await db.scalar(select(Admin).where(Admin.id == admin.id))
    if account is None:
        raise HTTPException(status_code=403, detail="Admin account required")
    return account


async def _personalizable_hosts(db: AsyncSession, admin: AdminDetails) -> tuple[list, list]:
    """Return ``(all_hosts, editable_hosts)`` scoped to enabled hosts in the role's allowed groups."""
    all_hosts = await host_operator.get_hosts(db, HostListQuery())
    hosts = [host for host in all_hosts if not host.is_disabled]
    access = admin.role.access if admin.role else None
    allowed_group_ids = access.allowed_group_ids if access else None
    if allowed_group_ids is not None:
        if not allowed_group_ids:
            hosts = []
        else:
            query = select(ProxyInbound.tag).join(ProxyInbound.groups).where(Group.id.in_(allowed_group_ids))
            tags = set(await db.scalars(query))
            hosts = [host for host in hosts if host.inbound_tag in tags]
    return all_hosts, hosts


def _preferences(hosts: list, host_preferences) -> list[HostPreference]:
    saved = saved_hosts(host_preferences)
    rows = []
    # Use shared (priority, id) as baseline so uncustomized hosts match the shared ordering.
    shared_order = sorted(hosts, key=lambda host: (host.priority or 0, host.id))
    for position, host in enumerate(order_hosts(shared_order, host_preferences)):
        entry = saved.get(str(host.id))
        remark = custom_remark(entry)
        rows.append(
            HostPreference(
                id=host.id,
                remark=remark or host.remark,
                default_remark=host.remark,
                priority=position,
                default_priority=host.priority,
                is_customized=remark is not None,
                enabled=is_enabled(entry),
            )
        )
    return rows


@router.get("/api/hosts/preferences", response_model=list[HostPreference])
async def get_host_preferences(db: AsyncSession = Depends(get_db), admin: AdminDetails = Depends(get_current)):
    """Return hosts as seen by this admin's subscribers, in effective order."""
    account = await _personalizing_account(db, admin, write=False)
    _, hosts = await _personalizable_hosts(db, admin)
    return _preferences(hosts, account.host_preferences)


@router.put(
    "/api/hosts/preferences",
    response_model=list[HostPreference],
    responses={409: responses._409},
)
async def save_host_preferences(
    preferences: list[HostPreferenceUpdate],
    db: AsyncSession = Depends(get_db),
    admin: AdminDetails = Depends(get_current),
):
    """Save this admin's private host remarks, order, and visibility."""
    account = await _personalizing_account(db, admin, write=True)
    all_hosts, hosts = await _personalizable_hosts(db, admin)
    submitted_ids = [item.id for item in preferences]
    if len(submitted_ids) != len(set(submitted_ids)) or set(submitted_ids) != {host.id for host in hosts}:
        raise HTTPException(status_code=409, detail="The host list has changed; reload the page and save again")
    shared = {host.id: host for host in hosts}
    saved = saved_hosts(account.host_preferences)
    # Preserve remark and visibility for hosts outside the current list (disabled or other groups),
    # while dropping stale positions that only apply to the previously rendered list.
    existing_ids = {str(host.id) for host in all_hosts}
    updated = {}
    for host_id, entry in saved.items():
        if host_id in existing_ids and (custom_remark(entry) is not None or not is_enabled(entry)):
            updated[host_id] = {"remark": custom_remark(entry), "priority": None, "enabled": is_enabled(entry)}
    for item in preferences:
        host_id = str(item.id)
        remark = item.remark
        if not item.enabled and not is_enabled(saved.get(host_id)):
            remark = custom_remark(saved.get(host_id))
        if remark is not None and remark == (shared[item.id].remark or "").strip():
            remark = None
        entry = {"remark": remark, "priority": item.priority, "enabled": item.enabled}
        if entry["remark"] is None and entry["priority"] is None and entry["enabled"]:
            updated.pop(host_id, None)
        else:
            updated[host_id] = entry
    account.host_preferences = {"hosts": updated} if updated else None
    await db.commit()
    return _preferences(hosts, account.host_preferences)


@router.delete("/api/hosts/preferences", status_code=status.HTTP_204_NO_CONTENT)
async def reset_host_preferences(db: AsyncSession = Depends(get_db), admin: AdminDetails = Depends(get_current)):
    """Reset all host preferences for the current admin."""
    account = await _personalizing_account(db, admin, write=True)
    account.host_preferences = None
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


async def _owner_target(db: AsyncSession, admin: AdminDetails, username: str) -> Admin:
    if not admin.is_owner:
        raise HTTPException(status_code=403, detail="Only the owner can see other admins' host preferences")
    target = await db.scalar(select(Admin).where(Admin.username == username))
    if target is None:
        raise HTTPException(status_code=404, detail="Admin not found")
    return target


@router.get(
    "/api/admin/by-username/{username}/host-preferences",
    response_model=AdminHostPreferences,
    responses={404: responses._404},
)
async def get_admin_host_preferences(
    username: str, db: AsyncSession = Depends(get_db), admin: AdminDetails = Depends(get_current)
):
    """Owner view of the hosts an admin has renamed, hidden, or reordered."""
    target = await _owner_target(db, admin, username)
    saved = saved_hosts(target.host_preferences)
    all_hosts = await host_operator.get_hosts(db, HostListQuery())
    changed = [host for host in all_hosts if str(host.id) in saved]
    return AdminHostPreferences(username=target.username, hosts=_preferences(changed, target.host_preferences))


@router.delete(
    "/api/admin/by-username/{username}/host-preferences",
    status_code=status.HTTP_204_NO_CONTENT,
    responses={404: responses._404},
)
async def reset_admin_host_preferences(
    username: str, db: AsyncSession = Depends(get_db), admin: AdminDetails = Depends(get_current)
):
    """Owner reset of an admin's host preferences."""
    target = await _owner_target(db, admin, username)
    target.host_preferences = None
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
