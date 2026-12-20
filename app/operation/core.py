import asyncio
from typing import NamedTuple

from sqlalchemy import delete, select

from app import notification
from app.core.hosts import host_manager
from app.core.live_update import node_facing, only_live_parts_changed
from app.core.manager import core_manager
from app.core.openvpn import OpenVPNKeyStore, generate_openvpn_pki, openvpn_public_pki, seal_pki
from app.db import AsyncSession
from app.db.crud.core import (
    create_core_config,
    get_core_configs,
    get_cores_simple,
    modify_core_config,
    remove_core_config,
    remove_cores,
    reorder_core_configs,
)
from app.db.crud.host import get_hosts
from app.db.crud.user import get_users_by_ids
from app.db.crud.wireguard import (
    ensure_wireguard_subnet_pools,
    get_wg_cores,
    reconcile_wireguard_subnets,
    wg_core_interfaces,
    wg_core_subnets,
)
from app.db.models import CoreConfig, CoreType, ProxyHost, ProxyInbound, inbounds_groups_association
from app.models.admin import AdminDetails
from app.models.certificate import CertificateFingerprintRequest, CertificateFingerprintResponse
from app.models.core import (
    BulkCoreSelection,
    CoreCreate,
    CoreListQuery,
    CoreResponse,
    CoreResponseList,
    CoreSimple,
    CoreSimpleListQuery,
    CoresSimpleResponse,
    RemoveCoresResponse,
)
from app.models.reality_scan import RealityScanRequest, RealityScanResult
from app.node.sync import sync_users
from app.operation import BaseOperation
from app.utils.certificate import CertificateFingerprintError, get_certificate_fingerprint
from app.utils.jwt import get_secret_key
from app.utils.logger import get_logger
from app.utils.openvpn import openvpn_core_tags
from app.utils.reality_scan import RealityScanError, scan_reality_target

logger = get_logger("core-operation")


class OpenVPNConfigError(ValueError):
    """The request's OpenVPN config cannot be turned into a storable one."""


def _openvpn_pki_action(config: dict) -> str:
    """What to do with the PKI: ``generate``, ``keep`` or ``rotate``. Anything else is refused."""
    pki = config.get("pki")
    if pki is None or pki == "generate":
        return "generate"
    if pki == "keep":
        return "keep"
    if pki == "rotate":
        return "rotate"
    if isinstance(pki, dict):
        return "keep"
    raise OpenVPNConfigError('pki must be "generate", "rotate" or "keep"; the panel generates the PKI')


async def _resolve_openvpn_config(config: dict, stored_config: dict | None, key_store) -> dict:
    """The config as it is stored: the requested instances with the PKI they should have.

    The PKI is never taken from a request. On create the panel generates it; on modify an absent or
    ``keep`` PKI keeps the stored one, so an edit of a port does not invalidate every client, and
    ``rotate`` replaces it. The server key is sealed before it is stored anywhere.
    """
    if not isinstance(config, dict) or not isinstance(config.get("instances"), list):
        raise OpenVPNConfigError("instances must be a list of server instances")
    action = _openvpn_pki_action(config)
    stored_pki = (stored_config or {}).get("pki") if isinstance(stored_config, dict) else None

    if action == "generate":
        if stored_pki is not None:
            raise OpenVPNConfigError('pki must be "keep" or "rotate" once the core exists')
        pki = seal_pki(generate_openvpn_pki(), key_store)
    elif action == "rotate":
        pki = seal_pki(generate_openvpn_pki(), key_store)
    else:
        if not isinstance(stored_pki, dict):
            raise OpenVPNConfigError('the core has no PKI to keep; use "rotate" to generate one')
        pki = stored_pki
    return {**config, "pki": pki}


class CoreModification(NamedTuple):
    core: CoreResponse
    # Nodes can apply the edit to the running Xray without a restart.
    live_on_nodes: bool


class CoreOperation(BaseOperation):
    async def certificate_fingerprint(self, request: CertificateFingerprintRequest) -> CertificateFingerprintResponse:
        try:
            fingerprint = await get_certificate_fingerprint(request)
        except CertificateFingerprintError as exc:
            await self.raise_error(message=str(exc), code=exc.status_code)
        return CertificateFingerprintResponse(sha256=fingerprint)

    async def reorder_cores(self, db: AsyncSession, ordered_ids: list[int], admin: AdminDetails) -> None:
        """Persist a core configuration order requested by an administrator."""
        if not await reorder_core_configs(db, ordered_ids):
            await self.raise_error(message="Core not found", code=404, db=db)
        logger.info('Core configs reordered by admin "%s"', admin.username)

    async def _refresh_hosts_from_db(self, db: AsyncSession) -> None:
        db_hosts = await get_hosts(db=db)
        await host_manager.add_hosts(db, db_hosts)

    async def _validate_wireguard_subnet(
        self, db: AsyncSession, core: CoreCreate, *, exclude_core_id: int | None
    ) -> None:
        """WG cores need at least one client subnet (v4 and/or v6). Overlapping subnets
        are rejected; identical CIDRs may be shared across cores (one allocation namespace)."""
        interfaces = wg_core_interfaces(core)
        subnets = [subnet for config in interfaces for subnet in wg_core_subnets(config)]
        if interfaces and not subnets:
            await self.raise_error(message="WireGuard core needs an IPv4 or IPv6 interface address", code=400, db=db)
        previous_subnets = []
        for config in interfaces:
            for subnet in wg_core_subnets(config):
                for other_subnet in previous_subnets:
                    if subnet != other_subnet and subnet.overlaps(other_subnet):
                        await self.raise_error(
                            message=f"WireGuard subnet {subnet} overlaps {other_subnet} in the same core",
                            code=400,
                            db=db,
                        )
            previous_subnets.extend(wg_core_subnets(config))
        if not subnets:
            return
        for other in await get_wg_cores(db):
            if other.id == exclude_core_id:
                continue
            for subnet in subnets:
                for other_subnet in (net for config in wg_core_interfaces(other) for net in wg_core_subnets(config)):
                    if other_subnet == subnet:
                        continue
                    if subnet.overlaps(other_subnet):
                        await self.raise_error(
                            message=(
                                f"WireGuard subnet {subnet} overlaps {other_subnet} "
                                f"of core '{other.name}' — use the identical CIDR or a disjoint subnet"
                            ),
                            code=400,
                            db=db,
                        )

    async def _ensure_unique_mtproto_tags(
        self, db: AsyncSession, validated_core, *, exclude_core_id: int | None
    ) -> None:
        """Inbounds are keyed by tag panel-wide, so a tag shared with an MTProto core would silently
        replace one core's port and modes in every host. Xray and WireGuard collisions keep today's behavior."""
        tags = set(validated_core.inbounds)
        is_mtproto = validated_core.type == CoreType.mtproto
        for other_id, other in (await core_manager.get_cores()).items():
            if other_id == exclude_core_id or not (is_mtproto or other.type == CoreType.mtproto):
                continue
            shared = sorted(tags.intersection(other.inbounds))
            if shared:
                other_core = await self.get_validated_core_config(db, other_id)
                await self.raise_error(
                    message=f'inbound tag "{shared[0]}" is already used by core "{other_core.name}"',
                    code=400,
                    db=db,
                )

    async def _ensure_wireguard_pools(self, db: AsyncSession) -> None:
        """Create pool rows for WG namespaces without scanning users (O(subnets))."""
        await ensure_wireguard_subnet_pools(db)
        await db.commit()

    async def _reconcile_wireguard(self, db: AsyncSession) -> None:
        """Fix pool rows and user peer IPs after a WG core change, then resync changed users."""
        changed_ids = await reconcile_wireguard_subnets(db)
        await db.commit()
        if changed_ids:
            users = await get_users_by_ids(db, changed_ids, load_admin_role=True)
            await sync_users(users)

    async def scan_reality_target(self, request: RealityScanRequest) -> RealityScanResult:
        try:
            result = await scan_reality_target(target=request.target, timeout=request.timeout)
        except RealityScanError as e:
            await self.raise_error(message=str(e), code=400)
        except Exception as e:
            logger.warning("reality scan failed for %r: %s", request.target, e)
            await self.raise_error(message=f"Reality scan failed: {e}", code=502)
        return RealityScanResult.model_validate(result)

    async def create_core(self, db: AsyncSession, new_core: CoreCreate, admin: AdminDetails) -> CoreResponse:
        if new_core.type == CoreType.openvpn:
            try:
                key_store = OpenVPNKeyStore(await get_secret_key())
                new_core.config = await _resolve_openvpn_config(new_core.config, None, key_store)
            except Exception as e:
                await self.raise_error(message=e, code=400, db=db)
        try:
            validated_core = core_manager.validate_core(
                new_core.config,
                new_core.exclude_inbound_tags,
                new_core.fallbacks_inbound_tags,
                new_core.type,
            )
        except Exception as e:
            await self.raise_error(message=e, code=400, db=db)
        await self._ensure_unique_mtproto_tags(db, validated_core, exclude_core_id=None)
        await self._validate_wireguard_subnet(db, new_core, exclude_core_id=None)
        try:
            db_core = await create_core_config(db, new_core)
        except Exception as e:
            await self.raise_error(message=e, code=400, db=db)

        await core_manager.update_core(db_core, validated_core)
        logger.info(f'Core config "{db_core.id}" created by admin "{admin.username}"')

        core = CoreResponse.model_validate(db_core)
        asyncio.create_task(notification.create_core(core, admin.username))

        if wg_core_interfaces(new_core):
            await self._ensure_wireguard_pools(db)
        await self._refresh_hosts_from_db(db)

        return core

    async def get_all_cores(self, db: AsyncSession, query: CoreListQuery) -> CoreResponseList:
        db_cores, count = await get_core_configs(db, query)
        return CoreResponseList(cores=db_cores, count=count)

    async def get_cores_simple(self, db: AsyncSession, query: CoreSimpleListQuery) -> CoresSimpleResponse:
        """Get lightweight core list with only id and name"""
        rows, total = await get_cores_simple(db=db, query=query)

        cores = [CoreSimple(id=row[0], name=row[1], type=row[2]) for row in rows]

        return CoresSimpleResponse(cores=cores, total=total)

    async def modify_core(
        self, db: AsyncSession, core_id: int, modified_core: CoreCreate, admin: AdminDetails
    ) -> CoreModification:
        db_core = await self.get_validated_core_config(db, core_id)
        # A request without type (the cores list's enable toggle sends none) keeps the stored type, so
        # validation, the WireGuard subnet check and the write all see it.
        if modified_core.type is None:
            modified_core.type = db_core.type
        if modified_core.type == CoreType.openvpn:
            try:
                key_store = OpenVPNKeyStore(await get_secret_key())
                modified_core.config = await _resolve_openvpn_config(modified_core.config, db_core.config, key_store)
            except Exception as e:
                await self.raise_error(message=e, code=400, db=db)
        return await self._modify_core_with_config(db, db_core, modified_core, admin)

    async def _modify_core_with_config(
        self, db: AsyncSession, db_core: CoreConfig, modified_core: CoreCreate, admin: AdminDetails
    ) -> CoreModification:
        """Validate a complete core config, store it, and apply it to hosts (and WireGuard pools)."""
        was_wg = bool(wg_core_interfaces(db_core))
        # What nodes run now, read before update_core replaces it.
        before = node_facing(await core_manager.get_core(db_core.id))
        try:
            validated_core = core_manager.validate_core(
                modified_core.config,
                modified_core.exclude_inbound_tags
                if modified_core.exclude_inbound_tags is not None
                else db_core.exclude_inbound_tags,
                modified_core.fallbacks_inbound_tags
                if modified_core.fallbacks_inbound_tags is not None
                else db_core.fallbacks_inbound_tags,
                modified_core.type,
            )
        except Exception as e:
            await self.raise_error(message=e, code=400, db=db)
        await self._ensure_unique_mtproto_tags(db, validated_core, exclude_core_id=db_core.id)
        await self._validate_wireguard_subnet(db, modified_core, exclude_core_id=db_core.id)
        try:
            db_core = await modify_core_config(db, db_core, modified_core)
        except Exception as e:
            await self.raise_error(message=e, code=400, db=db)

        await core_manager.update_core(db_core, validated_core)

        logger.info(f'Core config "{db_core.name}" modified by admin "{admin.username}"')

        core = CoreResponse.model_validate(db_core)
        asyncio.create_task(notification.modify_core(core, admin.username))

        if was_wg or wg_core_interfaces(modified_core):
            await self._reconcile_wireguard(db)
        await self._refresh_hosts_from_db(db)

        return CoreModification(core, only_live_parts_changed(before, node_facing(validated_core)))

    async def get_openvpn_server_config(self, db: AsyncSession, core_id: int, admin: AdminDetails) -> dict:
        """An OpenVPN core's server instances and the PKI pieces a client receives. Never the server key."""
        db_core = await self.get_openvpn_core(db, core_id)
        # The manager holds the config after validation, with every default written out.
        core = await core_manager.get_core(db_core.id)
        return {
            "id": db_core.id,
            "name": db_core.name,
            "instances": dict(core)["instances"],
            "pki": openvpn_public_pki(core["pki"]),
        }

    async def get_openvpn_core(self, db: AsyncSession, core_id: int) -> CoreConfig:
        db_core = await self.get_validated_core_config(db, core_id)
        if db_core.type != CoreType.openvpn:
            await self.raise_error(message=f'Core "{db_core.name}" is not an OpenVPN core', code=400, db=db)
        return db_core

    async def rotate_openvpn_pki(self, db: AsyncSession, core_id: int, admin: AdminDetails) -> dict:
        """Replace an OpenVPN core's PKI: a new CA, server certificate, server key and tls-crypt key.

        Every client's stored .ovpn stops working until it fetches its subscription again. The
        instances are kept as they are, and the new key is sealed before it is stored.
        """
        db_core = await self.get_openvpn_core(db, core_id)
        key_store = OpenVPNKeyStore(await get_secret_key())
        modified_core = CoreCreate(
            name=db_core.name,
            type=CoreType.openvpn,
            config={**db_core.config, "pki": seal_pki(generate_openvpn_pki(), key_store)},
            exclude_inbound_tags=[],
            fallbacks_inbound_tags=[],
        )
        # The PKI is made here, not taken from a request, so it skips the request's pki resolution.
        core = (await self._modify_core_with_config(db, db_core, modified_core, admin)).core
        return {
            "id": core.id,
            "name": core.name,
            "instances": core.config["instances"],
            "pki": openvpn_public_pki(core.config["pki"]),
        }

    async def delete_core(self, db: AsyncSession, core_id: int, admin: AdminDetails) -> None:
        if core_id == 1:
            return await self.raise_error(message="Cannot delete default core config", code=403)

        db_core = await self.get_validated_core_config(db, core_id)
        was_wg = bool(wg_core_interfaces(db_core))

        await self._remove_openvpn_inbounds(db, [db_core])

        await remove_core_config(db, db_core)
        await core_manager.remove_core(db_core.id)

        asyncio.create_task(notification.remove_core(db_core.id, admin.username))

        logger.info(f'core config "{db_core.name}" deleted by admin "{admin.username}"')

        if was_wg:
            await self._reconcile_wireguard(db)
        await self._refresh_hosts_from_db(db)

    async def _remove_openvpn_inbounds(self, db: AsyncSession, cores: list[CoreConfig]) -> None:
        """Take OpenVPN cores' inbounds and hosts out with them.

        An OpenVPN instance is one server, so its tag is an inbound nothing else made. Left behind, the
        inbound and its hosts have no core to serve them and there is no API to remove them. A tag another
        core also declares is shared and stays. The group links go too, so no group keeps a dangling tag;
        the groups and their users are not this request's to delete. All of it is in the delete's own commit.
        """
        openvpn = [core for core in cores if core.type == CoreType.openvpn]
        if not openvpn:
            return
        removed_ids = {core.id for core in cores}
        own_tags = openvpn_core_tags(openvpn)
        other_tags = {
            tag
            for core_id, core in (await core_manager.get_cores()).items()
            if core_id not in removed_ids
            for tag in core.inbounds
        }
        doomed = own_tags - other_tags

        if not doomed:
            return
        host_ids = (await db.execute(select(ProxyHost.id).where(ProxyHost.inbound_tag.in_(doomed)))).scalars().all()
        inbound_ids = (await db.execute(select(ProxyInbound.id).where(ProxyInbound.tag.in_(doomed)))).scalars().all()
        if host_ids:
            await db.execute(delete(ProxyHost).where(ProxyHost.id.in_(host_ids)))
        if inbound_ids:
            await db.execute(
                delete(inbounds_groups_association).where(inbounds_groups_association.c.inbound_id.in_(inbound_ids))
            )
            await db.execute(delete(ProxyInbound).where(ProxyInbound.id.in_(inbound_ids)))

    async def bulk_remove_cores(
        self, db: AsyncSession, bulk_cores: BulkCoreSelection, admin: AdminDetails
    ) -> RemoveCoresResponse:
        """Remove multiple cores by ID"""
        ids_list = list(bulk_cores.ids)
        db_cores_list, _ = await get_core_configs(db, CoreListQuery(ids=ids_list, limit=len(ids_list)))

        found_ids = {c.id for c in db_cores_list}
        missing = set(ids_list) - found_ids
        if missing:
            await self.raise_error(message="Core not found", code=404)

        for db_core in db_cores_list:
            if db_core.id == 1:
                await self.raise_error(message="Cannot delete default core config", code=403)

        core_ids = [c.id for c in db_cores_list]
        core_names = [c.name for c in db_cores_list]
        any_wg = any(wg_core_interfaces(c) for c in db_cores_list)

        await self._remove_openvpn_inbounds(db, db_cores_list)

        # Batch delete using CRUD function
        await remove_cores(db, core_ids)

        # Remove from core manager and notify
        for core_id, core_name in zip(core_ids, core_names):
            await core_manager.remove_core(core_id)
            asyncio.create_task(notification.remove_core(core_id, admin.username))
            logger.info(f'core config "{core_name}" deleted by admin "{admin.username}"')

        if any_wg:
            await self._reconcile_wireguard(db)
        await self._refresh_hosts_from_db(db)

        return RemoveCoresResponse(cores=core_names, count=len(db_cores_list))
