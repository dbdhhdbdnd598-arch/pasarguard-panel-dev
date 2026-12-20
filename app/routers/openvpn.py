from typing import Literal

from fastapi import APIRouter, Depends

from app.db import AsyncSession, get_db
from app.models.admin import AdminDetails
from app.operation import OperatorType
from app.operation.core import CoreOperation
from app.operation.subscription import SubscriptionOperation
from app.operation.user import UserOperation
from app.utils.openvpn import openvpn_core_names
from app.utils.performance import phase

from .authentication import require_permission

core_operator = CoreOperation(operator_type=OperatorType.API)
user_operator = UserOperation(operator_type=OperatorType.API)
subscription_operator = SubscriptionOperation(operator_type=OperatorType.API)

router = APIRouter(tags=["OpenVPN"])


@router.get("/api/core/{core_id}/openvpn")
async def get_openvpn_server_config(
    core_id: int,
    admin: AdminDetails = Depends(require_permission("cores", "read")),
    db: AsyncSession = Depends(get_db),
):
    """The OpenVPN server instances and the PKI pieces clients receive. The server key is never returned."""
    return await core_operator.get_openvpn_server_config(db, core_id, admin)


@router.post("/api/core/{core_id}/openvpn/pki")
async def rotate_openvpn_pki(
    core_id: int,
    admin: AdminDetails = Depends(require_permission("cores", "update")),
    db: AsyncSession = Depends(get_db),
):
    """Generate a new CA, server certificate, server key and tls-crypt key for the core.

    Every client's stored .ovpn stops working until it fetches its subscription again.
    """
    return await core_operator.rotate_openvpn_pki(db, core_id, admin)


@router.get("/api/user/by-id/{user_id}/openvpn/all")
async def get_user_openvpn_all(
    user_id: int,
    admin: AdminDetails = Depends(require_permission("users", "read")),
    db: AsyncSession = Depends(get_db),
):
    """A zip with one .ovpn per OpenVPN core the user can reach, each holding every instance of its core.

    It holds that user's OpenVPN password, so it is served to the authenticated admin only.
    """
    return await _user_openvpn(user_id, admin, db, variant="all")


@router.get("/api/user/by-id/{user_id}/openvpn")
async def get_user_openvpn_config(
    user_id: int,
    variant: Literal["inline", "split"] = "inline",
    core: int | None = None,
    admin: AdminDetails = Depends(require_permission("users", "read")),
    db: AsyncSession = Depends(get_db),
):
    """The user's OpenVPN access: one .ovpn with the credentials inline, or the two-file zip OpenVPN 2.4/2.5 need.

    With `core`, the .ovpn is that one core's, holding every instance of the core. It holds that user's
    OpenVPN password, so it is served to the authenticated admin only.
    """
    return await _user_openvpn(user_id, admin, db, variant=variant, core_id=core)


async def _user_openvpn(
    user_id: int, admin: AdminDetails, db: AsyncSession, *, variant: str, core_id: int | None = None
):
    db_user = await user_operator.get_validated_user_by_id(
        db, user_id, admin, load_usage_logs=False, scope_action="read"
    )
    with phase("openvpn.user_model"):
        user = await subscription_operator.validated_user(db_user)
    with phase("openvpn.render"):
        return await subscription_operator.fetch_openvpn(
            user,
            variant=variant,
            core_id=core_id,
            filename=f"{user.username}-openvpn.ovpn",
            core_names=await openvpn_core_names(db),
        )
