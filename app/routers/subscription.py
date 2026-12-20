from typing import Literal

from fastapi import APIRouter, Depends, Header, Query, Request, Response
from fastapi.responses import JSONResponse

from app.db import AsyncSession, get_db
from app.models.settings import Application, ConfigFormat
from app.models.stats import UserUsageStatsList
from app.models.user import SubscriptionUserResponse
from app.operation import OperatorType
from app.operation.subscription import SubscriptionOperation
from config import subscription_env_settings

from .dependencies import get_subscription_headers, get_subscription_usage_query
from .dependencies.subscription import warm_subscription_caches

router = APIRouter(
    tags=["Subscription"],
    prefix=f"/{subscription_env_settings.path}",
    dependencies=[Depends(warm_subscription_caches)],
)
subscription_operator = SubscriptionOperation(operator_type=OperatorType.API)


@router.get("/{token}/")
@router.get("/{token}", include_in_schema=False)
async def user_subscription(
    request: Request,
    token: str,
    db: AsyncSession = Depends(get_db),
    user_agent: str = Header(default=""),
    headers=Depends(get_subscription_headers),
):
    """Provides a subscription link based on the user agent (Clash, V2Ray, etc.)."""
    return await subscription_operator.user_subscription(
        db,
        token=token,
        accept_header=request.headers.get("Accept", ""),
        user_agent=user_agent,
        ip=request.client.host if request.client else None,
        request_url=str(request.url),
        **headers.model_dump(),
    )


@router.head("/{token}/")
@router.head("/{token}", include_in_schema=False)
async def user_subscription_headers(
    request: Request,
    token: str,
    db: AsyncSession = Depends(get_db),
    user_agent: str = Header(default=""),
):
    """Provides subscription headers without response body."""
    response_headers = await subscription_operator.user_subscription_headers(
        db,
        token=token,
        accept_header=request.headers.get("Accept", ""),
        user_agent=user_agent,
        request_url=str(request.url),
    )
    return Response(headers=response_headers)


@router.get("/{token}/info", response_model=SubscriptionUserResponse)
async def user_subscription_info(request: Request, token: str, db: AsyncSession = Depends(get_db)):
    """Retrieves detailed information about the user's subscription."""
    user_data, response_headers = await subscription_operator.user_subscription_info(
        db, token=token, ip=request.client.host if request.client else None
    )
    return JSONResponse(content=user_data.model_dump(mode="json"), headers=response_headers)


@router.get("/{token}/raw")
async def user_subscription_raw(request: Request, token: str, db: AsyncSession = Depends(get_db)):
    return await subscription_operator.user_subscription_raw(db, token=token, request_url=str(request.url))


@router.get("/{token}/apps", response_model=list[Application])
async def user_subscription_apps(token: str, db: AsyncSession = Depends(get_db)):
    """
    Get applications available for user's subscription.
    """
    return await subscription_operator.user_subscription_apps(db, token)


@router.get("/{token}/usage", response_model=UserUsageStatsList)
async def get_sub_user_usage(
    token: str,
    query=Depends(get_subscription_usage_query),
    db: AsyncSession = Depends(get_db),
):
    """Fetches the usage statistics for the user within a specified date range."""
    return await subscription_operator.get_user_usage(db, token=token, query=query)


@router.get("/{token}/openvpn-tcp")
async def user_subscription_openvpn_tcp(
    request: Request,
    token: str,
    db: AsyncSession = Depends(get_db),
    headers=Depends(get_subscription_headers),
    variant: Literal["inline", "split"] | None = Query(None),
):
    """The user's OpenVPN access over the tcp instance, when there is one. Served like `/openvpn`."""
    return await subscription_operator.user_subscription_with_client_type(
        db,
        token=token,
        client_type=ConfigFormat.openvpn,
        request_url=str(request.url),
        variant=variant,
        transport="tcp",
        **headers.model_dump(),
    )


@router.get("/{token}/wireguard/host/{host_id}")
async def user_subscription_wireguard_host(
    request: Request,
    token: str,
    host_id: int,
    db: AsyncSession = Depends(get_db),
    headers=Depends(get_subscription_headers),
):
    """One WireGuard host's own ``.conf`` for the user: the single file the zip of all hosts holds for
    that host, not the zip. Served inline; 404 for a host the user cannot reach."""
    return await subscription_operator.user_subscription_wireguard_host(
        db, token=token, host_id=host_id, request_url=str(request.url), **headers.model_dump()
    )


@router.get("/{token}/openvpn/host/{host_id}")
async def user_subscription_openvpn_host(
    request: Request,
    token: str,
    host_id: int,
    db: AsyncSession = Depends(get_db),
    headers=Depends(get_subscription_headers),
):
    """One host's own ``.ovpn`` for the user: the single file the zip of all hosts holds for that host.
    Served like ``/openvpn``, so a VPN app imports it from the URL; 404 for a host the user cannot reach."""
    return await subscription_operator.user_subscription_with_client_type(
        db,
        token=token,
        client_type=ConfigFormat.openvpn,
        request_url=str(request.url),
        host_id=host_id,
        **headers.model_dump(),
    )


@router.get("/{token}/telegram")
async def user_subscription_telegram(request: Request, token: str, db: AsyncSession = Depends(get_db)):
    """The user's Telegram proxy links alone, one per line; 404 when the user has none."""
    return await subscription_operator.user_subscription_telegram(db, token=token, request_url=str(request.url))


@router.get("/{token}/openvpn/all")
async def user_subscription_openvpn_all(
    request: Request,
    token: str,
    db: AsyncSession = Depends(get_db),
    headers=Depends(get_subscription_headers),
):
    """A zip holding one `.ovpn` per OpenVPN core the user can reach, each with every instance of its core."""
    return await subscription_operator.user_subscription_with_client_type(
        db,
        token=token,
        client_type=ConfigFormat.openvpn,
        request_url=str(request.url),
        variant="all",
        **headers.model_dump(),
    )


@router.get("/{token}/{client_type}")
async def user_subscription_with_client_type(
    request: Request,
    token: str,
    client_type: ConfigFormat,
    db: AsyncSession = Depends(get_db),
    headers=Depends(get_subscription_headers),
    variant: Literal["inline", "split"] | None = Query(None),
    core: int | None = Query(None),
):
    """Provides a subscription link based on the specified client type (e.g., Clash, V2Ray).

    For `openvpn`, `core` names one OpenVPN core: the answer is that core's `.ovpn`, with every instance
    of the core in it.
    """
    return await subscription_operator.user_subscription_with_client_type(
        db,
        token=token,
        client_type=client_type,
        request_url=str(request.url),
        variant=variant,
        core_id=core,
        **headers.model_dump(),
    )
