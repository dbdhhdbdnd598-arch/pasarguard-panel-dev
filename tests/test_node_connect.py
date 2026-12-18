"""Registering a node from its connection string, against a real database."""

import base64
import ipaddress
import struct
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from fastapi import HTTPException
from sqlalchemy import func, select

from app.db.models import Node
from app.models.node import NodeConnect
from app.operation import OperatorType
from app.operation.node import NodeOperation

FINGERPRINT = "cd" * 32
API_KEY = "0f2e9d8c-7b6a-4f5e-9d3c-2b1a0f9e8d7c"
ADMIN = AsyncMock()
ADMIN.username = "owner"


def connection_string(address: str = "203.0.113.10", port: int = 62050) -> str:
    """Build the string the way the node installer does."""
    host = ipaddress.ip_address(address).packed
    payload = bytes([0]) + host + struct.pack("!HH", port, 62051) + UUID(API_KEY).bytes + bytes.fromhex(FINGERPRINT)
    return "pasarguard://" + base64.urlsafe_b64encode(payload).decode().rstrip("=")


def payload(**overrides) -> NodeConnect:
    return NodeConnect(
        **{"connection_string": connection_string(), "name": "installed-by-script", "core_config_id": 1, **overrides}
    )


@pytest.fixture
async def operation(tmp_path, monkeypatch):
    """The operator over a fresh database, with everything that reaches outside the process switched off."""
    from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine

    from app.db.models import Base, CoreConfig

    engine = create_async_engine("sqlite+aiosqlite:///" + str(tmp_path / "connect.db"))
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
    async with async_sessionmaker(engine, expire_on_commit=False)() as db:
        db.add(CoreConfig(name="base", config={}))
        await db.commit()
        operation = NodeOperation(OperatorType.API)
        # registering a node reaches out to it in the background and notifies; neither belongs in this test
        monkeypatch.setattr(operation, "_update_node_impl", AsyncMock())
        monkeypatch.setattr(operation, "_connect_single_node_background", AsyncMock())
        monkeypatch.setattr("app.operation.node.notification.create_node", AsyncMock())
        operation.db = db
        yield operation
    await engine.dispose()


@pytest.mark.asyncio
async def test_registers_the_node_with_the_fields_the_string_carries(operation):
    from app.db.crud.node import get_node_by_id

    node = await operation.register_node(operation.db, payload(), ADMIN)

    assert (node.name, node.address, node.port, node.api_port, node.connection_type) == (
        "installed-by-script",
        "203.0.113.10",
        62050,
        62051,
        "grpc",
    )
    assert node.certificate_sha256 == FINGERPRINT
    assert (await get_node_by_id(operation.db, node.id)).api_key == API_KEY


@pytest.mark.asyncio
async def test_the_response_leaves_the_api_key_out(operation):
    node = await operation.register_node(operation.db, payload(), ADMIN)

    assert node.api_key is None


@pytest.mark.asyncio
async def test_the_same_endpoint_is_registered_once(operation):
    await operation.register_node(operation.db, payload(name="first"), ADMIN)

    with pytest.raises(HTTPException) as refused:
        await operation.register_node(operation.db, payload(name="second"), ADMIN)

    assert refused.value.status_code == 409
    assert "already registered" in refused.value.detail
    assert (await operation.db.scalar(select(func.count()).select_from(Node))) == 1


@pytest.mark.asyncio
async def test_another_port_on_the_same_address_is_another_node(operation):
    await operation.register_node(operation.db, payload(name="a"), ADMIN)

    node = await operation.register_node(
        operation.db, payload(name="b", connection_string=connection_string(port=62060)), ADMIN
    )

    assert (node.name, node.port) == ("b", 62060)


def test_a_whitespace_only_name_is_refused():
    with pytest.raises(ValueError):
        payload(name="   ")
