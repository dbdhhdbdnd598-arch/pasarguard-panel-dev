"""An OpenVPN core reaches a node with its server key opened, and an old node gets a clear message."""

import json
from types import SimpleNamespace
from unittest.mock import AsyncMock

import pytest
from PasarGuardNodeBridge import Health, NodeAPIError
from PasarGuardNodeBridge.common import service_pb2 as service

from app.core.openvpn import OpenVPNConfig, OpenVPNKeyStore, generate_openvpn_pki, seal_pki
from app.db.models import CoreType, NodeStatus
from app.operation import node as node_operation_module
from app.operation.node import NodeOperation
from tests.openvpn_node_contract import node_accepts_config

INFO = SimpleNamespace(node_version="0.5.7", core_version="2.6.12")
SECRET = "a" * 64
TAG = "ovpn-udp"


def _store() -> OpenVPNKeyStore:
    return OpenVPNKeyStore(SECRET)


def _core() -> OpenVPNConfig:
    return OpenVPNConfig(
        {
            "instances": [{"tag": TAG, "protocol": "udp", "port": 1194, "network": "10.8.0.0/24"}],
            "pki": seal_pki(generate_openvpn_pki(), _store()),
        }
    )


def _not_connected_bridge_node():
    return SimpleNamespace(get_health=AsyncMock(return_value=Health.NOT_CONNECTED))


def _patch_connect(monkeypatch: pytest.MonkeyPatch, start_or_attach: AsyncMock, attach: AsyncMock | None = None):
    pg_node = _not_connected_bridge_node()
    monkeypatch.setattr(node_operation_module.node_manager, "get_node", AsyncMock(return_value=pg_node))
    monkeypatch.setattr(NodeOperation, "_start_or_attach_node", start_or_attach)
    monkeypatch.setattr(NodeOperation, "_attach_if_running", attach or AsyncMock(return_value=None))
    return pg_node


def test_backend_type_for_core_maps_openvpn():
    backend_type_for_core = node_operation_module.backend_type_for_core

    assert backend_type_for_core(CoreType.openvpn) == service.BackendType.OPEN_VPN == 3
    assert backend_type_for_core(CoreType.mtproto) == service.BackendType.MTPROTO == 2
    assert backend_type_for_core(CoreType.xray) == service.BackendType.XRAY == 0
    assert backend_type_for_core(CoreType.wg) == service.BackendType.WIREGUARD == 1
    assert backend_type_for_core(CoreType.singbox) is None


@pytest.mark.asyncio
async def test_start_sends_the_server_key_opened_and_the_node_accepts_the_config(monkeypatch: pytest.MonkeyPatch):
    async def secret() -> str:
        return SECRET

    monkeypatch.setattr(node_operation_module, "get_secret_key", secret)
    pg_node = SimpleNamespace(start=AsyncMock(return_value=INFO), stop=AsyncMock())
    db_node = SimpleNamespace(name="n", keep_alive=60, default_timeout=0)
    core = _core()

    await NodeOperation._start_or_attach_node(
        pg_node, db_node, core, [], service.BackendType.OPEN_VPN, force_start=True
    )

    kwargs = pg_node.start.await_args.kwargs
    sent = json.loads(kwargs["config"])
    assert sent["pki"]["server_key"].startswith("-----BEGIN EC PRIVATE KEY-----")
    assert node_accepts_config(sent) == ""
    assert kwargs["backend_type"] == service.BackendType.OPEN_VPN
    assert "exclude_inbounds" not in kwargs and "timeout" not in kwargs


@pytest.mark.asyncio
async def test_the_sealed_key_never_leaves_the_panel(monkeypatch: pytest.MonkeyPatch):
    async def secret() -> str:
        return SECRET

    monkeypatch.setattr(node_operation_module, "get_secret_key", secret)
    pg_node = SimpleNamespace(start=AsyncMock(return_value=INFO), stop=AsyncMock())
    core = _core()
    sealed = core["pki"]["server_key"]

    db_node = SimpleNamespace(name="n", keep_alive=60, default_timeout=0)
    await NodeOperation._start_or_attach_node(
        pg_node, db_node, core, [], service.BackendType.OPEN_VPN, force_start=True
    )

    assert sealed not in pg_node.start.await_args.kwargs["config"]
    # The core object itself is untouched: it still holds the sealed form.
    assert core["pki"]["server_key"] == sealed


@pytest.mark.asyncio
async def test_an_xray_or_mtproto_core_is_sent_as_before(monkeypatch: pytest.MonkeyPatch):
    pg_node = SimpleNamespace(start=AsyncMock(return_value=INFO), stop=AsyncMock())
    core = SimpleNamespace(type=CoreType.mtproto, to_str=lambda: '{"a":1}', exclude_inbound_tags=[])

    await NodeOperation._start_or_attach_node(
        pg_node,
        SimpleNamespace(name="n", keep_alive=60, default_timeout=0),
        core,
        [],
        service.BackendType.MTPROTO,
        force_start=True,
    )

    assert pg_node.start.await_args.kwargs["config"] == '{"a":1}'


@pytest.mark.asyncio
async def test_old_node_invalid_backend_type_gets_the_openvpn_message(monkeypatch: pytest.MonkeyPatch):
    _patch_connect(monkeypatch, AsyncMock(side_effect=NodeAPIError(500, "invalid backend type")))
    db_node = SimpleNamespace(id=43, name="old-node", status=NodeStatus.connecting)

    result = await NodeOperation.connect_node(db_node, SimpleNamespace(type=CoreType.openvpn), [])

    assert result["status"] == NodeStatus.error
    assert result["message"] == node_operation_module.OPENVPN_UNSUPPORTED_NODE_MESSAGE
    assert "OpenVPN" in result["message"] and "Update your node." in result["message"]
    assert result["message"] != node_operation_module.MTPROTO_UNSUPPORTED_NODE_MESSAGE


@pytest.mark.asyncio
async def test_other_node_errors_are_reported_as_they_are(monkeypatch: pytest.MonkeyPatch):
    _patch_connect(monkeypatch, AsyncMock(side_effect=NodeAPIError(500, "management interface: connection refused")))
    db_node = SimpleNamespace(id=44, name="node", status=NodeStatus.connecting)

    result = await NodeOperation.connect_node(db_node, SimpleNamespace(type=CoreType.openvpn), [])

    assert result["status"] == NodeStatus.error
    assert result["message"] == "management interface: connection refused"


@pytest.mark.asyncio
async def test_bulk_connect_continues_after_an_old_openvpn_node(monkeypatch: pytest.MonkeyPatch):
    xray_core = SimpleNamespace(type=CoreType.xray)
    openvpn_core = SimpleNamespace(type=CoreType.openvpn)
    mtproto_core = SimpleNamespace(type=CoreType.mtproto)
    nodes = [
        SimpleNamespace(id=1, name="xray-node", status=NodeStatus.connecting, core_config_id=1),
        SimpleNamespace(id=2, name="old-openvpn-node", status=NodeStatus.connecting, core_config_id=2),
        SimpleNamespace(id=3, name="mtproto-node", status=NodeStatus.connecting, core_config_id=3),
    ]
    bridge_nodes = {node.id: _not_connected_bridge_node() for node in nodes}

    async def start_or_attach(pg_node, db_node, core, users, backend_type, *, force_start=False, stop_first=True):
        if core is openvpn_core:
            raise NodeAPIError(500, "invalid backend type")
        return INFO

    monkeypatch.setattr(node_operation_module.node_manager, "update_node", AsyncMock())
    monkeypatch.setattr(
        node_operation_module.node_manager, "get_node", AsyncMock(side_effect=lambda node_id: bridge_nodes[node_id])
    )
    monkeypatch.setattr(
        NodeOperation,
        "_get_core_users_map",
        AsyncMock(return_value=({1: xray_core, 2: openvpn_core, 3: mtproto_core}, {1: [], 2: [], 3: []})),
    )
    monkeypatch.setattr(NodeOperation, "_start_or_attach_node", AsyncMock(side_effect=start_or_attach))
    monkeypatch.setattr(NodeOperation, "_attach_if_running", AsyncMock(return_value=None))
    bulk_update = AsyncMock()
    monkeypatch.setattr(node_operation_module, "bulk_update_node_status", bulk_update)
    monkeypatch.setattr(node_operation_module.notification, "connect_node", AsyncMock())
    monkeypatch.setattr(node_operation_module.notification, "error_node", AsyncMock())

    await NodeOperation.__new__(NodeOperation)._connect_nodes_bulk_local(object(), nodes)

    results = {result["node_id"]: result for call in bulk_update.await_args_list for result in call.args[1]}
    assert results[1]["status"] == NodeStatus.connected
    assert results[2]["status"] == NodeStatus.error
    assert results[2]["message"] == node_operation_module.OPENVPN_UNSUPPORTED_NODE_MESSAGE
    assert results[3]["status"] == NodeStatus.connected
