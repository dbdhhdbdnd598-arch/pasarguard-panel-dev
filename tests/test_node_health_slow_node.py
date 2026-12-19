"""One slow node must not make the panel report the healthy nodes as down.

Reproduces an incident on a five-node panel: one node stopped answering and the
other four were reported with "timeout" a few milliseconds apart.
"""

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

import certifi
import pytest
from PasarGuardNodeBridge import Health, NodeType

from app.db.models import NodeStatus
from app.jobs import node_checker
from app.models.settings import General, NodeHealthSettings
from app.node.bridge import create_node
from app.operation.node import NodeOperation


class _Stub:
    """gRPC stub of a node: every RPC answers at once, or none ever does."""

    def __init__(self, hang: bool = False):
        self.hang = hang
        self.calls: dict[str, int] = {}

    def __getattr__(self, name):
        if name.startswith("_"):
            raise AttributeError(name)

        async def rpc(_request, metadata=None):
            self.calls[name] = self.calls.get(name, 0) + 1
            if self.hang:
                await asyncio.sleep(3600)
            return SimpleNamespace(stats=[])

        return rpc


class _FakeDB:
    async def __aenter__(self):
        return object()

    async def __aexit__(self, *args):
        return False


def _db_node(node_id: int) -> SimpleNamespace:
    return SimpleNamespace(id=node_id, name=f"node-{node_id}", status=NodeStatus.connected, default_timeout=30)


def _error_status_writes() -> set[int]:
    return {
        call.args[1]
        for call in NodeOperation._update_single_node_status.await_args_list
        if call.args[2] is NodeStatus.error
    }


@pytest.fixture
def settings(monkeypatch):
    """The checker as the job leader, with three failures needed to report a node."""
    health = NodeHealthSettings.model_construct(fail_threshold=3, recover_threshold=2, probe_timeout=1, max_backoff=60)
    general = General.model_construct(node_health=health)

    async def get_general_settings():
        return general

    for cache in ("_health_streaks", "_probe_backoffs", "_core_starting_since"):
        monkeypatch.setattr(node_checker, cache, {})
    monkeypatch.setattr(node_checker, "general_settings", get_general_settings)
    monkeypatch.setattr(node_checker, "_owns_health_checks", lambda: True)
    monkeypatch.setattr(node_checker, "needs_shared_bridge_memory", lambda: False)
    monkeypatch.setattr(node_checker, "GetDB", lambda: _FakeDB())
    monkeypatch.setattr(node_checker, "get_bridge_memory", lambda: (None, None, None))
    monkeypatch.setattr(NodeOperation, "_update_single_node_status", AsyncMock(return_value=True))
    monkeypatch.setattr(node_checker.node_operator, "connect_single_node", AsyncMock())
    return health


def _fake_node(get_health: AsyncMock | None = None) -> MagicMock:
    node = MagicMock()
    node.requires_hard_reset.return_value = False
    node.get_lifecycle_state = AsyncMock(return_value=None)
    node.update_observed_lifecycle = AsyncMock()
    node.get_health = get_health if get_health is not None else AsyncMock(return_value=Health.HEALTHY)
    node.set_health = AsyncMock()
    node.get_backend_stats = AsyncMock()
    return node


@pytest.fixture
async def panel(settings, monkeypatch):
    """Five connected nodes with real bridge objects, as on the client's panel."""
    for cache in ("_check_tasks", "_sync_recovery_deadlines", "_version_refresh_deadlines"):
        monkeypatch.setattr(node_checker, cache, {})
    monkeypatch.setattr(node_checker, "_node_loop_tasks", [])
    monkeypatch.setattr(node_checker.job_settings, "core_health_check_interval", 10)
    monkeypatch.setattr(node_checker, "NODE_CHECK_SEM", asyncio.Semaphore(5))
    monkeypatch.setattr(node_checker.notification, "recovered_node", AsyncMock())

    nodes, stubs, db_nodes = {}, {}, []
    for index in range(1, 6):
        node = create_node(
            connection=NodeType.grpc,
            address="127.0.0.1",
            port=1,
            api_port=1,
            server_ca=certifi.contents(),
            api_key=str(uuid4()),
            name=f"node-{index}",
            node_id=f"slow-node-{uuid4()}",
            default_timeout=30,
            internal_timeout=30,
        )
        stubs[index] = _Stub()
        node._client = stubs[index]
        await node.connect("0.5.4", "26.10.21")
        nodes[index] = node
        db_nodes.append(_db_node(index))
    monkeypatch.setattr(node_checker, "get_nodes", AsyncMock(return_value=(db_nodes, len(db_nodes))))
    monkeypatch.setattr(node_checker.node_manager, "get_nodes", AsyncMock(return_value=nodes))

    yield SimpleNamespace(nodes=nodes, stubs=stubs, db_nodes=db_nodes)

    await node_checker._stop_node_loops()
    for node in nodes.values():
        await node.set_health(Health.INVALID)


@pytest.mark.asyncio
async def test_one_node_that_never_answers_leaves_the_other_four_healthy(panel):
    """Five nodes, five check slots: the probe queue is not what takes healthy nodes down."""
    slow = _Stub(hang=True)
    panel.stubs[3] = slow
    panel.nodes[3]._client = slow

    for _ in range(4):
        await node_checker.node_health_check()
        await asyncio.sleep(0.3)

    probed = {node_id: stub.calls.get("GetBackendStats", 0) for node_id, stub in panel.stubs.items()}
    assert [probed[node_id] for node_id in (1, 2, 4, 5)] == [4, 4, 4, 4]
    # The slow node is asked once per run until its status says error; it never answers.
    assert probed[3] >= 1
    assert _error_status_writes() == {3}
    assert [(await panel.nodes[node_id].get_health()).name for node_id in (1, 2, 4, 5)] == ["HEALTHY"] * 4


async def _never_answers(*args, **kwargs):
    await asyncio.sleep(3600)


@pytest.mark.asyncio
async def test_a_health_read_that_waited_is_not_a_confirmed_failure(settings, monkeypatch):
    """`get_health()` waits behind the node's own lock while the node itself would answer at once."""
    monkeypatch.setattr(node_checker, "_HEALTH_READ_TIMEOUT", 0.05)
    node = _fake_node(get_health=AsyncMock(side_effect=_never_answers))
    db_node = _db_node(8)

    # A check whose health read hangs must still come back, and having confirmed nothing.
    for _ in range(settings.fail_threshold):
        await asyncio.wait_for(node_checker.process_node_health_check(db_node, node), timeout=2)

    # The node itself was never asked anything, so nothing was confirmed: no
    # failure streak, no BROKEN, no status written.
    assert node.get_backend_stats.await_count == 0
    assert NodeOperation._update_single_node_status.await_count == 0
    assert node.set_health.await_count == 0


@pytest.mark.asyncio
async def test_a_health_read_that_waited_does_not_break_a_streak_of_confirmed_failures(settings, monkeypatch):
    """Confirmed failures still add up; an unconfirmed read in between must not reset them."""
    monkeypatch.setattr(node_checker, "_HEALTH_READ_TIMEOUT", 0.05)
    answering = AsyncMock(return_value=Health.HEALTHY)
    waiting = AsyncMock(side_effect=_never_answers)
    node = _fake_node(get_health=answering)
    # The node is asked and does not answer: a confirmed failure.
    node.get_backend_stats = AsyncMock(side_effect=TimeoutError)
    db_node = _db_node(9)

    await node_checker.process_node_health_check(db_node, node)
    await node_checker.process_node_health_check(db_node, node)
    # The third read waits for the lock; nothing about the node was learned.
    node.get_health = waiting
    await asyncio.wait_for(node_checker.process_node_health_check(db_node, node), timeout=2)
    assert NodeOperation._update_single_node_status.await_count == 0

    # The next confirmed failure is the third in a row.
    node.get_health = answering
    await node_checker.process_node_health_check(db_node, node)
    assert [call.args[2] for call in NodeOperation._update_single_node_status.await_args_list] == [NodeStatus.error]
