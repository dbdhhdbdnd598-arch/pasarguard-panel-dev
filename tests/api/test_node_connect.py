import base64
import ipaddress
import json
import struct
from pathlib import Path
from unittest.mock import AsyncMock
from uuid import UUID

import pytest
from fastapi import HTTPException, status

from app.models.node import NodeConnect, decode_connection_string
from tests.api import client, helpers
from tests.api.helpers import auth_headers
from tests.api.test_node import sample_node_response

FINGERPRINT = "cd" * 32
API_KEY = UUID("0f2e9d8c-7b6a-4f5e-9d3c-2b1a0f9e8d7c")
UPSTREAM_FIXTURES = Path(__file__).resolve().parents[1] / "node-connections.json"


def _v4(address: str = "203.0.113.10") -> str:
    return encode_connection(address)


def encode_connection(address: str, protocol: str = "grpc", port: int = 62050, api_port: int = 62051) -> str:
    """Build the string the way the node installer does."""
    try:
        ip = ipaddress.ip_address(address)
        flags, host = (0 if ip.version == 4 else 1), ip.packed
    except ValueError:
        flags, host = 2, address.encode()
    flags |= 4 if protocol == "rest" else 0
    flags |= 8 if api_port == 0 else 0
    payload = bytes([flags]) + host + struct.pack("!HH", port, api_port) + API_KEY.bytes + bytes.fromhex(FINGERPRINT)
    return "pasarguard://" + base64.urlsafe_b64encode(payload).decode().rstrip("=")


# ---- the connection string -> NodeCreate mapping ----


@pytest.mark.parametrize("address, protocol, api_port, value", json.loads(UPSTREAM_FIXTURES.read_text()))
def test_decodes_the_connection_strings_published_by_pasarguard(address, protocol, api_port, value):
    node = decode_connection_string(value)

    assert (node["address"], node["connection_type"].value, node["port"], node["api_port"]) == (
        address,
        protocol,
        62050,
        api_port,
    )
    assert node["certificate_sha256"] == "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f"
    assert node["api_key"] == "00010203-0405-0607-0809-0a0b0c0d0e0f"


@pytest.mark.parametrize(
    "address, protocol, api_port",
    [
        ("203.0.113.10", "grpc", 62051),
        ("2001:db8::1", "rest", 62051),
        ("node.example.org", "grpc", 0),
    ],
)
def test_round_trips_the_string_the_installer_builds(address, protocol, api_port):
    node = decode_connection_string(encode_connection(address, protocol, api_port=api_port))

    assert (node["address"], node["connection_type"].value, node["port"], node["api_port"]) == (
        address,
        protocol,
        62050,
        api_port,
    )
    assert node["certificate_sha256"] == FINGERPRINT
    assert node["api_key"] == str(API_KEY)


def test_connect_model_keeps_the_name_and_core_chosen_in_the_panel():
    model = NodeConnect(connection_string=encode_connection("203.0.113.10"), name="  enrolled  ", core_config_id=3)

    node = model.to_node_create()

    assert (node.name, node.core_config_id) == ("enrolled", 3)
    assert node.address == "203.0.113.10"
    assert node.certificate_sha256 == FINGERPRINT
    assert node.api_key == str(API_KEY)


def test_connect_model_rejects_a_blank_name():
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        NodeConnect(connection_string=encode_connection("203.0.113.10"), name="   ", core_config_id=3)


def test_connect_model_tolerates_surrounding_whitespace_and_a_newline():
    model = NodeConnect(
        connection_string="  " + encode_connection("203.0.113.10") + "\n", name="pasted", core_config_id=3
    )

    assert model.to_node_create().address == "203.0.113.10"


def test_connection_string_is_a_secret_in_errors_and_logs():
    value = encode_connection("203.0.113.10")
    model = NodeConnect(connection_string=value, name="x", core_config_id=3)

    assert value not in repr(model)
    assert value not in model.model_dump_json()


@pytest.mark.parametrize(
    "bad",
    [
        "",
        "not a connection string",
        "pasarguard://" + "A" * 100,  # decodes, but the layout is nonsense
        "pasarguard://AMs",  # too short to hold the fixed tail
        "pasarguard://cGFzc3dvcmQ=",  # not base64url without padding
        "http://" + encode_connection("203.0.113.10").removeprefix("pasarguard://"),  # wrong scheme
        encode_connection("203.0.113.10") + "A",  # trailing junk changes the canonical encoding
    ],
)
def test_rejects_malformed_strings(bad):
    from pydantic import ValidationError

    with pytest.raises(ValidationError):
        NodeConnect(connection_string=bad, name="x", core_config_id=3)


def test_rejects_a_zero_service_port_and_port_equal_to_the_maintenance_port():
    with pytest.raises(ValueError, match="port"):
        decode_connection_string(encode_connection("203.0.113.10", port=0))
    with pytest.raises(ValueError, match="port"):
        decode_connection_string(encode_connection("203.0.113.10", port=62050, api_port=62050))


# ---- the endpoint wiring ----


@pytest.fixture
def register_mock(monkeypatch: pytest.MonkeyPatch):
    register = AsyncMock(name="register_node")
    monkeypatch.setattr("app.routers.node.node_operator.register_node", register)
    return register


def test_endpoint_hands_the_string_name_and_core_to_the_operator(access_token, register_mock):
    register_mock.return_value = sample_node_response(id=10, name="enrolled")

    response = client.post(
        "/api/node/connect",
        headers=auth_headers(access_token),
        json={"connection_string": _v4(), "name": "enrolled", "core_config_id": 3},
    )

    assert response.status_code == status.HTTP_201_CREATED, response.text
    given = register_mock.await_args.args[1]
    assert isinstance(given, NodeConnect)
    assert given.to_node_create().address == "203.0.113.10"
    assert (given.name, given.core_config_id) == ("enrolled", 3)


def test_endpoint_answers_422_for_a_malformed_string_without_touching_the_operator(access_token, register_mock):
    response = client.post(
        "/api/node/connect",
        headers=auth_headers(access_token),
        json={"connection_string": "not a connection string", "name": "x", "core_config_id": 1},
    )

    assert response.status_code == status.HTTP_422_UNPROCESSABLE_ENTITY, response.text
    register_mock.assert_not_awaited()


def test_endpoint_passes_the_operators_refusal_through(access_token, register_mock):
    register_mock.side_effect = HTTPException(409, "A node with address 203.0.113.10:62050 is already registered")

    response = client.post(
        "/api/node/connect",
        headers=auth_headers(access_token),
        json={"connection_string": _v4(), "name": "x", "core_config_id": 1},
    )

    assert response.status_code == status.HTTP_409_CONFLICT, response.text
    assert "already registered" in response.json()["detail"]


def test_endpoint_needs_the_nodes_create_permission(access_token, register_mock):
    limited = helpers.create_admin(access_token, role_id=3)  # the pre-seeded role without any node permission
    limited_token = client.post(
        "/api/admin/token", data={"username": limited["username"], "password": limited["password"]}
    ).json()["access_token"]

    response = client.post(
        "/api/node/connect",
        headers=auth_headers(limited_token),
        json={"connection_string": _v4(), "name": "x", "core_config_id": 1},
    )

    assert response.status_code == status.HTTP_403_FORBIDDEN, response.text
    register_mock.assert_not_awaited()
    helpers.delete_admin(access_token, limited["username"])
