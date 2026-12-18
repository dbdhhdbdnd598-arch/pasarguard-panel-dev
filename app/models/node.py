import base64
import re
import struct
from enum import Enum
from ipaddress import IPv4Address, IPv6Address, ip_address
from uuid import UUID

from cryptography.x509 import load_pem_x509_certificate
from pydantic import BaseModel, ConfigDict, Field, SecretStr, computed_field, field_validator, model_validator

from app.db.models import DataLimitResetStrategy, NodeConnectionType, NodeStatus
from app.models.stats import Period

from .validators import ListValidator, OptionalAwareDatetime, ProxyValidator

# Basic PEM format validation
CERT_PATTERN = r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----"
KEY_PATTERN = r"-----BEGIN (?:RSA )?PRIVATE KEY-----"

SECONDS_IN_DAY = 86400
SECONDS_IN_WEEK = 604800
SECONDS_IN_MONTH = 2678400  # 31 days
SECONDS_IN_YEAR = 31536000  # 365 days


class UsageTable(str, Enum):
    node_user_usages = "node_user_usages"
    node_usages = "node_usages"
    node_outbound_usages = "node_outbound_usages"


class GeoFilseRegion(str, Enum):
    iran = "iran"
    china = "china"
    russia = "russia"


class NodeSettings(BaseModel):
    min_node_version: str = "v1.0.0"


class Node(BaseModel):
    name: str
    address: str
    port: int = 62050
    api_port: int = 62051
    usage_coefficient: float = Field(ge=0, default=1.0)
    connection_type: NodeConnectionType
    server_ca: str = Field(default="", description="PEM trust certificate. Inactive when certificate_sha256 is set.")
    certificate_sha256: str | None = Field(
        default=None,
        description="SHA-256 of the leaf certificate DER. Takes precedence over PEM; neither field uses system trust.",
    )
    keep_alive: int
    core_config_id: int
    api_key: str
    data_limit: int = Field(default=0)
    data_limit_reset_strategy: DataLimitResetStrategy = Field(default=DataLimitResetStrategy.no_reset)
    reset_time: int = Field(default=-1)
    default_timeout: int = Field(default=10, ge=3)
    internal_timeout: int = Field(default=15, ge=3, le=60)
    proxy_url: str | None = Field(default=None, max_length=256)


class NodeCreate(Node):
    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "name": "DE node",
                "address": "192.168.1.1",
                "port": 62050,
                "usage_coefficient": 1,
                "server_ca": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
                "connection_type": "grpc",
                "keep_alive": 60,
                "core_config_id": 1,
                "api_key": "valid uuid",
            }
        }
    )

    @field_validator("address")
    @classmethod
    def validate_address(cls, v: str) -> str:
        if not v:
            return v
        try:
            ip_address(v)
            return v
        except ValueError:
            if v.lower() == "localhost":
                return v
            # Regex for domain validation
            if re.match(r"^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,14}$", v):
                return v
            raise ValueError("Invalid address format, must be a valid IPv4/IPv6 or domain")

    @field_validator("port")
    @classmethod
    def validate_port(cls, v: int) -> int:
        if not v:
            return v
        if not 1 <= v <= 65535:
            raise ValueError("Port must be between 1 and 65535")
        return v

    @field_validator("server_ca")
    @classmethod
    def validate_certificate(cls, v: str | None) -> str | None:
        if v is None:
            return None

        v = v.strip()
        if not v:
            return ""

        # Check for PEM certificate format
        if not re.search(CERT_PATTERN, v, re.DOTALL):
            raise ValueError("Invalid certificate format - must contain PEM certificate blocks")

        # Check for private key material
        if re.search(KEY_PATTERN, v):
            raise ValueError("Certificate contains private key material")

        if len(v) > 2048:
            raise ValueError("Certificate too large (max 2048 characters)")

        try:
            load_pem_x509_certificate(v.encode("utf-8"))
        except Exception:
            raise ValueError("Invalid certificate structure")

        return v

    @field_validator("certificate_sha256")
    @classmethod
    def validate_certificate_sha256(cls, value: str | None) -> str | None:
        if value is None or value == "":
            return None
        if not re.fullmatch(r"(?:[0-9a-fA-F]{64}|[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){31})", value):
            raise ValueError("Certificate SHA-256 must be 64 hexadecimal characters or 32 colon-separated byte pairs")
        return value.replace(":", "").lower()

    @field_validator("api_key", mode="before")
    @classmethod
    def validate_api_key(cls, v) -> str:
        if not v:
            return
        try:
            UUID(v)
        except ValueError:
            raise ValueError("Invalid UUID format for api_key")
        return v

    @model_validator(mode="after")
    def validate_reset_time_for_strategy(self):
        if self.data_limit_reset_strategy is None:
            return self

        # Skip validation for no_reset strategy or -1 (interval-based)
        if self.data_limit_reset_strategy == DataLimitResetStrategy.no_reset or self.reset_time == -1:
            return self

        # Define max values for each strategy
        max_values = {
            DataLimitResetStrategy.day: SECONDS_IN_DAY,
            DataLimitResetStrategy.week: SECONDS_IN_WEEK,
            DataLimitResetStrategy.month: SECONDS_IN_MONTH,
            DataLimitResetStrategy.year: SECONDS_IN_YEAR,
        }

        max_value = max_values.get(self.data_limit_reset_strategy)
        if max_value and self.reset_time >= max_value:
            raise ValueError(
                f"reset_time must be less than {max_value} for {self.data_limit_reset_strategy.value} strategy, "
                f"got {self.reset_time}"
            )

        return self

    @field_validator("proxy_url")
    @classmethod
    def validate_proxy_url(cls, v):
        return ProxyValidator.validate_proxy_url(v)


# pasarguard://<base64url payload>, printed by the node installer and by `pg-node connection-string`.
# Layout: flags(1) | host(4, 16 or a DNS name) | port(2) | api_port(2) | api_key(16) | certificate sha256(32)
_CONNECTION_STRING = re.compile(r"pasarguard://([a-zA-Z0-9_-]{76,408})")


def decode_connection_string(value: str) -> dict:
    """Read a node connection string into the fields it carries; the name and core are chosen in the panel."""
    match = _CONNECTION_STRING.fullmatch(value.strip())
    if not match:
        raise ValueError("Not a PasarGuard node connection string")
    encoded = match[1]
    raw = base64.urlsafe_b64decode(encoded + "=" * (-len(encoded) % 4))
    if base64.urlsafe_b64encode(raw).decode().rstrip("=") != encoded:
        raise ValueError("Noncanonical encoding")
    flags = raw[0]
    host = raw[1:-52]
    port, api_port = struct.unpack("!HH", raw[-52:-48])
    if flags >> 4 or bool(flags & 8) != (api_port == 0):
        raise ValueError("Unsupported layout")
    if not 1 <= port <= 65535 or port == api_port:
        raise ValueError("Invalid port in the connection string")
    match flags & 3:
        case 0:
            address = str(IPv4Address(host))
        case 1:
            address = str(IPv6Address(host))
        case 2:
            address = host.decode("ascii")
            if ":" in address or re.fullmatch(r"[0-9.]+", address):
                raise ValueError("Expected a DNS name")
        case _:
            raise ValueError("Unknown address type")
    return {
        "address": address,
        "connection_type": NodeConnectionType.rest if flags & 4 else NodeConnectionType.grpc,
        "port": port,
        "api_port": api_port,
        "api_key": str(UUID(bytes=raw[-48:-32])),
        "certificate_sha256": raw[-32:].hex(),
    }


class NodeConnect(BaseModel):
    """A node described by the connection string its installer prints."""

    connection_string: SecretStr = Field(max_length=512)
    name: str = Field(min_length=1, max_length=256)
    core_config_id: int

    @field_validator("name")
    @classmethod
    def validate_name(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Name cannot be blank")
        return stripped

    @field_validator("connection_string")
    @classmethod
    def validate_connection_string(cls, value: SecretStr) -> SecretStr:
        decode_connection_string(value.get_secret_value())
        return value

    def to_node_create(self) -> NodeCreate:
        return NodeCreate(
            **decode_connection_string(self.connection_string.get_secret_value()),
            name=self.name,
            keep_alive=60,
            core_config_id=self.core_config_id,
        )


class NodeModify(NodeCreate):
    name: str | None = Field(default=None)
    address: str | None = Field(default=None)
    port: int | None = Field(default=None)
    status: NodeStatus | None = Field(default=None)
    usage_coefficient: float | None = Field(default=None, ge=0)
    server_ca: str | None = Field(default=None)
    connection_type: NodeConnectionType | None = Field(default=None)
    keep_alive: int | None = Field(default=None)
    core_config_id: int | None = Field(default=None)
    api_key: str | None = Field(default=None)
    data_limit: int | None = None
    data_limit_reset_strategy: DataLimitResetStrategy | None = None
    reset_time: int | None = None
    default_timeout: int | None = Field(default=None, ge=3)
    internal_timeout: int | None = Field(default=None, ge=3, le=60)

    model_config = ConfigDict(
        json_schema_extra={
            "example": {
                "name": "DE node",
                "address": "192.168.1.1",
                "port": 62050,
                "status": "disabled",
                "usage_coefficient": 1.0,
                "connection_type": "grpc",
                "server_ca": "-----BEGIN CERTIFICATE-----\n...\n-----END CERTIFICATE-----",
                "keep_alive": 60,
                "core_config_id": 1,
                "api_key": "valid uuid",
            }
        }
    )


class NodeResponse(Node):
    server_ca: str
    id: int
    sort_order: int = 0
    api_key: str | None
    core_config_id: int | None
    xray_version: str | None
    node_version: str | None
    status: NodeStatus
    message: str | None
    uplink: int = 0
    downlink: int = 0
    lifetime_uplink: int | None = None
    lifetime_downlink: int | None = None

    model_config = ConfigDict(from_attributes=True)

    @computed_field
    @property
    def core_version(self) -> str | None:
        return self.xray_version


class NodesResponse(BaseModel):
    nodes: list[NodeResponse]
    total: int


class NodeSimple(BaseModel):
    """Lightweight node model with only id and name for performance."""

    id: int
    name: str
    status: NodeStatus
    core_config_id: int | None = None
    model_config = ConfigDict(from_attributes=True)


class NodesSimpleResponse(BaseModel):
    """Response model for lightweight node list."""

    nodes: list[NodeSimple]
    total: int


class NodeSimpleSortField(str, Enum):
    id = "id"
    node_name = "name"


class SortDirection(str, Enum):
    asc = "asc"
    desc = "desc"


class NodeSimpleSortOption(str, Enum):
    id = "id"
    node_name = "name"
    desc_id = "-id"
    desc_node_name = "-name"

    @property
    def field(self) -> NodeSimpleSortField:
        return NodeSimpleSortField(self.value.lstrip("-"))

    @property
    def direction(self) -> SortDirection:
        return SortDirection.desc if self.value.startswith("-") else SortDirection.asc


class NodeListQuery(BaseModel):
    core_id: int | None = None
    offset: int | None = None
    limit: int | None = None
    ids: list[int] | None = None
    status: NodeStatus | list[NodeStatus] | None = None
    enabled: bool = False
    search: str | None = None


class NodeSimpleListQuery(BaseModel):
    ids: list[int] | None = None
    offset: int | None = None
    limit: int | None = None
    search: str | None = None
    sort: list[NodeSimpleSortOption] = Field(default_factory=list)
    all: bool = False

    @field_validator("sort", mode="before")
    @classmethod
    def validate_sort(cls, value):
        return ListValidator.normalize_enum_list_input(value, NodeSimpleSortOption)


class NodeUsageQuery(BaseModel):
    period: Period = Field(default=Period.hour)
    node_id: int | None = None
    group_by_node: bool = False
    start: OptionalAwareDatetime = Field(default=None, examples=["2024-01-01T00:00:00+03:30"])
    end: OptionalAwareDatetime = Field(default=None, examples=["2024-01-31T23:59:59+03:30"])


class NodeOutboundUsageQuery(BaseModel):
    period: Period = Field(default=Period.hour)
    node_id: int | None = None
    group_by_node: bool = False
    start: OptionalAwareDatetime = Field(default=None, examples=["2024-01-01T00:00:00+03:30"])
    end: OptionalAwareDatetime = Field(default=None, examples=["2024-01-31T23:59:59+03:30"])


class NodeStatsPeriodQuery(BaseModel):
    period: Period = Field(default=Period.hour)
    start: OptionalAwareDatetime = Field(default=None, examples=["2024-01-01T00:00:00+03:30"])
    end: OptionalAwareDatetime = Field(default=None, examples=["2024-01-31T23:59:59+03:30"])


class NodeClearUsageQuery(BaseModel):
    start: OptionalAwareDatetime = Field(default=None)
    end: OptionalAwareDatetime = Field(default=None)


class NodeNotification(BaseModel):
    """Lightweight node model for sending notifications without database fetch."""

    id: int
    name: str
    xray_version: str | None = None
    node_version: str | None = None
    message: str | None = None

    model_config = ConfigDict(from_attributes=True)

    @computed_field
    @property
    def core_version(self) -> str | None:
        return self.xray_version


class UserIPList(BaseModel):
    """User IP list - mapping of IP addresses to connection counts"""

    ips: dict[str, int]  # {ip_address: connection_count}


class UserIPListAll(BaseModel):
    """User IP lists for all nodes"""

    nodes: dict[int, UserIPList | None]  # {node_id: UserIPList | None}


class NodeCoreUpdate(BaseModel):
    core_version: str = Field(default="latest", pattern=r"^(latest|v?\d+\.\d+\.\d+)$", examples=["v25.8.31"])

    @field_validator("core_version")
    @classmethod
    def add_v_prefix(cls, value: str) -> str:
        # node-serviced and pg-node look versions up by release tag, which always starts with "v".
        if value != "latest" and not value.startswith("v"):
            return f"v{value}"
        return value


class NodeGeoFilesUpdate(BaseModel):
    region: GeoFilseRegion = Field(default=GeoFilseRegion.iran, examples=["iran"])


class BulkNodeSelection(BaseModel):
    """Model for bulk node selection by IDs"""

    ids: set[int] = Field(default_factory=set)

    @field_validator("ids", mode="after")
    @classmethod
    def ids_validator(cls, v):
        return ListValidator.not_null_list(list(v), "node")


class RemoveNodesResponse(BaseModel):
    """Response model for bulk node deletion"""

    nodes: list[str]
    count: int


class BulkNodesActionResponse(BaseModel):
    """Response model for bulk node actions."""

    nodes: list[str]
    count: int
