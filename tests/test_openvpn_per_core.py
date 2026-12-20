"""One .ovpn per OpenVPN core: the servers of one core share a PKI, so they can sit in one file as <connection>
blocks the client fails over across; a file that mixed cores would carry a CA OpenVPN rejects for the others."""

import io
import re
import zipfile

import pytest

from app.subscription.openvpn import (
    OpenVPNConfiguration,
    openvpn_core_profiles,
    openvpn_server_profiles,
    profile_file_stem,
)
from tests.test_openvpn_subscription import CA, TLS_CRYPT, _inbound, _settings


# A second core's PKI: a genuinely valid CA certificate and tls-crypt key of its own.
def _other_pki() -> tuple[str, str]:
    from datetime import UTC, datetime as dt, timedelta

    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Test Second OpenVPN CA")])
    now = dt.now(UTC)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - timedelta(days=1))
        .not_valid_after(now + timedelta(days=365))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    ca = cert.public_bytes(serialization.Encoding.PEM).decode()
    tls = TLS_CRYPT.replace("\n", "\n", 1)
    lines = TLS_CRYPT.splitlines()
    tls = "\n".join([lines[0], *("f" * len(line) for line in lines[1:-1]), lines[-1]]) + "\n"
    return ca, tls


OTHER_CA, OTHER_TLS = _other_pki()
assert OTHER_CA != CA and OTHER_TLS != TLS_CRYPT


def _core_inbound(
    core_id: int,
    core_name: str,
    *,
    tag: str,
    network: str = "udp",
    port: int = 1194,
    ca: str = CA,
    tls: str = TLS_CRYPT,
):
    inbound = _inbound(tag=tag, network=network, port=port, ca_cert=ca, tls_crypt_key=tls)
    inbound.openvpn_core_id = core_id
    return inbound


CORE_NAMES = {7: "Amsterdam", 9: "Tehran"}


def _two_cores():
    """Core 7 (one udp and one tcp instance) and core 9 (one udp instance, another PKI), one host each."""
    return [
        ("198.51.100.7", _core_inbound(7, "Amsterdam", tag="ams-udp")),
        ("198.51.100.8", _core_inbound(7, "Amsterdam", tag="ams-tcp", network="tcp", port=443)),
        ("203.0.113.9", _core_inbound(9, "Tehran", tag="teh-udp", ca=OTHER_CA, tls=OTHER_TLS)),
    ]


def _profiles(remotes, settings=None, **kwargs):
    return openvpn_core_profiles(remotes, settings or _settings(), core_names=CORE_NAMES, **kwargs)


# --- grouping: one file per core, every instance of the core in it ---


def test_one_file_per_core_and_every_instance_of_the_core_in_it():
    profiles = _profiles(_two_cores())

    assert sorted(profiles) == sorted(["pg-42-openvpn-amsterdam.ovpn", "pg-42-openvpn-tehran.ovpn"])
    amsterdam = profiles["pg-42-openvpn-amsterdam.ovpn"]
    # Both instances of the core are connection blocks: udp and tcp.
    assert re.findall(r"^remote (\S+) (\d+) (udp|tcp)$", amsterdam, re.MULTILINE) == [
        ("198.51.100.7", "1194", "udp"),
        ("198.51.100.8", "443", "tcp"),
    ]


def test_each_file_carries_its_own_cores_pki_and_nothing_of_the_others():
    profiles = _profiles(_two_cores())

    amsterdam, tehran = profiles["pg-42-openvpn-amsterdam.ovpn"], profiles["pg-42-openvpn-tehran.ovpn"]
    assert amsterdam.count("<ca>") == 1 and tehran.count("<ca>") == 1
    assert amsterdam.count("<tls-crypt>") == 1 and tehran.count("<tls-crypt>") == 1
    assert CA.strip() in amsterdam and OTHER_CA.strip() not in amsterdam
    assert OTHER_CA.strip() in tehran and CA.strip() not in tehran
    assert TLS_CRYPT.strip() in amsterdam and OTHER_TLS.strip() not in amsterdam
    assert OTHER_TLS.strip() in tehran and TLS_CRYPT.strip() not in tehran


def test_the_ca_and_tls_crypt_come_before_the_connection_blocks_in_every_file():
    for name, profile in _profiles(_two_cores()).items():
        assert profile.index("</tls-crypt>") < profile.index("<connection>"), name


def test_the_file_holds_the_users_credentials_inline():
    profiles = _profiles(_two_cores(), _settings(password="the-password"))

    for name, profile in profiles.items():
        assert profile.endswith("<auth-user-pass>\npg-42\nthe-password\n</auth-user-pass>\n"), name


def test_no_auth_file_is_referenced():
    for name, profile in _profiles(_two_cores()).items():
        assert "auth-user-pass " not in profile, name


def test_a_single_core_with_one_instance_is_a_file_with_one_connection():
    profiles = _profiles([("198.51.100.7", _core_inbound(7, "Amsterdam", tag="ams-udp"))])

    assert list(profiles) == ["pg-42-openvpn-amsterdam.ovpn"]
    assert len(re.findall(r"^<connection>$", profiles["pg-42-openvpn-amsterdam.ovpn"], re.MULTILINE)) == 1


def test_a_user_with_no_credentials_gets_no_files():
    assert openvpn_core_profiles(_two_cores(), {}, core_names=CORE_NAMES) == {}


def test_a_remote_without_a_core_is_left_out_of_the_per_core_files():
    """A host whose inbound carries no core (a host cached before cores were marked) cannot be placed in a
    core's file; it is not dropped from the default profile, which does not ask for a core."""
    orphan_address = "192.0.2.55"
    orphan = _inbound(tag="orphan")
    profiles = _profiles([(orphan_address, orphan), *_two_cores()])

    assert sorted(profiles) == ["pg-42-openvpn-amsterdam.ovpn", "pg-42-openvpn-tehran.ovpn"]
    assert all(orphan_address not in profile for profile in profiles.values())


# --- asking for one core ---


def test_asking_for_a_core_gives_that_cores_file_and_nothing_else():
    remotes = _two_cores()

    tehran = _profiles(remotes, core_id=9)

    assert list(tehran) == ["pg-42-openvpn-tehran.ovpn"]
    assert (
        "203.0.113.9" in tehran["pg-42-openvpn-tehran.ovpn"]
        and "198.51.100.7" not in tehran["pg-42-openvpn-tehran.ovpn"]
    )


def test_asking_for_a_core_the_user_cannot_reach_gives_nothing():
    assert _profiles(_two_cores(), core_id=123) == {}


def test_the_cores_the_user_can_reach_in_a_stable_order():
    remotes = _two_cores()

    profiles = _profiles(remotes)

    assert list(profiles) == ["pg-42-openvpn-amsterdam.ovpn", "pg-42-openvpn-tehran.ovpn"]


# --- naming ---


@pytest.mark.parametrize(
    ("name", "stem"),
    [
        ("Amsterdam", "amsterdam"),
        ("NL 01", "nl-01"),
        ("تهران", "openvpn"),
        ("a/b\\c:d*e?f", "a-b-c-d-e-f"),
        ("", "openvpn"),
    ],
)
def test_the_core_name_becomes_a_file_safe_slug(name, stem):
    assert profile_file_stem(name) == stem


# --- the zip ---


def _zip(conf):
    with zipfile.ZipFile(io.BytesIO(conf.render(core_names=CORE_NAMES))) as archive:
        assert archive.testzip() is None
        return {name: archive.read(name).decode() for name in archive.namelist()}


def test_the_zip_holds_one_ovpn_per_server_every_core():
    """The zip is one file per server, not per core: a core with udp and tcp servers gives two files, each
    with a single remote under the core's own PKI."""
    conf = OpenVPNConfiguration(variant="all")
    for address, inbound in _two_cores():
        conf.add(inbound.remark, address, inbound, _settings())
    files = _zip(conf)

    # The hosts of the fixture are all named "NL": the tcp server keeps the bare name, the two udp servers
    # both get their tag so neither name depends on the order of the hosts.
    assert sorted(files) == [
        "pg-42-openvpn-nl-ams-udp-udp.ovpn",
        "pg-42-openvpn-nl-tcp.ovpn",
        "pg-42-openvpn-nl-teh-udp-udp.ovpn",
    ]
    by_addr = {re.findall(r"^remote (\S+) (\d+) (udp|tcp)$", body, re.MULTILINE)[0][0]: body for body in files.values()}
    for body in files.values():
        assert body.count("<connection>") == 1, body
    # Each file carries its own core's CA and never the other's.
    assert CA.strip() in by_addr["198.51.100.7"] and OTHER_CA.strip() not in by_addr["198.51.100.7"]
    assert CA.strip() in by_addr["198.51.100.8"] and OTHER_CA.strip() not in by_addr["198.51.100.8"]
    assert OTHER_CA.strip() in by_addr["203.0.113.9"] and CA.strip() not in by_addr["203.0.113.9"]


def _named(remark: str, tag: str, network: str = "udp", port: int = 1194):
    """A host's inbound as the panel builds it: the inbound carries the host's own remark (app/core/hosts.py)."""
    inbound = _core_inbound(7, "Amsterdam", tag=tag, network=network, port=port)
    inbound.remark = remark
    return inbound


def test_a_zip_file_is_named_after_the_host_and_the_transport():
    """<username>-openvpn-<host>-<udp|tcp>.ovpn. A host named alike on both transports is told apart by the
    transport; a remark that keeps nothing of a file name falls back to the inbound tag."""
    remotes = [
        ("198.51.100.1", _named("Netherlands 01", "ams-udp")),
        ("198.51.100.2", _named("Netherlands 01", "ams-tcp", network="tcp", port=443)),
    ]
    conf = OpenVPNConfiguration(variant="all")
    for address, inbound in remotes:
        conf.add(inbound.remark, address, inbound, _settings())
    assert sorted(_zip(conf)) == ["pg-42-openvpn-netherlands-01-tcp.ovpn", "pg-42-openvpn-netherlands-01-udp.ovpn"]

    remotes = [("198.51.100.1", _named("تهران", "ams-udp")), ("198.51.100.2", _named("تهران", "ams-tcp", "tcp", 443))]
    profiles = openvpn_server_profiles(remotes, _settings())
    assert sorted(profiles) == ["pg-42-openvpn-ams-tcp-tcp.ovpn", "pg-42-openvpn-ams-udp-udp.ovpn"]


def test_two_servers_of_one_core_named_alike_never_collide():
    """Same remark on two udp servers of one core (two instances): the tag keeps the files apart."""
    remotes = [("198.51.100.1", _named("Edge", "ams-a")), ("198.51.100.2", _named("Edge", "ams-b", port=1195))]
    profiles = openvpn_server_profiles(remotes, _settings())
    assert set(profiles) == {"pg-42-openvpn-edge-ams-a-udp.ovpn", "pg-42-openvpn-edge-ams-b-udp.ovpn"}


def test_the_zip_of_a_user_without_credentials_is_empty():
    conf = OpenVPNConfiguration(variant="all")
    for address, inbound in _two_cores():
        conf.add(inbound.remark, address, inbound, {})
    assert conf.render(core_names=CORE_NAMES) == b""


def test_two_cores_with_one_name_never_share_a_file():
    """Two cores named alike, or with a name that is no file name: the core's id keeps the files apart."""
    remotes = _two_cores()
    profiles = openvpn_core_profiles(remotes, _settings(), core_names={7: "Edge", 9: "Edge"})

    assert sorted(profiles) == ["pg-42-openvpn-edge-7.ovpn", "pg-42-openvpn-edge-9.ovpn"]


def test_a_core_without_a_name_is_told_apart_by_its_id():
    profiles = openvpn_core_profiles(_two_cores(), _settings(), core_names={})

    assert sorted(profiles) == ["pg-42-openvpn-7.ovpn", "pg-42-openvpn-9.ovpn"]
