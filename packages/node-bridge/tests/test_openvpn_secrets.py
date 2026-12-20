import asyncio
import hashlib
import logging
import tomllib
import unittest
from pathlib import Path
from unittest.mock import patch

from aiohttp import web
from grpclib.client import Channel
from grpclib.const import Cardinality, Handler, Status
from grpclib.exceptions import GRPCError
from grpclib.server import Server

from PasarGuardNodeBridge.aiohttp_compat import LazyClientSession, make_timeout
from PasarGuardNodeBridge.common import service_grpc
from PasarGuardNodeBridge.common import service_pb2 as service
from PasarGuardNodeBridge.controller import mask_secrets
from PasarGuardNodeBridge.grpclib import Node as GrpcNode
from PasarGuardNodeBridge.rest import Node as RestNode
from PasarGuardNodeBridge.storage import InMemoryUserSyncStore
from PasarGuardNodeBridge.utils import create_proxy, create_user

PASSWORD = "S3cret-OpenVpn-Passw0rd"
MASK = "***"
VLESS_ID = "1e6a379b-a958-4329-bf1a-76419fc63f19"


class _Capture(logging.Handler):
    def __init__(self):
        super().__init__(level=logging.DEBUG)
        self.records = []

    def emit(self, record):
        self.records.append(record.getMessage())


def openvpn_user(email="1001", password=PASSWORD, inbounds=("openvpn-in",)):
    return create_user(
        email,
        create_proxy(
            openvpn_username="u1001",
            openvpn_password=password,
            openvpn_max_concurrent_connections=3,
        ),
        list(inbounds),
    )


def xray_user(email="2002", inbounds=("vless-in",)):
    return create_user(email, create_proxy(vless_id=VLESS_ID), list(inbounds))


PACKAGE_ROOT = Path(__file__).resolve().parents[1]


def package_project_table():
    return tomllib.loads((PACKAGE_ROOT / "pyproject.toml").read_text())["project"]


class MaskSecretsTest(unittest.TestCase):
    def test_replaces_the_password_of_the_users_in_the_text(self):
        text = f"openvpn user 1001: password {PASSWORD} refused for u1001"

        self.assertEqual(mask_secrets(text, [openvpn_user()]), f"openvpn user 1001: password {MASK} refused for u1001")

    def test_masks_every_occurrence(self):
        self.assertEqual(mask_secrets(f"{PASSWORD} and {PASSWORD}", [openvpn_user()]), f"{MASK} and {MASK}")

    def test_leaves_text_without_the_password_untouched(self):
        text = "failed to update users: proxy is not a UserManager"

        self.assertEqual(mask_secrets(text, [openvpn_user()]), text)

    def test_ignores_users_without_openvpn_and_blank_passwords(self):
        text = f"user password {PASSWORD}"
        blank = openvpn_user(password="")

        self.assertEqual(mask_secrets(text, [xray_user(), blank]), text)

    def test_masks_across_several_users(self):
        other = openvpn_user(email="1003", password="Another-Pass-42")
        self.assertEqual(mask_secrets(f"a={PASSWORD} b=Another-Pass-42", [openvpn_user(), other]), f"a={MASK} b={MASK}")

    def test_password_is_matched_literally_not_as_a_pattern(self):
        password = "p(a[ss]*w.+?rd^$|\\d"
        self.assertEqual(mask_secrets(f"pw={password} end", [openvpn_user(password=password)]), f"pw={MASK} end")

    def test_a_short_password_masks_every_occurrence_even_inside_other_words(self):
        # Over-masking the text about one rejected user is the safe direction; nothing is left behind.
        # "banana" holds "an" twice, so it becomes b + *** + *** + a.
        self.assertEqual(mask_secrets("banana and band", [openvpn_user(password="an")]), "b******a ***d b***d")


class RejectedOpenVpnUserPasswordTest(unittest.IsolatedAsyncioTestCase):
    def make_node(self, node_class, port=1):
        capture = _Capture()
        logger = logging.getLogger(f"mask-test-{node_class.__module__}-{id(capture)}")
        logger.setLevel(logging.DEBUG)
        logger.addHandler(capture)
        self.addCleanup(logger.removeHandler, capture)
        with patch("ssl.SSLContext.load_verify_locations"):
            node = node_class(
                address="127.0.0.1",
                port=port,
                api_port=1,
                server_ca="test",
                api_key="00000000-0000-0000-0000-000000000000",
                node_id="mask",
                user_sync_store=InMemoryUserSyncStore(),
                sync_poll_interval=0.01,
                logger=logger,
            )
        return node, capture

    async def close(self, node):
        await node.disconnect()
        await node._json_client.close()
        if isinstance(node, GrpcNode):
            node.channel.close()
        else:
            await node._client.close()

    async def test_held_rejection_masks_the_password_in_the_log_and_in_the_held_error(self):
        # The node's error text is external input: a node may echo the credentials it refused.
        detail = f"failed to update users: openvpn user 1001 password {PASSWORD} not allowed"
        for node_class in (GrpcNode, RestNode):
            with self.subTest(transport=node_class.__module__):
                node, capture = self.make_node(node_class)
                user = openvpn_user()
                try:
                    node._hold_rejected_user(user, detail)
                    held = node._sync_retries["1001"]
                    self.assertNotIn(PASSWORD, held.error)
                    self.assertIn(MASK, held.error)
                    self.assertIn("openvpn user 1001", held.error)
                    # The same rejection again reaches the error() report; it must be masked as well.
                    for _ in range(3):
                        node._hold_rejected_user(user, detail)
                finally:
                    await self.close(node)

                logged = "\n".join(capture.records)
                self.assertNotIn(PASSWORD, logged)
                self.assertIn(MASK, logged)
                self.assertIn("Node rejected user 1001", logged)

    async def test_users_without_openvpn_keep_their_rejection_text_unchanged(self):
        node, capture = self.make_node(GrpcNode)
        detail = f"failed to update users: user 2002 refused ({PASSWORD})"
        try:
            node._hold_rejected_user(xray_user(), detail)
            self.assertEqual(node._sync_retries["2002"].error, detail)
        finally:
            await self.close(node)

        self.assertIn(detail, "\n".join(capture.records))

    async def test_transport_masks_the_password_in_failed_users_detail_and_its_own_log(self):
        """Each transport masks the node's reply where it turns it into text, before the controller sees it."""
        detail = f"failed to update users: openvpn user 1001 password {PASSWORD} not allowed"
        rejections = [
            ("grpc", self.start_grpc, lambda: GRPCError(Status.INTERNAL, detail)),
            ("rest", self.start_rest, lambda: web.Response(status=500, text=detail)),
        ]
        for transport, start, make_rejection in rejections:
            with self.subTest(transport=transport):
                node, capture = await start(lambda emails, make_rejection=make_rejection: make_rejection())
                user = openvpn_user()
                try:
                    failed = await node.sync_users_chunked([user])
                    self.assertTrue(failed.rejected)
                    self.assertEqual(list(failed), [user])
                finally:
                    await self.close(node)

                self.assertNotIn(PASSWORD, failed.detail)
                self.assertIn(MASK, failed.detail)
                self.assertIn("openvpn user 1001", failed.detail)
                logged = "\n".join(capture.records)
                self.assertIn("sync failed for 1 user(s)", logged)
                self.assertNotIn(PASSWORD, logged)

    async def test_per_user_sync_path_masks_the_password_in_its_log(self):
        """Nodes without chunked sync get one request per user; a reply quoting the password is masked."""
        detail = f"failed to update users: openvpn user 1001 password {PASSWORD} not allowed"
        for start in (self.start_grpc_per_user, self.start_rest_per_user):
            with self.subTest(transport=start.__name__):
                node, capture = await start(detail)
                user = openvpn_user()
                try:
                    failed = await node._sync_batch_users([user])
                    self.assertEqual(list(failed), [user])
                finally:
                    await self.close(node)

                logged = "\n".join(capture.records)
                self.assertTrue(logged, "the failing request must be reported")
                self.assertNotIn(PASSWORD, logged)
                self.assertIn(MASK, logged)

    async def test_per_user_send_failure_masks_the_password_in_its_log(self):
        """A failure raised while sending one user's message is masked for that user (gRPC per-user path)."""
        node, capture = self.make_node(GrpcNode)

        class FailingStream:
            def open(self, **_):
                return self

            async def __aenter__(self):
                return self

            async def __aexit__(self, *exc):
                return False

            async def send_message(self, user):
                raise GRPCError(Status.CANCELLED, f"send failed for {user.email}: password {PASSWORD}")

            async def end(self):
                pass

        class Client:
            SyncUser = FailingStream()

        node._client = Client()
        user = openvpn_user()
        try:
            failed = await node._sync_batch_users([user])
        finally:
            await self.close(node)

        self.assertEqual(list(failed), [user])
        logged = "\n".join(capture.records)
        self.assertIn("Failed to sync user 1001", logged)
        self.assertNotIn(PASSWORD, logged)
        self.assertIn(MASK, logged)

    async def start_grpc_per_user(self, detail):
        class Receiver:
            async def sync_user(inner, stream):
                async for _ in stream:
                    pass
                raise GRPCError(Status.INTERNAL, detail)

            def __mapping__(inner):
                return {
                    "/service.NodeService/SyncUser": Handler(
                        inner.sync_user, Cardinality.STREAM_UNARY, service.User, service.Empty
                    ),
                }

        server = Server([Receiver()])
        await server.start("127.0.0.1", 0)
        port = server._server.sockets[0].getsockname()[1]
        node, capture = self.make_node(GrpcNode, port=port)
        node.channel.close()
        node.channel = Channel("127.0.0.1", port, ssl=False)
        node._client = service_grpc.NodeServiceStub(node.channel)

        async def cleanup():
            server.close()
            await server.wait_closed()

        self.addAsyncCleanup(cleanup)
        return node, capture

    async def start_rest_per_user(self, detail):
        async def sync_user(request):
            await request.read()
            return web.Response(status=500, text=detail)

        app = web.Application()
        app.router.add_put("/user/sync", sync_user)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        node, capture = self.make_node(RestNode, port=port)
        await node._client.close()
        node._client = LazyClientSession(
            ssl_context=None,
            headers={"Content-Type": "application/x-protobuf"},
            base_url=f"http://127.0.0.1:{port}/",
            timeout=make_timeout(None),
        )

        async def cleanup():
            await runner.cleanup()

        self.addAsyncCleanup(cleanup)
        return node, capture
        detail = f"failed to update users: openvpn user 1001 password {PASSWORD} not allowed"
        rejections = [
            ("grpc", self.start_grpc, lambda: GRPCError(Status.INTERNAL, detail)),
            ("rest", self.start_rest, lambda: web.Response(status=500, text=detail)),
        ]
        for transport, start, make_rejection in rejections:
            with self.subTest(transport=transport):
                node, capture = await start(lambda emails, make_rejection=make_rejection: make_rejection())
                user = openvpn_user()
                try:
                    failed = await node.sync_users_chunked([user])
                    self.assertTrue(failed.rejected)
                    self.assertEqual(list(failed), [user])
                finally:
                    await self.close(node)

                self.assertNotIn(PASSWORD, failed.detail)
                self.assertIn(MASK, failed.detail)
                self.assertIn("openvpn user 1001", failed.detail)
                logged = "\n".join(capture.records)
                self.assertIn("sync failed for 1 user(s)", logged)
                self.assertNotIn(PASSWORD, logged)

    async def test_delivered_rejection_never_logs_the_password(self):
        """A real node rejects the batch with the password in its reply; the whole sync path is exercised."""
        detail = f"failed to update users: openvpn user 1001 password {PASSWORD} not allowed"
        rejections = [
            ("grpc", self.start_grpc, lambda: GRPCError(Status.INTERNAL, detail)),
            ("rest", self.start_rest, lambda: web.Response(status=500, text=detail)),
        ]
        for transport, start, make_rejection in rejections:
            for with_other_users in (False, True):
                with self.subTest(transport=transport, with_other_users=with_other_users):
                    bad = openvpn_user()
                    others = [xray_user(email=f"good-{i}") for i in range(5)]
                    seen = []

                    def apply(emails, seen=seen, make_rejection=make_rejection):
                        seen.append(list(emails))
                        if "1001" in emails:
                            return make_rejection()
                        return None

                    node, capture = await start(apply)
                    users = [bad, *others] if with_other_users else [bad]
                    for user in users:
                        await node._user_sync_store.enqueue_users(node.node_id, [user])
                    await node.connect("0.2.0", "1.0.0")
                    try:
                        async with asyncio.timeout(10):
                            while await node._user_sync_store.has_pending(node.node_id):
                                await asyncio.sleep(0.01)
                        # The node really was asked about this user, and refused it.
                        self.assertTrue(any("1001" in batch for batch in seen))
                        self.assertEqual(list(node._sync_retries), ["1001"])
                    finally:
                        await self.close(node)

                    logged = "\n".join(capture.records)
                    self.assertNotIn(PASSWORD, logged)
                    self.assertIn(MASK, logged)
                    self.assertIn("Node rejected user 1001", logged)
                    self.assertNotIn(PASSWORD, node._sync_retries["1001"].error)

    async def start_grpc(self, apply):
        class Receiver:
            async def receive(inner, stream):
                emails = [user.email async for chunk in stream for user in chunk.users]
                error = apply(emails)
                if error is not None:
                    raise error
                await stream.send_message(service.Empty())

            def __mapping__(inner):
                return {
                    "/service.NodeService/SyncUsersChunked": Handler(
                        inner.receive, Cardinality.STREAM_UNARY, service.UsersChunk, service.Empty
                    ),
                }

        server = Server([Receiver()])
        await server.start("127.0.0.1", 0)
        port = server._server.sockets[0].getsockname()[1]
        node, capture = self.make_node(GrpcNode, port=port)
        node.channel.close()
        node.channel = Channel("127.0.0.1", port, ssl=False)
        node._client = service_grpc.NodeServiceStub(node.channel)

        async def cleanup():
            server.close()
            await server.wait_closed()

        self.addAsyncCleanup(cleanup)
        return node, capture

    async def start_rest(self, apply):
        async def receive(request):
            body = await request.read()
            emails, offset = [], 0
            while offset < len(body):
                length = shift = 0
                while True:
                    byte = body[offset]
                    offset += 1
                    length |= (byte & 127) << shift
                    if byte < 128:
                        break
                    shift += 7
                emails += [user.email for user in service.UsersChunk.FromString(body[offset : offset + length]).users]
                offset += length
            error = apply(emails)
            if error is not None:
                return error
            return web.Response(body=service.Empty().SerializeToString())

        app = web.Application()
        app.router.add_put("/users/sync/chunked", receive)
        runner = web.AppRunner(app)
        await runner.setup()
        site = web.TCPSite(runner, "127.0.0.1", 0)
        await site.start()
        port = site._server.sockets[0].getsockname()[1]
        node, capture = self.make_node(RestNode, port=port)
        await node._client.close()
        node._client = LazyClientSession(
            ssl_context=None,
            headers={"Content-Type": "application/x-protobuf"},
            base_url=f"http://127.0.0.1:{port}/",
            timeout=make_timeout(None),
        )

        async def cleanup():
            await runner.cleanup()

        self.addAsyncCleanup(cleanup)
        return node, capture


if __name__ == "__main__":
    unittest.main()


class PackageMetadataTest(unittest.TestCase):
    """The vendored package must declare what its upstream release declares."""

    def test_declares_the_upstream_name_version_and_python_range(self):
        project = package_project_table()
        self.assertEqual(project["name"], "pasarguard-node-bridge")
        self.assertEqual(project["version"], "0.11.2")
        self.assertEqual(project["requires-python"], ">=3.12")
        # No SPDX expression: upstream ships only the LICENSE file and claims nothing else.
        self.assertNotIn("license", project)
        self.assertEqual(project.get("license-files"), ["LICENSE"])

    def test_license_file_is_the_upstream_gpl_text(self):
        text = (PACKAGE_ROOT / "LICENSE").read_bytes()
        self.assertEqual(hashlib.sha256(text).hexdigest()[:16], "3972dc9744f6499f")
