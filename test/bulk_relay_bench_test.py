"""Loopback regression tests for stalled bulk transfers and fixture teardown."""

import asyncio
import unittest

import bulk_relay_bench as bulk


class BulkCleanupTests(unittest.IsolatedAsyncioTestCase):
    async def test_corrupt_fragment_fails_without_waiting_for_the_rest(self):
        reader = asyncio.StreamReader()
        reader.feed_data(b"\x00")
        with self.assertRaisesRegex(RuntimeError, "payload verification failed"):
            await asyncio.wait_for(
                bulk.receive_payload(reader, len(bulk.PAYLOAD), len(bulk.PAYLOAD)), 1
            )

    async def test_partial_reads_leave_status_and_report_incomplete_payload(self):
        reader = asyncio.StreamReader()
        reader.feed_data(bulk.PAYLOAD[:19] + bulk.SUCCESS)
        reader.feed_eof()
        await bulk.receive_payload(reader, 19, 7)
        self.assertEqual(await reader.read(), bulk.SUCCESS)
        short = asyncio.StreamReader()
        short.feed_data(bulk.PAYLOAD[:5])
        short.feed_eof()
        with self.assertRaises(asyncio.IncompleteReadError):
            await bulk.receive_payload(short, 6, 6)

    async def test_timeout_does_not_wait_for_an_unread_upload(self):
        ready = asyncio.Event()
        release = asyncio.Event()
        stopped = asyncio.Event()

        async def stalled_peer(reader, writer):
            try:
                await reader.readexactly(bulk.HEADER.size)
                writer.transport.pause_reading()
                writer.write(bulk.READY)
                await writer.drain()
                ready.set()
                await release.wait()
            finally:
                writer.transport.abort()
                stopped.set()

        server = await asyncio.start_server(stalled_peer, "127.0.0.1", 0)
        async with server:
            port = server.sockets[0].getsockname()[1]
            try:
                result = await asyncio.wait_for(
                    bulk.transfer_once("127.0.0.1", port, 128 << 20, 0, 65536, 0.25),
                    timeout=3,
                )
                self.assertTrue(ready.is_set())
                self.assertFalse(result.ok)
                self.assertIn("TimeoutError", result.error)
            finally:
                release.set()
                await asyncio.wait_for(stopped.wait(), timeout=2)

    async def test_fixture_shutdown_cancels_an_unread_download(self):
        fixture = bulk.BulkFixture()
        await fixture.start()
        reader, writer = await asyncio.open_connection(fixture.host, fixture.port)
        try:
            writer.write(bulk.HEADER.pack(bulk.MAGIC, 0, 128 << 20))
            self.assertEqual(await asyncio.wait_for(reader.readexactly(1), 2), bulk.READY)
            writer.transport.pause_reading()
            await asyncio.wait_for(fixture.close(), timeout=3)
            self.assertFalse(fixture.handlers)
        finally:
            writer.transport.abort()
            await fixture.close()


if __name__ == "__main__":
    unittest.main()
