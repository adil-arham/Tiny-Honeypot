import asyncio
import json
import os
import tempfile
import unittest

from honeypot import Honeypot, clean
from report import summarize


class TestHoneypot(unittest.IsolatedAsyncioTestCase):
    def test_clean_strips_control_characters(self):
        self.assertEqual(clean(b"\xff\xfdroot\x1b\r\n"), "root")

    async def test_login_attempt_is_logged_and_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "test.log")
            server = await Honeypot(path).start("127.0.0.1", 0)
            port = server.sockets[0].getsockname()[1]
            async with server:
                reader, writer = await asyncio.open_connection("127.0.0.1", port)
                await reader.readuntil(b"login: ")
                writer.write(b"admin\r\n")
                await reader.readuntil(b"Password: ")
                writer.write(b"hunter2\r\n")
                await reader.readuntil(b"Login incorrect")
                writer.close()
                await writer.wait_closed()
                await asyncio.sleep(0.1)
            with open(path, encoding="utf-8") as f:
                lines = f.readlines()
        login = json.loads(lines[1])
        self.assertEqual((login["username"], login["password"]), ("admin", "hunter2"))
        self.assertEqual(summarize(lines)["login_attempts"], 1)


if __name__ == "__main__":
    unittest.main()
