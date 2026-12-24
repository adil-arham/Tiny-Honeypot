import argparse
import asyncio
import json
from datetime import datetime, timezone

BANNER = b"Ubuntu 22.04 LTS\r\n"
MAX_LINE = 256       
TIMEOUT = 30          
MAX_CLIENTS = 50        
ATTEMPTS = 3           


def clean(raw: bytes) -> str:
    """Turn raw client bytes into safe printable text."""
    text = raw.decode("ascii", errors="ignore")
    return "".join(c for c in text if c.isprintable()).strip()


class Honeypot:
    def __init__(self, log_path="honeypot.log"):
        self.log_path = log_path
        self.active = 0

    def log(self, **event):
        event = {"time": datetime.now(timezone.utc).isoformat(), **event}
        with open(self.log_path, "a", encoding="utf-8") as f:
            f.write(json.dumps(event) + "\n")

    async def ask(self, reader, writer, prompt: bytes) -> str:
        writer.write(prompt)
        await writer.drain()
        line = await asyncio.wait_for(reader.readline(), TIMEOUT)
        if not line:
            raise ConnectionResetError
        return clean(line[:MAX_LINE])

    async def handle(self, reader, writer):
        ip = writer.get_extra_info("peername")[0]
        if self.active >= MAX_CLIENTS:
            writer.close()
            return
        self.active += 1
        try:
            self.log(event="connect", ip=ip)
            writer.write(BANNER)
            for _ in range(ATTEMPTS):
                user = await self.ask(reader, writer, b"login: ")
                password = await self.ask(reader, writer, b"Password: ")
                self.log(event="login", ip=ip, username=user, password=password)
                await asyncio.sleep(1)  
                writer.write(b"\r\nLogin incorrect\r\n")
        except (asyncio.TimeoutError, ConnectionError, ValueError):
            pass  
        finally:
            self.active -= 1
            writer.close()

    async def start(self, host, port):
        return await asyncio.start_server(self.handle, host, port, limit=MAX_LINE)


async def main():
    parser = argparse.ArgumentParser(description="Tiny login honeypot")
    parser.add_argument("--host", default="127.0.0.1", help="address to listen on")
    parser.add_argument("--port", type=int, default=2323, help="port to listen on")
    parser.add_argument("--log", default="honeypot.log", help="log file")
    args = parser.parse_args()

    server = await Honeypot(args.log).start(args.host, args.port)
    print(f"Honeypot listening on {args.host}:{args.port} (Ctrl+C to stop)")
    async with server:
        await server.serve_forever()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        print("\nStopped.")
