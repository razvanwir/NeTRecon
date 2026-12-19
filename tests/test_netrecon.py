"""Tests for NetRecon.

Everything runs against localhost servers started by the tests themselves;
no external network access is needed.
"""

import argparse
import asyncio
import shutil
import ssl
import subprocess
import tempfile
import unittest
from pathlib import Path

import netrecon


class ParsePortsTests(unittest.TestCase):
    def test_preset(self):
        self.assertEqual(netrecon.parse_ports("top20"), netrecon.COMMON_PORTS["top20"])

    def test_list_with_spaces_and_duplicates(self):
        self.assertEqual(netrecon.parse_ports("22, 80,22,443"), [22, 80, 443])

    def test_rejects_out_of_range(self):
        for value in ("0", "65536", "-1", "22,70000"):
            with self.assertRaises(argparse.ArgumentTypeError):
                netrecon.parse_ports(value)

    def test_rejects_garbage(self):
        for value in ("abc", "22,http", ""):
            with self.assertRaises(argparse.ArgumentTypeError):
                netrecon.parse_ports(value)


class PositiveIntTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(netrecon.positive_int("100"), 100)

    def test_rejects_zero_negative_and_huge(self):
        for value in ("0", "-5", "1001", "many"):
            with self.assertRaises(argparse.ArgumentTypeError):
                netrecon.positive_int(value)


class ValidateTargetTests(unittest.TestCase):
    def test_accepts_hostname_and_ip(self):
        self.assertEqual(netrecon.validate_target("example.com", "port"), "example.com")
        self.assertEqual(netrecon.validate_target("192.168.1.1", "auto"), "192.168.1.1")

    def test_accepts_cidr_for_network_scan(self):
        self.assertEqual(
            netrecon.validate_target("192.168.1.0/24", "network"), "192.168.1.0/24"
        )

    def test_rejects_option_like_targets(self):
        for target in ("-oProxyCommand=evil", "--help", "-"):
            with self.assertRaises(ValueError):
                netrecon.validate_target(target, "smb")

    def test_rejects_whitespace_and_paths(self):
        for target in ("exa mple.com", "example.com/path", "192.168.1.0/24"):
            with self.assertRaises(ValueError):
                netrecon.validate_target(target, "port")

    def test_rejects_bad_cidr(self):
        with self.assertRaises(ValueError):
            netrecon.validate_target("999.168.1.0/24", "network")


class DetectServiceTests(unittest.IsolatedAsyncioTestCase):
    async def test_known_and_unknown_ports(self):
        self.assertEqual(await netrecon.detect_service("127.0.0.1", 22), "SSH")
        self.assertEqual(await netrecon.detect_service("127.0.0.1", 443), "HTTPS")
        self.assertEqual(await netrecon.detect_service("127.0.0.1", 59999), "Unknown")


async def _start_server(handler):
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    return server, port


class ScanPortTests(unittest.IsolatedAsyncioTestCase):
    async def test_open_port(self):
        async def handler(reader, writer):
            writer.close()

        server, port = await _start_server(handler)
        try:
            result = await netrecon.scan_port("127.0.0.1", port, timeout=2.0)
            self.assertEqual(result, {"port": port, "status": "open"})
        finally:
            server.close()
            await server.wait_closed()

    async def test_closed_port(self):
        async def handler(reader, writer):
            writer.close()

        server, port = await _start_server(handler)
        server.close()
        await server.wait_closed()

        result = await netrecon.scan_port("127.0.0.1", port, timeout=2.0)
        self.assertEqual(result["status"], "closed")

    async def test_scan_ports_returns_only_open(self):
        async def handler(reader, writer):
            writer.close()

        server, port = await _start_server(handler)
        try:
            results = await netrecon.scan_ports("127.0.0.1", [port], concurrency=10)
            self.assertEqual([r["port"] for r in results], [port])
        finally:
            server.close()
            await server.wait_closed()


class BannerAndWebTests(unittest.IsolatedAsyncioTestCase):
    async def test_grab_banner(self):
        async def handler(reader, writer):
            writer.write(b"SSH-2.0-TestServer\r\n")
            await writer.drain()
            writer.close()

        server, port = await _start_server(handler)
        try:
            banner = await netrecon.grab_banner("127.0.0.1", port, timeout=2.0)
            self.assertIn("SSH-2.0-TestServer", banner)
        finally:
            server.close()
            await server.wait_closed()

    async def test_detect_web_tech_single_response(self):
        requests = 0

        async def handler(reader, writer):
            nonlocal requests
            requests += 1
            await reader.readuntil(b"\r\n\r\n")
            body = b"<html><body>powered by WordPress, next steps</body></html>"
            writer.write(
                b"HTTP/1.1 200 OK\r\n"
                b"Server: nginx/1.25\r\n"
                b"Content-Type: text/html\r\n"
                b"Content-Length: " + str(len(body)).encode() + b"\r\n"
                b"Connection: close\r\n\r\n" + body
            )
            await writer.drain()
            writer.close()

        server, port = await _start_server(handler)
        try:
            info = await netrecon.detect_web_tech(f"http://127.0.0.1:{port}")
            self.assertEqual(info["status"], 200)
            self.assertIn("nginx", info["tech_detected"])
            self.assertIn("WordPress", info["tech_detected"])
            # The bare word "next" must not flag Next.js.
            self.assertNotIn("Next.js", info["tech_detected"])
            self.assertEqual(requests, 1)
        finally:
            server.close()
            await server.wait_closed()


@unittest.skipUnless(shutil.which("openssl"), "openssl CLI not available")
class SslInfoTests(unittest.IsolatedAsyncioTestCase):
    async def test_get_ssl_info_self_signed(self):
        with tempfile.TemporaryDirectory() as tmp:
            cert = Path(tmp) / "cert.pem"
            key = Path(tmp) / "key.pem"
            subprocess.run(
                [
                    "openssl", "req", "-x509", "-newkey", "rsa:2048",
                    "-keyout", str(key), "-out", str(cert),
                    "-days", "1", "-nodes", "-subj", "/CN=localhost",
                ],
                check=True,
                capture_output=True,
            )
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            context.load_cert_chain(cert, key)

            async def handler(reader, writer):
                writer.close()

            server = await asyncio.start_server(
                handler, "127.0.0.1", 0, ssl=context
            )
            port = server.sockets[0].getsockname()[1]
            try:
                info = await netrecon.get_ssl_info("127.0.0.1", port)
                self.assertNotIn("error", info)
                self.assertTrue(info["cipher"])
            finally:
                server.close()
                await server.wait_closed()


class DnsEnumTests(unittest.IsolatedAsyncioTestCase):
    async def test_missing_wordlist_is_an_error(self):
        with self.assertRaises(FileNotFoundError):
            await netrecon.dns_enum("example.com", "/nonexistent/wordlist.txt")

    async def test_resolves_concurrently_and_keeps_order(self):
        import socket as socket_module
        from unittest import mock

        def fake_resolve(host):
            if host in ("www.example.com", "api.example.com"):
                return "192.0.2.1"
            raise socket_module.gaierror("no such host")

        with tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False
        ) as wordlist:
            wordlist.write("www\nnope\napi\n")
            wordlist_path = wordlist.name

        with mock.patch.object(
            netrecon.socket, "gethostbyname", side_effect=fake_resolve
        ):
            found = await netrecon.dns_enum(
                "example.com", wordlist_path, concurrency=10
            )
        self.assertEqual(
            [f["subdomain"] for f in found],
            ["www.example.com", "api.example.com"],
        )


class NetworkDiscoveryTests(unittest.IsolatedAsyncioTestCase):
    async def test_refuses_oversized_network(self):
        with self.assertRaises(ValueError):
            await netrecon.network_discovery("10.0.0.0/8")

    async def test_refuses_network_over_custom_limit(self):
        with self.assertRaises(ValueError):
            await netrecon.network_discovery("192.168.1.0/24", max_hosts=16)


if __name__ == "__main__":
    unittest.main()
