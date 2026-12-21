"""Tests for NetRecon.

Everything runs against localhost servers started by the tests themselves;
no external network access is needed.
"""

import argparse
import asyncio
import contextlib
import io
import logging
import re
import shutil
import ssl
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

import netsweep


class ParsePortsTests(unittest.TestCase):
    def test_preset(self):
        self.assertEqual(netsweep.parse_ports("top20"), netsweep.COMMON_PORTS["top20"])

    def test_list_with_spaces_and_duplicates(self):
        self.assertEqual(netsweep.parse_ports("22, 80,22,443"), [22, 80, 443])

    def test_rejects_out_of_range(self):
        for value in ("0", "65536", "-1", "22,70000"):
            with self.assertRaises(argparse.ArgumentTypeError):
                netsweep.parse_ports(value)

    def test_rejects_garbage(self):
        for value in ("abc", "22,http", ""):
            with self.assertRaises(argparse.ArgumentTypeError):
                netsweep.parse_ports(value)


class PositiveIntTests(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(netsweep.positive_int("100"), 100)

    def test_rejects_zero_negative_and_huge(self):
        for value in ("0", "-5", "1001", "many"):
            with self.assertRaises(argparse.ArgumentTypeError):
                netsweep.positive_int(value)


class ValidateTargetTests(unittest.TestCase):
    def test_accepts_hostname_and_ip(self):
        self.assertEqual(netsweep.validate_target("example.com", "port"), "example.com")
        self.assertEqual(netsweep.validate_target("192.168.1.1", "auto"), "192.168.1.1")

    def test_accepts_cidr_for_network_scan(self):
        self.assertEqual(
            netsweep.validate_target("192.168.1.0/24", "network"), "192.168.1.0/24"
        )

    def test_rejects_option_like_targets(self):
        for target in ("-oProxyCommand=evil", "--help", "-"):
            with self.assertRaises(ValueError):
                netsweep.validate_target(target, "smb")

    def test_rejects_whitespace_and_paths(self):
        for target in ("exa mple.com", "example.com/path", "192.168.1.0/24"):
            with self.assertRaises(ValueError):
                netsweep.validate_target(target, "port")

    def test_rejects_bad_cidr(self):
        with self.assertRaises(ValueError):
            netsweep.validate_target("999.168.1.0/24", "network")


class PresetTests(unittest.TestCase):
    def test_preset_sizes_and_uniqueness(self):
        for name, size in (("top20", 20), ("top100", 100), ("top1000", 1000)):
            ports = netsweep.COMMON_PORTS[name]
            self.assertEqual(len(ports), size, name)
            self.assertEqual(len(set(ports)), size, name)
            self.assertTrue(all(1 <= p <= 65535 for p in ports), name)

    def test_presets_are_nested(self):
        self.assertTrue(
            set(netsweep.COMMON_PORTS["top20"])
            <= set(netsweep.COMMON_PORTS["top100"])
        )
        self.assertTrue(
            set(netsweep.COMMON_PORTS["top100"])
            <= set(netsweep.COMMON_PORTS["top1000"])
        )


class DetectServiceTests(unittest.IsolatedAsyncioTestCase):
    async def test_known_and_unknown_ports(self):
        self.assertEqual(await netsweep.detect_service("127.0.0.1", 22), "SSH")
        self.assertEqual(await netsweep.detect_service("127.0.0.1", 443), "HTTPS")
        self.assertEqual(await netsweep.detect_service("127.0.0.1", 59999), "Unknown")

    def test_banner_fingerprint_beats_port_number(self):
        cases = [
            ("SSH-2.0-OpenSSH_9.6", 2222, "SSH"),
            ("HTTP/1.1 200 OK\r\nServer: nginx", 8081, "HTTP"),
            ("220 mail.example.com ESMTP Postfix", 2525, "SMTP"),
            ("220 (vsFTPd 3.0.5)", 2121, "FTP"),
            ("+OK POP3 ready", 8110, "POP3"),
            ("* OK IMAP ready", 8143, "IMAP"),
            ("-ERR unknown command", 6380, "Redis"),
            ('{"cluster_name":"prod"}', 9201, "Elasticsearch"),
            ("", 22, "SSH"),
            ("something unrecognized", 59999, "Unknown"),
        ]
        for banner, port, expected in cases:
            self.assertEqual(
                netsweep.identify_service(banner, port), expected, banner
            )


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
            result = await netsweep.scan_port("127.0.0.1", port, timeout=2.0)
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

        result = await netsweep.scan_port("127.0.0.1", port, timeout=2.0)
        self.assertEqual(result["status"], "closed")

    async def test_scan_ports_returns_only_open(self):
        async def handler(reader, writer):
            writer.close()

        server, port = await _start_server(handler)
        try:
            results = await netsweep.scan_ports("127.0.0.1", [port], concurrency=10)
            self.assertEqual([r["port"] for r in results], [port])
        finally:
            server.close()
            await server.wait_closed()


class UdpScanTests(unittest.IsolatedAsyncioTestCase):
    async def test_udp_echo_server_is_open(self):
        class Echo(asyncio.DatagramProtocol):
            def datagram_received(self, data, addr):
                self.transport.sendto(b"pong", addr)

            def connection_made(self, transport):
                self.transport = transport

        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            Echo, local_addr=("127.0.0.1", 0)
        )
        port = transport.get_extra_info("sockname")[1]
        try:
            result = await netsweep.scan_udp_port("127.0.0.1", port, timeout=2.0)
            if result["status"] == "open|filtered":
                # Some sandboxes block UDP replies on localhost entirely;
                # the open path is exercised wherever UDP loopback works.
                self.skipTest("UDP loopback replies blocked in this environment")
            self.assertEqual(result["status"], "open")
            self.assertEqual(result["protocol"], "udp")
        finally:
            transport.close()

    async def test_udp_silent_port_is_not_reported_open(self):
        class Echo(asyncio.DatagramProtocol):
            def connection_made(self, transport):
                self.transport = transport

        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            Echo, local_addr=("127.0.0.1", 0)
        )
        port = transport.get_extra_info("sockname")[1]
        transport.close()
        result = await netsweep.scan_udp_port("127.0.0.1", port, timeout=1.0)
        self.assertIn(result["status"], ("closed", "open|filtered"))


class BannerAndWebTests(unittest.IsolatedAsyncioTestCase):
    async def test_grab_banner(self):
        async def handler(reader, writer):
            writer.write(b"SSH-2.0-TestServer\r\n")
            await writer.drain()
            writer.close()

        server, port = await _start_server(handler)
        try:
            banner = await netsweep.grab_banner("127.0.0.1", port, timeout=2.0)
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
            info = await netsweep.detect_web_tech(f"http://127.0.0.1:{port}")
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
                info = await netsweep.get_ssl_info("127.0.0.1", port)
                self.assertNotIn("error", info)
                self.assertTrue(info["cipher"])
            finally:
                server.close()
                await server.wait_closed()


class DnsEnumTests(unittest.IsolatedAsyncioTestCase):
    async def test_missing_wordlist_is_an_error(self):
        with self.assertRaises(FileNotFoundError):
            await netsweep.dns_enum("example.com", "/nonexistent/wordlist.txt")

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
            netsweep.socket, "gethostbyname", side_effect=fake_resolve
        ):
            found = await netsweep.dns_enum(
                "example.com", wordlist_path, concurrency=10
            )
        self.assertEqual(
            [f["subdomain"] for f in found],
            ["www.example.com", "api.example.com"],
        )


    async def test_wildcard_dns_results_are_filtered(self):
        from unittest import mock

        with tempfile.NamedTemporaryFile(
            "w", suffix=".txt", delete=False
        ) as wordlist:
            wordlist.write("www\napi\n")
            wordlist_path = wordlist.name

        # Everything resolves to the same address, including the random
        # wildcard probe: classic wildcard DNS.
        with mock.patch.object(
            netsweep.socket, "gethostbyname", return_value="192.0.2.99"
        ):
            found = await netsweep.dns_enum(
                "example.com", wordlist_path, concurrency=10
            )
        self.assertEqual(found, [])


class NetworkDiscoveryTests(unittest.IsolatedAsyncioTestCase):
    async def test_refuses_oversized_network(self):
        with self.assertRaises(ValueError):
            await netsweep.network_discovery("10.0.0.0/8")

    async def test_refuses_network_over_custom_limit(self):
        with self.assertRaises(ValueError):
            await netsweep.network_discovery("192.168.1.0/24", max_hosts=16)


class PortRangeTests(unittest.TestCase):
    def test_range(self):
        self.assertEqual(netsweep.parse_ports("8000-8003"),
                         [8000, 8001, 8002, 8003])

    def test_mixed_ports_and_ranges_dedupe(self):
        self.assertEqual(netsweep.parse_ports("22,80-82,81"),
                         [22, 80, 81, 82])

    def test_reversed_range_rejected(self):
        with self.assertRaises(Exception):
            netsweep.parse_ports("100-50")

    def test_range_out_of_bounds_rejected(self):
        with self.assertRaises(Exception):
            netsweep.parse_ports("65530-70000")


class ExcludePortsTests(unittest.TestCase):
    def test_parse_single_range_and_mixed(self):
        self.assertEqual(netsweep.parse_exclude_ports("22"), [22])
        self.assertEqual(netsweep.parse_exclude_ports("80-90"),
                         list(range(80, 91)))
        self.assertEqual(netsweep.parse_exclude_ports("22,80-90"),
                         [22] + list(range(80, 91)))

    def test_parse_dedupes_and_trims_spaces(self):
        self.assertEqual(
            netsweep.parse_exclude_ports("22, 80-82, 81,22"),
            [22, 80, 81, 82])

    def test_parse_rejects_garbage_and_presets(self):
        for value in ("abc", "22,http", "top20", "top100", "top1000"):
            with self.assertRaises(
                    argparse.ArgumentTypeError) as ctx:
                netsweep.parse_exclude_ports(value)
            self.assertIn("22,80-90", str(ctx.exception), value)

    def test_parse_rejects_empty_and_empty_segments(self):
        for value in ("", " ", "22,,80", ",22", "22,"):
            with self.assertRaises(
                    argparse.ArgumentTypeError) as ctx:
                netsweep.parse_exclude_ports(value)
            self.assertIn("22,80-90", str(ctx.exception), value)

    def test_parse_rejects_out_of_range_and_reversed(self):
        for value in ("0", "65536", "22,70000", "90-80", "65530-70000",
                      "0-10"):
            with self.assertRaises(argparse.ArgumentTypeError):
                netsweep.parse_exclude_ports(value)

    def test_apply_removes_and_preserves_order(self):
        self.assertEqual(
            netsweep.apply_exclude_ports(
                [443, 22, 80, 81, 82, 3389],
                netsweep.parse_exclude_ports("22,80-82")),
            [443, 3389])

    def test_apply_noop_for_absent_ports_and_none(self):
        ports = [22, 80, 443]
        self.assertEqual(netsweep.apply_exclude_ports(ports, [9999]), ports)
        self.assertEqual(netsweep.apply_exclude_ports(ports, None), ports)
        self.assertEqual(netsweep.apply_exclude_ports(ports, []), ports)
        # The input list is never mutated.
        self.assertEqual(ports, [22, 80, 443])

    def test_apply_empty_result_is_a_clear_error(self):
        with self.assertRaises(ValueError) as ctx:
            netsweep.apply_exclude_ports(
                [22, 80], netsweep.parse_exclude_ports("22,80-90"))
        self.assertIn("--exclude-ports removes every port",
                      str(ctx.exception))

    def test_parser_default_and_value(self):
        parser = netsweep.build_parser()
        args = parser.parse_args(["-t", "127.0.0.1"])
        self.assertIsNone(args.exclude_ports)
        args = parser.parse_args(
            ["-t", "127.0.0.1", "--exclude-ports", "22,80-90"])
        self.assertEqual(args.exclude_ports, [22] + list(range(80, 91)))

    def test_parser_rejects_invalid_value(self):
        parser = netsweep.build_parser()
        stderr = io.StringIO()
        with contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit):
                parser.parse_args(
                    ["-t", "127.0.0.1", "--exclude-ports", "top100"])
        self.assertIn("--exclude-ports", stderr.getvalue())


class ExcludePortsScanTests(unittest.IsolatedAsyncioTestCase):
    """--exclude-ports wired into run_scan/auto_scan; no external scans."""

    def _args(self, argv):
        args = netsweep.build_parser().parse_args(argv)
        if args.scan_type is None:
            args.scan_type = "port"
        return args

    async def _run_capturing_ports(self, args, scan_name="scan_ports"):
        from unittest import mock

        captured = {}

        async def fake_scan(target, ports, concurrency=100, timeout=2.0):
            captured["target"] = target
            captured["ports"] = list(ports)
            return []

        with mock.patch.object(netsweep, scan_name, side_effect=fake_scan):
            results = await netsweep.run_scan(args, netsweep.build_parser())
        return captured, results

    async def test_port_scan_with_explicit_ports(self):
        args = self._args(["-t", "127.0.0.1", "-p", "22,80-82,443",
                           "--exclude-ports", "80-81"])
        captured, _ = await self._run_capturing_ports(args)
        self.assertEqual(captured["ports"], [22, 82, 443])

    async def test_port_scan_with_preset(self):
        args = self._args(["-t", "127.0.0.1", "-p", "top20",
                           "--exclude-ports", "80,443"])
        captured, _ = await self._run_capturing_ports(args)
        self.assertEqual(len(captured["ports"]), 18)
        self.assertNotIn(80, captured["ports"])
        self.assertNotIn(443, captured["ports"])
        self.assertIn(22, captured["ports"])

    async def test_port_scan_default_top100(self):
        args = self._args(["-t", "127.0.0.1", "--exclude-ports", "22,23"])
        captured, _ = await self._run_capturing_ports(args)
        self.assertEqual(len(captured["ports"]), 98)
        self.assertNotIn(22, captured["ports"])
        self.assertNotIn(23, captured["ports"])
        self.assertIn(80, captured["ports"])

    async def test_udp_scan_also_excludes(self):
        args = self._args(["-t", "127.0.0.1", "--udp", "-p", "53,123,161",
                           "--exclude-ports", "123"])
        captured, _ = await self._run_capturing_ports(
            args, scan_name="scan_udp_ports")
        self.assertEqual(captured["ports"], [53, 161])

    async def test_excluding_everything_errors_before_scanning(self):
        from unittest import mock

        args = self._args(["-t", "127.0.0.1", "-p", "22,80",
                           "--exclude-ports", "22,80-90"])
        stderr = io.StringIO()
        with mock.patch.object(
                netsweep, "scan_ports",
                new=mock.AsyncMock(return_value=[])) as scan:
            with contextlib.redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    await netsweep.run_scan(args, netsweep.build_parser())
        scan.assert_not_called()
        self.assertIn("--exclude-ports removes every port",
                      stderr.getvalue())

    async def test_auto_scan_excludes_from_top100(self):
        args = self._args(["-t", "127.0.0.1", "--scan-type", "auto",
                           "--exclude-ports", "22,80"])
        captured, results = await self._run_capturing_ports(args)
        self.assertEqual(len(captured["ports"]), 98)
        self.assertNotIn(22, captured["ports"])
        self.assertNotIn(80, captured["ports"])
        self.assertEqual(results["scan_type"], "auto")
        self.assertEqual(results["findings"], [])

    async def test_auto_excluding_everything_errors(self):
        from unittest import mock

        args = self._args(["-t", "127.0.0.1", "--scan-type", "auto",
                           "--exclude-ports", "1-65535"])
        stderr = io.StringIO()
        with mock.patch.object(
                netsweep, "scan_ports",
                new=mock.AsyncMock(return_value=[])) as scan:
            with contextlib.redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    await netsweep.run_scan(args, netsweep.build_parser())
        scan.assert_not_called()
        self.assertIn("--exclude-ports removes every port",
                      stderr.getvalue())

    async def test_exclude_rejected_for_non_port_scan_types(self):
        from unittest import mock

        args = self._args(["-t", "example.com", "--scan-type", "dns",
                           "--exclude-ports", "53"])
        stderr = io.StringIO()
        with mock.patch.object(
                netsweep, "dns_enum",
                new=mock.AsyncMock(return_value=[])) as dns_enum:
            with contextlib.redirect_stderr(stderr):
                with self.assertRaises(SystemExit):
                    await netsweep.run_scan(args, netsweep.build_parser())
        dns_enum.assert_not_called()
        self.assertIn("--exclude-ports works with port and auto scans",
                      stderr.getvalue())

    async def test_excluded_open_port_is_not_reported_localhost(self):
        async def handler(reader, writer):
            writer.close()

        server1, port1 = await _start_server(handler)
        server2, port2 = await _start_server(handler)
        try:
            args = self._args([
                "-t", "127.0.0.1", "-p", f"{port1},{port2}",
                "--exclude-ports", str(port2)])
            results = await netsweep.run_scan(
                args, netsweep.build_parser())
            self.assertEqual(
                [f["port"] for f in results["findings"]], [port1])
        finally:
            server1.close()
            server2.close()
            await server1.wait_closed()
            await server2.wait_closed()


class FormatResultsTests(unittest.TestCase):
    RESULTS = {
        "target": "127.0.0.1",
        "scan_type": "port",
        "timestamp": "2026-12-20T00:00:00",
        "findings": [
            {"port": 22, "status": "open", "service": "SSH"},
            {"port": 443, "status": "open", "service": "HTTPS",
             "ssl": {"issuer": "Test CA"}},
        ],
    }

    def test_json_roundtrip(self):
        import json as _json
        self.assertEqual(_json.loads(netsweep.format_results(
            self.RESULTS, "json")), self.RESULTS)

    def test_csv_header_and_rows(self):
        out = netsweep.format_results(self.RESULTS, "csv")
        lines = out.strip().splitlines()
        self.assertEqual(lines[0], "port,status,service,ssl")
        self.assertIn("22,open,SSH", lines[1])
        self.assertIn("Test CA", lines[2])

    def test_txt_lists_findings(self):
        out = netsweep.format_results(self.RESULTS, "txt")
        self.assertIn("Target: 127.0.0.1", out)
        self.assertIn("port=22", out)
        self.assertIn("service=HTTPS", out)

    def test_unknown_format_rejected(self):
        with self.assertRaises(ValueError):
            netsweep.format_results(self.RESULTS, "yaml")


class VersionTests(unittest.TestCase):
    def test_version_is_set(self):
        self.assertRegex(netsweep.__version__, r"^\d+\.\d+\.\d+$")

    def test_pyproject_version_matches_code(self):
        import tomllib

        pyproject = Path(__file__).resolve().parent.parent / "pyproject.toml"
        with open(pyproject, "rb") as f:
            data = tomllib.load(f)
        self.assertEqual(data["project"]["version"], netsweep.__version__)


class ExtractVersionTests(unittest.TestCase):
    def test_openssh(self):
        self.assertEqual(
            netsweep.extract_version("SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13"),
            "OpenSSH 9.6p1")

    def test_apache_server_header(self):
        self.assertEqual(
            netsweep.extract_version("HTTP/1.1 200 OK\r\nServer: Apache/2.4.58"),
            "Apache 2.4.58")

    def test_vsftpd(self):
        self.assertEqual(netsweep.extract_version("220 (vsFTPd 3.0.5)"),
                         "vsFTPd 3.0.5")

    def test_mariadb(self):
        self.assertEqual(
            netsweep.extract_version("5.5.5-10.11.6-MariaDB-0ubuntu0"),
            "MariaDB 10.11.6")

    def test_no_version(self):
        self.assertEqual(netsweep.extract_version("hello there"), "")
        self.assertEqual(netsweep.extract_version(""), "")


class ExtractTitleTests(unittest.TestCase):
    def test_title(self):
        self.assertEqual(
            netsweep.extract_title("<html><head><title> My  Site </title>"),
            "My Site")

    def test_no_title(self):
        self.assertEqual(netsweep.extract_title("<html><body>x</body>"), "")


class ReadTargetsFileTests(unittest.TestCase):
    def test_comments_blanks_and_dupes(self):
        import tempfile, os
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("127.0.0.1\n# comment\n\nexample.com # inline\n127.0.0.1\n")
            path = f.name
        try:
            self.assertEqual(netsweep.read_targets_file(path),
                             ["127.0.0.1", "example.com"])
        finally:
            os.unlink(path)

    def test_target_file_defaults_to_port_scan(self):
        # Regression: `-iL targets.txt -p 22,80` without --scan-type
        # used to error out instead of defaulting to a port scan.
        import os
        with tempfile.NamedTemporaryFile("w", delete=False) as f:
            f.write("127.0.0.1\n")
            path = f.name
        seen = []

        async def fake_run_scan(args, parser):
            seen.append(args.scan_type)
            return {"target": args.target, "findings": []}

        try:
            with tempfile.TemporaryDirectory() as tmp:
                out = os.path.join(tmp, "out.json")
                argv = ["netsweep.py", "-iL", path, "-p", "22,80",
                        "-o", out, "--no-banner", "--quiet"]
                with mock.patch.object(sys, "argv", argv), \
                        mock.patch.object(netsweep, "run_scan",
                                          fake_run_scan):
                    asyncio.run(netsweep.main())
                self.assertTrue(os.path.exists(out))
            self.assertEqual(seen, ["port"])
        finally:
            os.unlink(path)


class _FakeTty(io.StringIO):
    encoding = "utf-8"

    def isatty(self):
        return True


class _AsciiTty(_FakeTty):
    encoding = "ascii"


class BannerTests(unittest.TestCase):
    def test_shown_on_interactive_txt_run(self):
        stream = _FakeTty()
        shown = netsweep.maybe_print_banner(
            fmt="txt", stream=stream, environ={})
        self.assertTrue(shown)
        out = stream.getvalue()
        self.assertIn(f"v{netsweep.__version__}", out)
        self.assertIn("async network scanner", out)

    def test_suppressed_when_piped(self):
        stream = io.StringIO()  # isatty() is False
        self.assertFalse(netsweep.should_show_banner(
            fmt="txt", stream=stream, environ={}))
        self.assertFalse(netsweep.maybe_print_banner(
            fmt="txt", stream=stream, environ={}))
        self.assertEqual(stream.getvalue(), "")

    def test_suppressed_by_quiet_json_csv_no_color_and_no_banner(self):
        cases = [
            {"quiet": True},
            {"fmt": "json"},
            {"fmt": "csv"},
            {"environ": {"NO_COLOR": "1"}},
            {"environ": {"NO_COLOR": ""}},  # presence alone counts
            {"no_banner": True},
        ]
        for overrides in cases:
            kwargs = {"fmt": "txt", "environ": {}}
            kwargs.update(overrides)
            with self.subTest(**overrides):
                stream = _FakeTty()
                self.assertFalse(netsweep.should_show_banner(
                    stream=stream, **kwargs))
                self.assertFalse(netsweep.maybe_print_banner(
                    stream=stream, **kwargs))
                self.assertEqual(stream.getvalue(), "")

    def test_banner_art_shape_and_ascii_fallback(self):
        plain = netsweep.render_banner(unicode_ok=False)
        lines = plain.splitlines()
        self.assertEqual(len(lines), 6)  # 5 art lines + tagline rule
        self.assertTrue(plain.isascii())
        self.assertNotIn("\033[", plain)
        unicode_banner = netsweep.render_banner(unicode_ok=True)
        self.assertIn("─", unicode_banner.splitlines()[-1])

    def test_banner_colour_is_opt_in_and_strippable(self):
        coloured = netsweep.render_banner(color=True, unicode_ok=False)
        self.assertIn("\033[1;36m", coloured)
        stripped = re.sub(r"\033\[[0-9;]*m", "", coloured)
        self.assertEqual(stripped,
                         netsweep.render_banner(unicode_ok=False))

    def test_no_banner_flag_is_distinct_from_banner_grabbing(self):
        parser = netsweep.build_parser()
        args = parser.parse_args(["-t", "127.0.0.1"])
        self.assertFalse(args.no_banner)
        self.assertFalse(args.banner)
        args = parser.parse_args(
            ["-t", "127.0.0.1", "--banner", "--no-banner"])
        self.assertTrue(args.banner)
        self.assertTrue(args.no_banner)


class PresentationTests(unittest.TestCase):
    def test_use_color_requires_tty_and_no_no_color(self):
        self.assertTrue(netsweep.use_color(_FakeTty(), {}))
        self.assertFalse(netsweep.use_color(io.StringIO(), {}))
        self.assertFalse(netsweep.use_color(_FakeTty(), {"NO_COLOR": ""}))

    def test_status_symbols_and_ascii_fallback(self):
        self.assertEqual(netsweep.status_symbol("open", _FakeTty()), "✓")
        self.assertEqual(netsweep.status_symbol("closed", _FakeTty()), "✗")
        self.assertEqual(
            netsweep.status_symbol("open|filtered", _FakeTty()), "!")
        self.assertEqual(netsweep.status_symbol("open", _AsciiTty()), "+")
        self.assertEqual(netsweep.status_symbol("error", _AsciiTty()), "x")
        self.assertEqual(
            netsweep.status_symbol("warning", _AsciiTty()), "!")

    def test_separator_fallback(self):
        self.assertEqual(netsweep.separator(5, _FakeTty()), "─" * 5)
        self.assertEqual(netsweep.separator(5, _AsciiTty()), "-" * 5)

    def test_colour_formatter_only_adds_escapes(self):
        fmt = "%(levelname)s - %(message)s"
        record = logging.LogRecord(
            "netsweep", logging.WARNING, __file__, 1,
            "  ! Telnet is unencrypted", (), None)
        plain = netsweep._ColorFormatter(fmt, color=False).format(record)
        coloured = netsweep._ColorFormatter(fmt, color=True).format(record)
        self.assertNotIn("\033[", plain)
        self.assertIn("\033[", coloured)
        self.assertEqual(re.sub(r"\033\[[0-9;]*m", "", coloured), plain)

    def test_windows_ansi_is_noop_off_windows(self):
        self.assertFalse(netsweep.enable_windows_ansi("linux"))
        self.assertFalse(netsweep.enable_windows_ansi("darwin"))


if __name__ == "__main__":
    unittest.main()
