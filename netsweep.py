#!/usr/bin/env python3
"""
NetSweep - Async Network Scanner Toolkit

Asynchronous network scanning tool for pentesters and bug bounty hunters.
Only scan systems you own or have explicit permission to test.
"""

import argparse
import asyncio
import csv
import io
import re
import json
import logging
import socket
import ssl
import sys
import ipaddress
import os
from datetime import datetime
from pathlib import Path

import aiohttp
from netaddr import IPNetwork

__version__ = "1.3.4"

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Terminal presentation
#
# Everything here is cosmetic: it never changes scan results, output files
# or exit codes. The banner and colour appear only on interactive runs, so
# piped output, machine-readable formats and log files stay clean.
# ---------------------------------------------------------------------------

_ANSI_RESET = "\033[0m"
_ANSI_BOLD_CYAN = "\033[1;36m"
_ANSI_DIM = "\033[2m"
_SYMBOL_COLORS = {"✓": "\033[32m", "✗": "\033[31m", "!": "\033[33m"}

# status -> (unicode symbol, ASCII fallback)
_STATUS_SYMBOLS = {
    "open": ("✓", "+"),
    "up": ("✓", "+"),
    "ok": ("✓", "+"),
    "found": ("✓", "+"),
    "closed": ("✗", "x"),
    "down": ("✗", "x"),
    "error": ("✗", "x"),
    "open|filtered": ("!", "!"),
    "filtered": ("!", "!"),
    "warning": ("!", "!"),
}

# Hand-drawn figlet-style wordmark; pure ASCII, no gradients, no emoji.
_BANNER_ART = r"""
 _  _     _   ___
| \| |___| |_/ __|_ __ _____ ___ _ __
| .` / -_)  _\__ \ V  V / -_) -_) '_ \
|_|\_\___|\__|___/\_/\_/\___\___| .__/
                                |_|
""".strip("\n").splitlines()


def _is_tty(stream) -> bool:
    isatty = getattr(stream, "isatty", None)
    try:
        return bool(isatty and isatty())
    except (ValueError, OSError):
        return False


def use_color(stream=None, environ=None) -> bool:
    """Colour only on a TTY, and never when NO_COLOR is set (any value)."""
    if stream is None:
        stream = sys.stdout
    if environ is None:
        environ = os.environ
    return _is_tty(stream) and "NO_COLOR" not in environ


def supports_unicode(stream=None) -> bool:
    """True if the stream's encoding can carry ✓/✗/─."""
    if stream is None:
        stream = sys.stdout
    encoding = getattr(stream, "encoding", None)
    if not encoding:
        return True
    try:
        "✓✗─".encode(encoding)
    except (LookupError, UnicodeEncodeError):
        return False
    return True


def status_symbol(status: str, stream=None) -> str:
    """✓/✗/! for a status, with an ASCII fallback (+/x/!)."""
    unicode_symbol, ascii_symbol = _STATUS_SYMBOLS.get(
        str(status).lower(), ("?", "?"))
    return unicode_symbol if supports_unicode(stream) else ascii_symbol


def separator(width: int = 60, stream=None) -> str:
    """A box-drawing rule, falling back to hyphens on ASCII terminals."""
    return ("─" if supports_unicode(stream) else "-") * width


def should_show_banner(*, quiet: bool = False, fmt: str | None = None,
                       no_banner: bool = False, stream=None,
                       environ=None) -> bool:
    """Banner only on interactive runs.

    Suppressed when stdout is piped, with --quiet or --no-banner, for the
    machine-readable --format json/csv, and when NO_COLOR is set.
    """
    if stream is None:
        stream = sys.stdout
    if environ is None:
        environ = os.environ
    if no_banner or quiet:
        return False
    if fmt in ("json", "csv"):
        return False
    if "NO_COLOR" in environ:
        return False
    return _is_tty(stream)


def render_banner(color: bool = False, unicode_ok: bool = True) -> str:
    """The wordmark plus a one-line tagline rule carrying the version."""
    width = max(len(line) for line in _BANNER_ART)
    rule = "─" if unicode_ok else "-"
    left = f"{rule * 2} async network scanner "
    right = f" v{__version__}"
    fill = max(2, width - len(left) - len(right))
    tagline = left + rule * fill + right
    if not color:
        return "\n".join([*_BANNER_ART, tagline])
    art = [f"{_ANSI_BOLD_CYAN}{line}{_ANSI_RESET}" for line in _BANNER_ART]
    return "\n".join([*art, f"{_ANSI_DIM}{tagline}{_ANSI_RESET}"])


def enable_windows_ansi(platform: str | None = None) -> bool:
    """Turn on VT escape processing on Windows consoles; no-op elsewhere."""
    if (platform or sys.platform) != "win32":
        return False
    try:
        import ctypes

        kernel32 = ctypes.windll.kernel32
        enabled = False
        for handle_id in (-11, -12):  # stdout, stderr
            handle = kernel32.GetStdHandle(handle_id)
            mode = ctypes.c_uint32()
            if kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
                # ENABLE_VIRTUAL_TERMINAL_PROCESSING
                if kernel32.SetConsoleMode(handle, mode.value | 0x0004):
                    enabled = True
        return enabled
    except Exception:
        return False


def maybe_print_banner(*, quiet: bool = False, fmt: str | None = None,
                       no_banner: bool = False, stream=None,
                       environ=None) -> bool:
    """Print the banner if this run is interactive; return whether shown."""
    if stream is None:
        stream = sys.stdout
    if not should_show_banner(quiet=quiet, fmt=fmt, no_banner=no_banner,
                              stream=stream, environ=environ):
        return False
    color = use_color(stream, environ)
    if color:
        enable_windows_ansi()
    print(render_banner(color=color,
                        unicode_ok=supports_unicode(stream)), file=stream)
    print(file=stream)
    return True


class _ColorFormatter(logging.Formatter):
    """Plain log format, with status symbols coloured on the console only.

    The file handler keeps the plain formatter, so netsweep.log never
    contains escape codes; stripping them here yields the plain text.
    """

    def __init__(self, fmt: str, color: bool = False):
        super().__init__(fmt)
        self.color = color

    def format(self, record: logging.LogRecord) -> str:
        text = super().format(record)
        if not self.color:
            return text
        for level, code in (("WARNING", "\033[33m"), ("ERROR", "\033[31m")):
            marker = f" - {level} - "
            if marker in text:
                text = text.replace(
                    marker, f" - {code}{level}{_ANSI_RESET} - ", 1)
                break
        for symbol, code in _SYMBOL_COLORS.items():
            marker = f" {symbol} "
            if marker in text:
                text = text.replace(
                    marker, f" {code}{symbol}{_ANSI_RESET} ", 1)
        return text


def configure_logging(quiet: bool = False, stream=None,
                      environ=None) -> None:
    """Log to a file, and to the console unless --quiet is given."""
    log_format = '%(asctime)s - %(levelname)s - %(message)s'
    handlers: list[logging.Handler] = []
    try:
        file_handler = logging.FileHandler('netsweep.log', encoding='utf-8')
        file_handler.setFormatter(logging.Formatter(log_format))
        handlers.append(file_handler)
    except OSError:
        # A read-only working directory should not stop the scan.
        pass
    if not quiet:
        console_stream = sys.stderr if stream is None else stream
        color = use_color(console_stream, environ)
        if color:
            enable_windows_ansi()
        console_handler = logging.StreamHandler(console_stream)
        console_handler.setFormatter(_ColorFormatter(log_format, color=color))
        handlers.append(console_handler)
    logging.basicConfig(
        level=logging.INFO,
        format=log_format,
        handlers=handlers,
        force=True,
    )


# Port presets by observed open frequency (nmap-services ranking for
# top20/top100). top1000 extends top100 with common modern service ports
# and then the well-known range, trimmed to exactly 1000 unique ports.
_TOP100 = [
    80, 23, 443, 21, 22, 25, 3389, 110, 445, 139, 143, 53, 135, 3306,
    8080, 1723, 111, 995, 993, 5900, 1025, 587, 8888, 199, 1720, 465,
    548, 113, 81, 6001, 10000, 514, 5060, 179, 1026, 2000, 8443, 8000,
    32768, 554, 26, 1433, 49152, 2001, 515, 8008, 49154, 1027, 5666,
    646, 5000, 5631, 631, 49153, 8081, 2049, 88, 79, 5800, 106, 2121,
    1110, 49155, 6000, 513, 990, 5357, 427, 49156, 543, 544, 5101,
    144, 7, 389, 8009, 3128, 444, 9999, 5009, 7070, 5190, 3000, 5432,
    3986, 1900, 13, 1029, 9, 6646, 5051, 49157, 1028, 873, 1755, 2717,
    4899, 9100, 119, 37,
]
_TOP1000_EXTRA = [
    1521, 2082, 2083, 2086, 2087, 2095, 2096, 2375, 2376, 2379, 2380,
    3001, 4443, 5001, 5601, 5672, 5901, 5984, 5985, 5986, 6379, 6443,
    7001, 8001, 8002, 8082, 8083, 8086, 8088, 8090, 8161, 8200, 8500,
    8880, 8983, 9000, 9001, 9042, 9090, 9092, 9200, 9300, 9418, 9443,
    10001, 11211, 15672, 16379, 18080, 27017, 27018, 28017, 50000,
    50070, 61616,
]
COMMON_PORTS = {
    'top20': _TOP100[:20],
    'top100': _TOP100,
    'top1000': list(dict.fromkeys(
        _TOP100 + _TOP1000_EXTRA + list(range(1, 1025))
    ))[:1000],
}

HTTP_PORTS = {80, 8000, 8001, 8008, 8009, 8080, 8081, 2082, 2086, 2095}
HTTPS_PORTS = {443, 8443, 2083, 2087, 2096}


def _parse_port_list(value: str, *, allow_presets: bool,
                     option: str | None = None) -> list[int]:
    """Shared parser for -p/--ports and --exclude-ports.

    When ``option`` is set (the --exclude-ports path), empty segments
    and preset names are rejected instead of being silently
    skipped/accepted, so a typo cannot quietly turn into
    "exclude nothing", and examples show the exclusion syntax.
    """
    example = "22,80-90" if option else "22,80,443, 1-1024 or top20/top100/top1000"
    if value in COMMON_PORTS:
        if allow_presets:
            return list(COMMON_PORTS[value])
        raise argparse.ArgumentTypeError(
            f"presets ({value}) are not accepted here; "
            f"list ports/ranges instead, e.g. {example}"
        )
    ports: list[int] = []
    seen: set[int] = set()
    for part in value.split(','):
        part = part.strip()
        if not part:
            if option:
                raise argparse.ArgumentTypeError(
                    f"empty entry in {value!r}; "
                    f"use e.g. {example}"
                )
            continue
        # Accept ranges like 1-1024 alongside single ports: 22,80,8000-8010
        if '-' in part:
            bounds = part.split('-', 1)
            try:
                start, end = int(bounds[0]), int(bounds[1])
            except ValueError:
                raise argparse.ArgumentTypeError(
                    f"invalid port range {part!r}. "
                    f"Use e.g. {example}"
                )
            if not (1 <= start <= 65535 and 1 <= end <= 65535):
                raise argparse.ArgumentTypeError(
                    f"port range out of range (1-65535): {part}"
                )
            if start > end:
                raise argparse.ArgumentTypeError(
                    f"port range start is after its end: {part}"
                )
            candidates = range(start, end + 1)
        else:
            try:
                candidates = [int(part)]
            except ValueError:
                raise argparse.ArgumentTypeError(
                    f"invalid port {part!r}. Use e.g. {example}"
                )
            if not 1 <= candidates[0] <= 65535:
                raise argparse.ArgumentTypeError(
                    f"port out of range (1-65535): {candidates[0]}"
                )
        for port in candidates:
            if port not in seen:
                seen.add(port)
                ports.append(port)
    if not ports:
        raise argparse.ArgumentTypeError(
            f"no ports given; use e.g. {example}"
        )
    return ports


def parse_ports(value: str) -> list[int]:
    """Parse a preset name or comma-separated port list, validating range."""
    return _parse_port_list(value, allow_presets=True)


def parse_exclude_ports(value: str) -> list[int]:
    """Parse --exclude-ports: ports/ranges to skip, e.g. 22,80-90.

    Presets are not accepted here; name the ports to skip explicitly.
    """
    return _parse_port_list(
        value, allow_presets=False, option="--exclude-ports")


def apply_exclude_ports(ports: list[int],
                        excluded: list[int] | None) -> list[int]:
    """Return ``ports`` minus ``excluded``, preserving order.

    Excluding a port that is not in the list is a no-op. Raises
    ValueError if the exclusion would leave nothing to scan, so the
    user gets a clear error instead of an empty, "successful" scan.
    """
    if not excluded:
        return list(ports)
    excluded_set = set(excluded)
    remaining = [port for port in ports if port not in excluded_set]
    if not remaining:
        raise ValueError(
            "--exclude-ports removes every port to scan; "
            "exclude fewer ports or add more with -p"
        )
    return remaining


def positive_int(value: str) -> int:
    """argparse type for --concurrency: an integer between 1 and 1000."""
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"Not a number: {value!r}")
    if not 1 <= number <= 1000:
        raise argparse.ArgumentTypeError("Concurrency must be between 1 and 1000")
    return number


def validate_target(target: str, scan_type: str) -> str:
    """Reject targets that could be mistaken for options by helper tools."""
    target = target.strip()
    if not target:
        raise ValueError("Target must not be empty")
    if target.startswith('-'):
        raise ValueError("Target must not start with '-'")
    if any(ch.isspace() or ord(ch) < 32 for ch in target):
        raise ValueError("Target must not contain whitespace or control characters")
    if scan_type == 'network':
        # Raises ValueError for anything that is not a valid IP network.
        ipaddress.ip_network(target, strict=False)
    elif '/' in target or '\\' in target:
        raise ValueError("Target must be a hostname or IP address; for CIDR use --scan-type network")
    return target


async def scan_port(target: str, port: int, timeout: float = 2.0) -> dict:
    """Scan a single TCP port."""
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(target, port),
            timeout=timeout
        )
        writer.close()
        await writer.wait_closed()
        return {"port": port, "status": "open"}
    except asyncio.TimeoutError:
        # No answer at all: likely filtered by a firewall, not refused.
        return {"port": port, "status": "filtered"}
    except (ConnectionRefusedError, OSError):
        return {"port": port, "status": "closed"}
    except Exception as e:
        return {"port": port, "status": "error", "error": str(e)}


async def scan_ports(target: str, ports: list[int], concurrency: int = 100,
                     timeout: float = 2.0) -> list[dict]:
    """Scan multiple TCP ports asynchronously."""
    semaphore = asyncio.Semaphore(concurrency)

    async def limited_scan(port):
        async with semaphore:
            return await scan_port(target, port, timeout)

    tasks = [limited_scan(p) for p in ports]
    results = await asyncio.gather(*tasks)
    return [r for r in results if r["status"] == "open"]


# Minimal protocol payloads that usually provoke a UDP response.
_UDP_PAYLOADS = {
    # DNS query for example.com, type A
    53: bytes.fromhex(
        "123401000001000000000000076578616d706c6503636f6d0000010001"
    ),
    # NTP client request
    123: b"\x1b" + 47 * b"\0",
    # SNMPv1 get-request, community "public", sysDescr
    161: bytes.fromhex(
        "302602010104067075626c6963a0190201010201000201003011"
        "300c06082b0601020101000500"
    ),
}


class _UdpProbe(asyncio.DatagramProtocol):
    def __init__(self):
        self.response = asyncio.get_running_loop().create_future()

    def datagram_received(self, data, addr):
        if not self.response.done():
            self.response.set_result(data)

    def error_received(self, exc):
        if not self.response.done():
            self.response.set_exception(exc)


async def scan_udp_port(target: str, port: int, timeout: float = 2.0) -> dict:
    """Probe a single UDP port.

    UDP has no handshake, so silence is reported honestly as
    "open|filtered" rather than "closed". A response means "open";
    an ICMP port-unreachable (ConnectionRefusedError) means "closed".
    """
    loop = asyncio.get_running_loop()
    transport = None
    try:
        transport, protocol = await loop.create_datagram_endpoint(
            _UdpProbe, remote_addr=(target, port)
        )
        transport.sendto(_UDP_PAYLOADS.get(port, b"\x00"))
        data = await asyncio.wait_for(protocol.response, timeout=timeout)
        return {"port": port, "status": "open", "protocol": "udp",
                "response_bytes": len(data)}
    except asyncio.TimeoutError:
        return {"port": port, "status": "open|filtered", "protocol": "udp"}
    except ConnectionRefusedError:
        return {"port": port, "status": "closed", "protocol": "udp"}
    except OSError as e:
        return {"port": port, "status": "error", "protocol": "udp",
                "error": str(e)}
    finally:
        if transport is not None:
            transport.close()


async def scan_udp_ports(target: str, ports: list[int],
                         concurrency: int = 100,
                         timeout: float = 2.0) -> list[dict]:
    """Probe multiple UDP ports concurrently, keeping non-closed results."""
    semaphore = asyncio.Semaphore(concurrency)

    async def limited_scan(port):
        async with semaphore:
            return await scan_udp_port(target, port, timeout)

    results = await asyncio.gather(*(limited_scan(p) for p in ports))
    return [r for r in results if r["status"] != "closed"]


_PORT_SERVICES = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
    80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
    993: "IMAPS", 995: "POP3S", 3306: "MySQL", 3389: "RDP",
    5432: "PostgreSQL", 6379: "Redis", 8000: "HTTP", 8080: "HTTP-Proxy",
    8443: "HTTPS-Alt", 9200: "Elasticsearch", 27017: "MongoDB",
    111: "RPCbind", 135: "MS-RPC", 139: "NetBIOS", 161: "SNMP",
    389: "LDAP", 465: "SMTPS", 514: "Syslog", 587: "SMTP-Submission",
    636: "LDAPS", 873: "rsync", 1080: "SOCKS", 1194: "OpenVPN",
    1433: "MSSQL", 1723: "PPTP", 2049: "NFS", 3128: "HTTP-Proxy",
    5060: "SIP", 5900: "VNC", 5985: "WinRM", 7547: "TR-069",
    8888: "HTTP-Alt", 10000: "Webmin", 11211: "Memcached",
}

_SECURITY_NOTES = {
    21: "FTP sends credentials in clear text",
    23: "Telnet is unencrypted - disable it and use SSH",
    1723: "PPTP VPN is obsolete and insecure - use WireGuard/OpenVPN",
    7547: "TR-069 router management exposed",
}


def identify_service(banner: str, port: int) -> str:
    """Identify a service from its banner, falling back to the port map."""
    text = (banner or "").strip()
    lower = text.lower()
    if text.startswith("SSH-"):
        return "SSH"
    if lower.startswith("http/") or "server:" in lower:
        return "HTTPS" if port in HTTPS_PORTS else "HTTP"
    if text.startswith("+OK"):
        return "POP3"
    if text.startswith("* OK") or "imap" in lower:
        return "IMAP"
    if text.startswith("220"):
        if "ftp" in lower:
            return "FTP"
        if "smtp" in lower or "mail" in lower or "esmtp" in lower:
            return "SMTP"
        return _PORT_SERVICES.get(port, "Unknown")
    if "mysql" in lower or "mariadb" in lower or "native_password" in lower:
        return "MySQL"
    if "postgresql" in lower:
        return "PostgreSQL"
    if lower.startswith("-err") or lower.startswith("+pong") or "redis" in lower:
        return "Redis"
    if "mongodb" in lower:
        return "MongoDB"
    if "cluster_name" in lower or "elasticsearch" in lower:
        return "Elasticsearch"
    if "telnet" in lower:
        return "Telnet"
    return _PORT_SERVICES.get(port, "Unknown")


_VERSION_PATTERNS = [
    # SSH-2.0-OpenSSH_9.6p1, SSH-2.0-dropbear_2022.83
    re.compile(r"SSH-[\d.]+-([A-Za-z][\w.-]*?)[_ ](\d[\w.]*)"),
    # Server: Apache/2.4.58, nginx/1.24.0, Microsoft-IIS/10.0
    re.compile(r"(?:Server:\s*)?(Apache|nginx|Microsoft-IIS|lighttpd|"
               r"LiteSpeed|Caddy|Jetty|Tomcat|gunicorn|uvicorn|"
               r"OpenResty|cloudflare)[/ ](\d[\w.]*)", re.IGNORECASE),
    # 220 (vsFTPd 3.0.5), ProFTPD 1.3.8, Pure-FTPd
    re.compile(r"(vsFTPd|ProFTPD|Pure-FTPd|FileZilla Server)[ /](\d[\w.]*)",
               re.IGNORECASE),
    # 220 mail.example.com ESMTP Postfix (Ubuntu) / Exim 4.96
    re.compile(r"(Postfix|Exim|Sendmail|Microsoft ESMTP MAIL Service)"
               r"(?:[ /](\d[\w.]*))?", re.IGNORECASE),
    # MySQL/MariaDB greeting carries the version early: 8.0.36, 10.11.6-MariaDB
    re.compile(r"(\d+\.\d+\.\d+)[- ]?(MariaDB|MySQL)", re.IGNORECASE),
    re.compile(r"(MariaDB|MySQL)[ /](\d[\w.]*)", re.IGNORECASE),
    # Redis, PostgreSQL, MongoDB, Elasticsearch banners
    re.compile(r"(Redis|PostgreSQL|MongoDB|Elasticsearch)[ /v]*(\d[\w.]*)",
               re.IGNORECASE),
    # Dovecot ready, Cyrus IMAP
    re.compile(r"(Dovecot|Cyrus IMAP)(?:[ /](\d[\w.]*))?", re.IGNORECASE),
]


def extract_version(banner: str) -> str:
    """Pull a product/version string out of a service banner, if present."""
    text = banner or ""
    for pattern in _VERSION_PATTERNS:
        match = pattern.search(text)
        if match:
            product, version = match.group(1), match.group(2)
            # MySQL pattern captures version first.
            if product[0].isdigit():
                product, version = version, product
            return f"{product} {version}" if version else product
    return ""


def extract_title(html: str) -> str:
    """Return the <title> of an HTML page, whitespace-normalized."""
    match = re.search(r"<title[^>]*>(.*?)</title>", html or "",
                      re.IGNORECASE | re.DOTALL)
    if not match:
        return ""
    return " ".join(match.group(1).split())[:200]


def read_targets_file(path: str) -> list[str]:
    """Read scan targets from a file: one per line, # comments allowed."""
    targets = []
    with open(path) as f:
        for line in f:
            line = line.split("#", 1)[0].strip()
            if line and line not in targets:
                targets.append(line)
    return targets


async def detect_service(target: str, port: int, banner: str = "") -> str:
    """Name the service on a port, preferring banner evidence."""
    return identify_service(banner, port)


async def grab_banner(target: str, port: int, timeout: float = 3.0) -> str:
    """Grab banner from open port."""
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(target, port),
            timeout=timeout
        )

        # Send generic probe
        if port in HTTP_PORTS:
            writer.write(b"GET / HTTP/1.0\r\n\r\n")
            await writer.drain()
        # FTP and most other services send a banner automatically.

        data = await asyncio.wait_for(reader.read(1024), timeout=timeout)
        banner = data.decode('utf-8', errors='ignore').strip()
        return banner[:200]
    except (asyncio.TimeoutError, OSError):
        return ""
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def get_ssl_info(target: str, port: int = 443) -> dict:
    """Get SSL certificate info."""
    writer = None
    try:
        context = ssl.create_default_context()
        # Verification is intentionally off: this is a scanner, and targets
        # routinely present self-signed or expired certificates.
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection(
                target, port, ssl=context, server_hostname=target
            ),
            timeout=5.0
        )
        ssl_object = writer.get_extra_info('ssl_object')
        if ssl_object is None:
            return {"error": "Connection did not negotiate TLS"}
        cert = ssl_object.getpeercert()
        cipher = ssl_object.cipher()

        return {
            "issuer": dict(x[0] for x in cert.get('issuer', [])),
            "subject": dict(x[0] for x in cert.get('subject', [])),
            "valid_from": cert.get('notBefore', ''),
            "valid_until": cert.get('notAfter', ''),
            "cipher": cipher[0] if cipher else None,
        }
    except Exception as e:
        return {"error": str(e)}
    finally:
        if writer is not None:
            writer.close()
            try:
                await writer.wait_closed()
            except OSError:
                pass


async def detect_web_tech(url: str) -> dict:
    """Detect web technologies from a single HTTP response."""
    try:
        timeout = aiohttp.ClientTimeout(total=5)
        async with aiohttp.ClientSession(timeout=timeout) as session:
            async with session.get(url) as resp:
                headers = dict(resp.headers)
                server = resp.headers.get('Server', '')
                powered = resp.headers.get('X-Powered-By', '')

                # Read at most ~50 KB of the same response body.
                body_bytes = await resp.content.read(50000)
                raw_body = body_bytes.decode('utf-8', errors='ignore')
                body = raw_body.lower()

                tech = []
                if 'nginx' in server.lower(): tech.append('nginx')
                if 'apache' in server.lower(): tech.append('apache')
                if 'express' in body: tech.append('Express')
                if 'django' in body: tech.append('Django')
                if 'laravel' in body: tech.append('Laravel')
                if 'wordpress' in body or 'wp-content' in body: tech.append('WordPress')
                if 'react' in body: tech.append('React')
                if 'vue' in body: tech.append('Vue.js')
                if '__next' in body or '/_next/' in body: tech.append('Next.js')

                return {
                    "status": resp.status,
                    "title": extract_title(raw_body),
                    "server": server,
                    "powered_by": powered,
                    "tech_detected": tech,
                    "headers": headers,
                }
    except Exception as e:
        return {"error": str(e)}


async def dns_enum(domain: str, wordlist: str = None,
                   concurrency: int = 100) -> list[dict]:
    """DNS enumeration with subdomain brute-force, resolved concurrently."""
    subdomains = ["www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "webdisk", "ns2", "cdn", "cloud", "ajax", "api", "dev", "staging", "shop", "admin", "crm", "blog", "vpn", "dmz"]

    if wordlist:
        if not os.path.exists(wordlist):
            raise FileNotFoundError(f"Wordlist not found: {wordlist}")
        with open(wordlist) as f:
            subdomains = [line.strip() for line in f if line.strip()]

    # Wildcard check: if a random, almost certainly nonexistent subdomain
    # resolves, the domain answers for everything and results matching that
    # address are false positives.
    wildcard_ip = None
    probe = f"wildcard-probe-{os.urandom(6).hex()}.{domain}"
    try:
        wildcard_ip = await asyncio.to_thread(socket.gethostbyname, probe)
        logger.warning(
            f"Wildcard DNS detected for {domain} (-> {wildcard_ip}); "
            "filtering matching results"
        )
    except socket.gaierror:
        pass

    semaphore = asyncio.Semaphore(concurrency)

    async def resolve(sub: str):
        host = f"{sub}.{domain}"
        async with semaphore:
            try:
                # gethostbyname blocks, so run it in a thread.
                ip = await asyncio.to_thread(socket.gethostbyname, host)
            except socket.gaierror:
                return None
        if wildcard_ip is not None and ip == wildcard_ip:
            return None
        logger.info(
            f"  {status_symbol('found', sys.stderr)} {host} -> {ip}")
        return {"subdomain": host, "ip": ip}

    results = await asyncio.gather(*(resolve(sub) for sub in subdomains))
    return [r for r in results if r is not None]


async def network_discovery(network: str, concurrency: int = 100,
                            max_hosts: int = 4096) -> list[dict]:
    """Discover devices in an IP range using a concurrent ping sweep.

    Raises ValueError if the network has more than ``max_hosts`` addresses,
    so a typo like 10.0.0.0/8 cannot start a scan of millions of hosts.
    """
    net = IPNetwork(network)
    if net.size > max_hosts:
        raise ValueError(
            f"Network {network} has {net.size} addresses, over the "
            f"{max_hosts} limit. Use a smaller range or raise --max-hosts."
        )
    logger.info(f"Scanning network: {network} ({net.size} addresses)")

    semaphore = asyncio.Semaphore(concurrency)

    async def ping(ip) -> dict | None:
        async with semaphore:
            proc = None
            try:
                proc = await asyncio.create_subprocess_exec(
                    'ping', '-c', '1', '-W', '1', str(ip),
                    stdout=asyncio.subprocess.PIPE,
                    stderr=asyncio.subprocess.PIPE
                )
                await asyncio.wait_for(proc.communicate(), timeout=2.0)
            except asyncio.TimeoutError:
                if proc is not None:
                    proc.kill()
                    await proc.wait()
                return None
            except Exception as e:
                logger.debug(f"Error scanning {ip}: {e}")
                return None

            if proc.returncode != 0:
                return None
            device = {"ip": str(ip), "status": "up"}
            try:
                device["hostname"] = (
                    await asyncio.to_thread(socket.gethostbyaddr, str(ip))
                )[0]
            except socket.herror:
                pass
            return device

    results = await asyncio.gather(*(ping(ip) for ip in net))
    return [r for r in results if r is not None]


async def nbt_scan(target: str) -> list[dict]:
    """NBT (NetBIOS-TS) scanner using nmblookup."""
    results = []
    try:
        proc = await asyncio.create_subprocess_exec(
            'nmblookup', '-A', target,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10.0)

        if proc.returncode == 0:
            output = stdout.decode()
            for line in output.split('\n'):
                if '<00>' in line or '<20>' in line:
                    results.append({"line": line.strip()})
    except FileNotFoundError:
        logger.warning("nmblookup not found. Install smbclient for NBT scanning.")
    except Exception as e:
        logger.error(f"Error during NBT scan: {e}")

    return results


async def smb_enum(target: str) -> list[dict]:
    """Basic SMB enumeration using smbclient."""
    results = []
    try:
        proc = await asyncio.create_subprocess_exec(
            'smbclient', '-L', f'//{target}',
            '-N',
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE
        )
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=10.0)

        if proc.returncode == 0:
            output = stdout.decode()
            for line in output.split('\n'):
                if 'Disk' in line or 'Printer' in line:
                    results.append({"share": line.strip()})
    except FileNotFoundError:
        logger.warning("smbclient not found. Install smbclient for SMB enumeration.")
    except Exception as e:
        logger.error(f"Error during SMB enumeration: {e}")

    return results


def format_results(results: dict, fmt: str = "json") -> str:
    """Render scan results as JSON, CSV or plain text."""
    findings = results.get("findings", [])
    if fmt == "json":
        return json.dumps(results, indent=2)
    if fmt == "csv":
        # Union of keys across findings, in first-seen order; nested
        # values (e.g. SSL details) are JSON-encoded into their cell.
        keys: list[str] = []
        for finding in findings:
            for key in finding:
                if key not in keys:
                    keys.append(key)
        buffer = io.StringIO()
        writer = csv.DictWriter(buffer, fieldnames=keys or ["result"])
        writer.writeheader()
        for finding in findings:
            writer.writerow({
                key: json.dumps(value) if isinstance(value, (dict, list))
                else value
                for key, value in finding.items()
            })
        return buffer.getvalue()
    if fmt == "txt":
        lines = [
            f"Target: {results.get('target', '')}",
            f"Scan type: {results.get('scan_type', '')}",
            f"Timestamp: {results.get('timestamp', '')}",
            "",
        ]
        for finding in findings:
            lines.append("  ".join(
                f"{key}={value}" for key, value in finding.items()
                if not isinstance(value, (dict, list))
            ))
        return "\n".join(lines) + "\n"
    raise ValueError(f"Unknown output format: {fmt}")


def save_results(results: dict, output_file: str = "scan_results.json",
                 fmt: str = "json"):
    """Save scan results to a file in the chosen format."""
    output_path = Path(output_file)
    output_path.write_text(format_results(results, fmt))
    logger.info(f"Results saved to {output_path}")


async def auto_scan(target: str, concurrency: int = 100,
                    exclude_ports: list[int] | None = None) -> dict:
    """Auto-detect open ports and run appropriate enumeration.

    ``exclude_ports`` (--exclude-ports) is subtracted from the top100
    quick scan; excluding all of it raises ValueError.
    """
    logger.info(f"Auto-scanning {target}...")

    # Phase 1: Quick port scan (top 100, minus any --exclude-ports)
    quick_ports = apply_exclude_ports(
        COMMON_PORTS['top100'], exclude_ports)
    if exclude_ports:
        logger.info(
            f"Excluding {len(COMMON_PORTS['top100']) - len(quick_ports)} "
            f"of {len(COMMON_PORTS['top100'])} port(s) via --exclude-ports")
    open_ports = await scan_ports(target, quick_ports, concurrency)

    symbol = status_symbol('open' if open_ports else 'warning', sys.stderr)
    logger.info(f"  {symbol} Found {len(open_ports)} open port(s): "
                f"{[p['port'] for p in open_ports]}")
    if open_ports:
        logger.info(separator(stream=sys.stderr))

    findings = []

    for port_info in open_ports:
        port = port_info["port"]

        # Grab banner first so the service can be identified from it,
        # not just from the port number.
        banner = await grab_banner(target, port)
        service = await detect_service(target, port, banner)
        logger.info(f"  {status_symbol('open', sys.stderr)} {port:>5}/tcp "
                    f"{'open':<13} {service}")

        port_result = {"port": port, "service": service}
        if banner:
            port_result["banner"] = banner[:200]
            version = extract_version(banner)
            if version:
                port_result["version"] = version
            logger.info(f"     Banner: {banner[:80]}...")

        # Service-specific enumeration. HTTPS ports get both the web
        # fingerprint and the certificate details.
        if port in HTTP_PORTS:
            url = f"http://{target}" if port == 80 else f"http://{target}:{port}"
            web_info = await detect_web_tech(url)
            port_result["web"] = web_info
            if web_info.get("tech_detected"):
                logger.info(f"     Tech: {', '.join(web_info['tech_detected'])}")

        if port in HTTPS_PORTS:
            url = f"https://{target}" if port == 443 else f"https://{target}:{port}"
            web_info = await detect_web_tech(url)
            port_result["web"] = web_info
            if web_info.get("tech_detected"):
                logger.info(f"     Tech: {', '.join(web_info['tech_detected'])}")

            ssl_info = await get_ssl_info(target, port)
            port_result["ssl"] = ssl_info
            if ssl_info.get("subject"):
                logger.info(f"     SSL: {ssl_info['subject'].get('commonName', 'N/A')}")

        findings.append(port_result)

    return {
        "target": target,
        "scan_type": "auto",
        "timestamp": datetime.now().isoformat(),
        "open_ports_count": len(open_ports),
        "findings": findings,
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog='netsweep',
        description='Fast async network scanner for pentesters & bug bounty hunters'
    )
    parser.add_argument('-t', '--target', help='Target IP, domain, or network (CIDR)')
    parser.add_argument('-p', '--ports', type=parse_ports,
                        help='Comma-separated ports or preset (top20/top100/top1000)')
    parser.add_argument('--exclude-ports', type=parse_exclude_ports,
                        default=None, metavar='PORTS',
                        help='Ports/ranges to skip, e.g. 22,80-90; applies '
                             'to -p, presets and the default top100 '
                             '(port and auto scans)')
    parser.add_argument('--scan-type', choices=['port', 'network', 'nbt', 'smb', 'dns', 'auto'], default=None, help='Scan type (default: auto-detect CIDR as network, else port)')
    parser.add_argument('-c', '--concurrency', type=positive_int, default=100, help='Max concurrent connections (1-1000)')
    parser.add_argument('-o', '--output', default=None,
                        help='Output file (default: scan_results.<format>)')
    parser.add_argument('--format', choices=['json', 'csv', 'txt'], default='json',
                        help='Output format')
    parser.add_argument('--timeout', type=float, default=2.0,
                        help='Per-port timeout in seconds (0.1-60, default 2)')
    parser.add_argument('--version', action='version',
                        version=f'netsweep {__version__}')
    parser.add_argument('--banner', action='store_true', help='Grab banners from open ports')
    parser.add_argument('--ssl-info', action='store_true', help='Get SSL certificate info')
    parser.add_argument('--wordlist', help='Wordlist for DNS subdomain brute-force')
    parser.add_argument('--quiet', action='store_true',
                        help='Log to netsweep.log only, nothing on the console')
    parser.add_argument('--no-banner', action='store_true',
                        help='Do not print the ASCII banner on interactive '
                             'runs (unrelated to --banner banner grabbing)')
    parser.add_argument('--max-hosts', type=int, default=4096,
                        help='Refuse network scans larger than this many addresses')
    parser.add_argument('--udp', action='store_true',
                        help='Probe UDP instead of TCP (port scan only)')
    parser.add_argument('-iL', '--target-file', metavar='FILE',
                        help='Read targets from FILE, one per line '
                             '(port and auto scans)')
    parser.add_argument('-A', '--aggressive', action='store_true',
                        help='Aggressive: banner grab + version detection '
                             '+ SSL info + web tech, like nmap -A')
    return parser


def _check_exclude_ports(args, parser) -> None:
    """Fail early (before any scanning) on a useless --exclude-ports.

    The flag only makes sense for port/auto scans, and it must not
    exclude every port that would be scanned (from -p, a preset, or
    the default/auto top100).
    """
    excluded = getattr(args, 'exclude_ports', None)
    if not excluded:
        return
    if args.scan_type not in ('port', 'auto'):
        parser.error("--exclude-ports works with port and auto scans")
    if args.scan_type == 'auto' or not args.ports:
        base_ports = COMMON_PORTS['top100']
    else:
        base_ports = args.ports
    try:
        apply_exclude_ports(base_ports, excluded)
    except ValueError as e:
        parser.error(str(e))


async def main():
    parser = build_parser()
    args = parser.parse_args()
    if not 0.1 <= args.timeout <= 60:
        parser.error("--timeout must be between 0.1 and 60 seconds")
    if args.output is None:
        args.output = f'scan_results.{args.format}'
    configure_logging(quiet=args.quiet)

    if args.aggressive:
        args.banner = True
        args.ssl_info = True

    if args.target_file:
        if args.scan_type is None:
            args.scan_type = 'port'
        if args.scan_type not in ('port', 'auto'):
            parser.error("--target-file works with port and auto scans")
        try:
            targets = read_targets_file(args.target_file)
        except OSError as e:
            parser.error(f"Cannot read target file: {e}")
        if not targets:
            parser.error("Target file is empty")
        try:
            targets = [validate_target(t, args.scan_type) for t in targets]
        except ValueError as e:
            parser.error(str(e))
        _check_exclude_ports(args, parser)
        maybe_print_banner(quiet=args.quiet, fmt=args.format,
                           no_banner=args.no_banner)
        all_results = []
        for target in targets:
            args.target = target
            all_results.append(await run_scan(args, parser))
        save_results(
            {"targets": all_results,
             "timestamp": datetime.now().isoformat(),
             "findings": [f for r in all_results
                          for f in r.get("findings", [])]},
            args.output, args.format)
        return

    if not args.target:
        parser.print_help()
        sys.exit(1)

    if args.scan_type is None:
        # Auto-detect: CIDR target means network discovery.
        try:
            ipaddress.ip_network(args.target.strip(), strict=False)
            args.scan_type = 'network' if '/' in args.target else 'port'
        except ValueError:
            args.scan_type = 'port'

    try:
        args.target = validate_target(args.target, args.scan_type)
    except ValueError as e:
        parser.error(str(e))
    if args.scan_type == 'network' and args.max_hosts < 1:
        parser.error("--max-hosts must be at least 1")
    _check_exclude_ports(args, parser)

    maybe_print_banner(quiet=args.quiet, fmt=args.format,
                       no_banner=args.no_banner)
    results = await run_scan(args, parser)
    save_results(results, args.output, args.format)


async def run_scan(args, parser) -> dict:
    """Run one scan for args.target and return its results dict."""

    results = {
        "target": args.target,
        "scan_type": args.scan_type,
        "timestamp": datetime.now().isoformat(),
        "findings": []
    }

    excluded = getattr(args, 'exclude_ports', None)
    if excluded and args.scan_type not in ('port', 'auto'):
        parser.error("--exclude-ports works with port and auto scans")

    # Auto mode
    if args.scan_type == 'auto':
        try:
            return await auto_scan(args.target, args.concurrency,
                                   exclude_ports=excluded)
        except ValueError as e:
            parser.error(str(e))

    ports = args.ports or []

    # Port scan
    if args.scan_type == 'port':
        if not ports:
            ports = COMMON_PORTS['top100']
        if excluded:
            try:
                remaining = apply_exclude_ports(ports, excluded)
            except ValueError as e:
                parser.error(str(e))
            logger.info(
                f"Excluding {len(ports) - len(remaining)} of "
                f"{len(ports)} port(s) via --exclude-ports")
            ports = remaining

        logger.info(f"Scanning {args.target} ({len(ports)} "
                    f"{'UDP' if args.udp else 'TCP'} port(s))...")
        if args.udp:
            open_ports = await scan_udp_ports(
                args.target, ports, args.concurrency, args.timeout
            )
        else:
            open_ports = await scan_ports(
                args.target, ports, args.concurrency, args.timeout
            )

        async def enrich(port_info):
            banner = ""
            if args.banner:
                banner = await grab_banner(
                    args.target, port_info["port"], max(args.timeout, 3.0)
                )
            service = await detect_service(
                args.target, port_info["port"], banner
            )
            result = {"port": port_info["port"], "status": port_info["status"], "service": service}
            if args.udp:
                result["protocol"] = "udp"
            if banner:
                result["banner"] = banner[:200]
                version = extract_version(banner)
                if version:
                    result["version"] = version
            if args.aggressive and (
                port_info["port"] in HTTP_PORTS | HTTPS_PORTS
                or service in ("HTTP", "HTTPS")
            ):
                scheme = "https" if port_info["port"] in HTTPS_PORTS else "http"
                result["web"] = await detect_web_tech(
                    f"{scheme}://{args.target}:{port_info['port']}"
                )
            if args.ssl_info and port_info["port"] in HTTPS_PORTS:
                result["ssl"] = await get_ssl_info(args.target, port_info["port"])
            note = _SECURITY_NOTES.get(port_info["port"])
            if note:
                result["note"] = note
            return result

        results["findings"] = list(await asyncio.gather(
            *(enrich(p) for p in open_ports)))
        if results["findings"]:
            logger.info(separator(stream=sys.stderr))
        for result in results["findings"]:
            extra = ""
            if result.get("version"):
                extra += f" [{result['version']}]"
            web = result.get("web") or {}
            if web.get("title"):
                extra += f" - {web['title']}"
            protocol = result.get("protocol", "tcp")
            logger.info(
                f"  {status_symbol(result['status'], sys.stderr)} "
                f"{result['port']:>5}/{protocol:<3} "
                f"{result['status']:<13} {result['service']}{extra}")
            if result.get("note"):
                logger.warning(f"    ! {result['note']}")
        if results["findings"]:
            logger.info(separator(stream=sys.stderr))

        symbol = status_symbol('open' if open_ports else 'warning',
                               sys.stderr)
        logger.info(f"  {symbol} Scan complete. "
                    f"Found {len(open_ports)} open port(s).")

    # Network discovery
    elif args.scan_type == 'network':
        if args.max_hosts < 1:
            parser.error("--max-hosts must be at least 1")
        try:
            devices = await network_discovery(
                args.target, args.concurrency, args.max_hosts
            )
        except ValueError as e:
            logger.error(f"  {status_symbol('error', sys.stderr)} {e}")
            sys.exit(1)
        results["findings"] = devices
        if devices:
            logger.info(separator(stream=sys.stderr))
        for device in devices:
            logger.info(
                f"  {status_symbol('up', sys.stderr)} {device['ip']:<15} "
                f"{device.get('hostname', 'N/A')}")
        if devices:
            logger.info(separator(stream=sys.stderr))
        symbol = status_symbol('up' if devices else 'warning', sys.stderr)
        logger.info(f"  {symbol} Network discovery complete. "
                    f"Found {len(devices)} device(s).")

    # NBT scan
    elif args.scan_type == 'nbt':
        nbt_results = await nbt_scan(args.target)
        results["findings"] = nbt_results
        for r in nbt_results:
            logger.info(f"  {status_symbol('found', sys.stderr)} "
                        f"{r.get('line', 'N/A')}")

    # SMB enum
    elif args.scan_type == 'smb':
        smb_results = await smb_enum(args.target)
        results["findings"] = smb_results
        for r in smb_results:
            logger.info(f"  {status_symbol('found', sys.stderr)} "
                        f"{r.get('share', 'N/A')}")

    # DNS enum
    elif args.scan_type == 'dns':
        try:
            dns_results = await dns_enum(
                args.target, args.wordlist, args.concurrency
            )
        except FileNotFoundError as e:
            logger.error(f"  {status_symbol('error', sys.stderr)} {e}")
            sys.exit(1)
        results["findings"] = dns_results
        symbol = status_symbol('found' if dns_results else 'warning',
                               sys.stderr)
        logger.info(f"  {symbol} DNS enum complete. "
                    f"Found {len(dns_results)} subdomain(s).")

    return results


def run():
    """Synchronous entry point for the `netsweep` console script."""
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Scan interrupted by user")
        sys.exit(130)


if __name__ == '__main__':
    run()
