#!/usr/bin/env python3
"""
NetRecon - Async Network Scanner Toolkit

Asynchronous network scanning tool for pentesters and bug bounty hunters.
Only scan systems you own or have explicit permission to test.
"""

import argparse
import asyncio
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

logger = logging.getLogger(__name__)


def configure_logging(quiet: bool = False) -> None:
    """Log to a file, and to the console unless --quiet is given."""
    handlers: list[logging.Handler] = []
    try:
        handlers.append(logging.FileHandler('netrecon.log'))
    except OSError:
        # A read-only working directory should not stop the scan.
        pass
    if not quiet:
        handlers.append(logging.StreamHandler())
    logging.basicConfig(
        level=logging.INFO,
        format='%(asctime)s - %(levelname)s - %(message)s',
        handlers=handlers,
        force=True,
    )


# Common ports for pentesting
COMMON_PORTS = {
    'top20': [21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080],
    'top100': [20, 21, 22, 23, 25, 53, 67, 68, 69, 80, 81, 110, 111, 119, 123, 135, 139, 143, 161, 162, 389, 443, 445, 465, 514, 515, 587, 993, 995, 1433, 1521, 1723, 2049, 2082, 2083, 2086, 2087, 2095, 2096, 3306, 3389, 5432, 5900, 5901, 5984, 5985, 6000, 6001, 6379, 6443, 8000, 8001, 8008, 8009, 8080, 8081, 8443, 8888, 9090, 9200, 9300, 27017],
    'top1000': list(range(1, 1001)),
}

HTTP_PORTS = {80, 8000, 8001, 8008, 8009, 8080, 8081, 2082, 2086, 2095}
HTTPS_PORTS = {443, 8443, 2083, 2087, 2096}


def parse_ports(value: str) -> list[int]:
    """Parse a preset name or comma-separated port list, validating range."""
    if value in COMMON_PORTS:
        return list(COMMON_PORTS[value])
    ports: list[int] = []
    for part in value.split(','):
        part = part.strip()
        if not part:
            continue
        try:
            port = int(part)
        except ValueError:
            raise argparse.ArgumentTypeError(
                f"Invalid port {part!r}. Use e.g. 22,80,443 or top20/top100/top1000"
            )
        if not 1 <= port <= 65535:
            raise argparse.ArgumentTypeError(f"Port out of range (1-65535): {port}")
        if port not in ports:
            ports.append(port)
    if not ports:
        raise argparse.ArgumentTypeError("No ports given")
    return ports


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
        raise ValueError("Target must be a hostname or IP address, not a path or CIDR")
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


async def scan_ports(target: str, ports: list[int], concurrency: int = 100) -> list[dict]:
    """Scan multiple TCP ports asynchronously."""
    semaphore = asyncio.Semaphore(concurrency)

    async def limited_scan(port):
        async with semaphore:
            return await scan_port(target, port)

    tasks = [limited_scan(p) for p in ports]
    results = await asyncio.gather(*tasks)
    return [r for r in results if r["status"] == "open"]


async def detect_service(target: str, port: int) -> str:
    """Name the service usually associated with a port number."""
    service_map = {
        21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS",
        80: "HTTP", 110: "POP3", 143: "IMAP", 443: "HTTPS", 445: "SMB",
        993: "IMAPS", 995: "POP3S", 3306: "MySQL", 3389: "RDP",
        5432: "PostgreSQL", 6379: "Redis", 8000: "HTTP", 8080: "HTTP-Proxy",
        8443: "HTTPS-Alt", 9200: "Elasticsearch", 27017: "MongoDB",
    }
    return service_map.get(port, "Unknown")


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
                body = body_bytes.decode('utf-8', errors='ignore').lower()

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

    semaphore = asyncio.Semaphore(concurrency)

    async def resolve(sub: str):
        host = f"{sub}.{domain}"
        async with semaphore:
            try:
                # gethostbyname blocks, so run it in a thread.
                ip = await asyncio.to_thread(socket.gethostbyname, host)
            except socket.gaierror:
                return None
        logger.info(f"  Found: {host} -> {ip}")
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


def save_results(results: dict, output_file: str = "scan_results.json"):
    """Save scan results to JSON file."""
    output_path = Path(output_file)
    with open(output_path, 'w') as f:
        json.dump(results, f, indent=2)
    logger.info(f"Results saved to {output_path}")


async def auto_scan(target: str, concurrency: int = 100) -> dict:
    """Auto-detect open ports and run appropriate enumeration."""
    logger.info(f"🎯 Auto-scanning {target}...")

    # Phase 1: Quick port scan (top 100)
    quick_ports = COMMON_PORTS['top100']
    open_ports = await scan_ports(target, quick_ports, concurrency)

    logger.info(f"Found {len(open_ports)} open port(s): {[p['port'] for p in open_ports]}")

    findings = []

    for port_info in open_ports:
        port = port_info["port"]
        service = await detect_service(target, port)
        logger.info(f"  📡 Port {port}: {service}")

        port_result = {"port": port, "service": service}

        # Grab banner
        banner = await grab_banner(target, port)
        if banner:
            port_result["banner"] = banner[:200]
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


async def main():
    parser = argparse.ArgumentParser(
        prog='netrecon',
        description='⚡ Fast async network scanner for pentesters & bug bounty hunters'
    )
    parser.add_argument('-t', '--target', help='Target IP, domain, or network (CIDR)')
    parser.add_argument('-p', '--ports', type=parse_ports,
                        help='Comma-separated ports or preset (top20/top100/top1000)')
    parser.add_argument('--scan-type', choices=['port', 'network', 'nbt', 'smb', 'dns', 'auto'], default='port', help='Scan type')
    parser.add_argument('-c', '--concurrency', type=positive_int, default=100, help='Max concurrent connections (1-1000)')
    parser.add_argument('-o', '--output', default='scan_results.json', help='Output JSON file')
    parser.add_argument('--banner', action='store_true', help='Grab banners from open ports')
    parser.add_argument('--ssl-info', action='store_true', help='Get SSL certificate info')
    parser.add_argument('--wordlist', help='Wordlist for DNS subdomain brute-force')
    parser.add_argument('--quiet', action='store_true',
                        help='Log to netrecon.log only, nothing on the console')
    parser.add_argument('--max-hosts', type=int, default=4096,
                        help='Refuse network scans larger than this many addresses')

    args = parser.parse_args()
    configure_logging(quiet=args.quiet)

    if not args.target:
        parser.print_help()
        sys.exit(1)

    try:
        args.target = validate_target(args.target, args.scan_type)
    except ValueError as e:
        parser.error(str(e))

    results = {
        "target": args.target,
        "scan_type": args.scan_type,
        "timestamp": datetime.now().isoformat(),
        "findings": []
    }

    # Auto mode
    if args.scan_type == 'auto':
        results = await auto_scan(args.target, args.concurrency)
        save_results(results, args.output)
        return

    ports = args.ports or []

    # Port scan
    if args.scan_type == 'port':
        if not ports:
            ports = COMMON_PORTS['top100']

        logger.info(f"Scanning ports {ports[:10]}... on {args.target}")
        open_ports = await scan_ports(args.target, ports, args.concurrency)

        for port_info in open_ports:
            service = await detect_service(args.target, port_info["port"])
            result = {"port": port_info["port"], "status": port_info["status"], "service": service}

            # Banner grab
            if args.banner:
                banner = await grab_banner(args.target, port_info["port"])
                if banner:
                    result["banner"] = banner[:200]

            # SSL info
            if args.ssl_info and port_info["port"] in HTTPS_PORTS:
                result["ssl"] = await get_ssl_info(args.target, port_info["port"])

            results["findings"].append(result)
            logger.info(f"  Port {port_info['port']}: {port_info['status']} ({service})")

        logger.info(f"Scan complete. Found {len(open_ports)} open port(s).")

    # Network discovery
    elif args.scan_type == 'network':
        if args.max_hosts < 1:
            parser.error("--max-hosts must be at least 1")
        try:
            devices = await network_discovery(
                args.target, args.concurrency, args.max_hosts
            )
        except ValueError as e:
            logger.error(str(e))
            sys.exit(1)
        results["findings"] = devices
        for device in devices:
            logger.info(f"  {device['ip']} - {device.get('hostname', 'N/A')}")

    # NBT scan
    elif args.scan_type == 'nbt':
        nbt_results = await nbt_scan(args.target)
        results["findings"] = nbt_results
        for r in nbt_results:
            logger.info(f"  {r.get('line', 'N/A')}")

    # SMB enum
    elif args.scan_type == 'smb':
        smb_results = await smb_enum(args.target)
        results["findings"] = smb_results
        for r in smb_results:
            logger.info(f"  {r.get('share', 'N/A')}")

    # DNS enum
    elif args.scan_type == 'dns':
        try:
            dns_results = await dns_enum(
                args.target, args.wordlist, args.concurrency
            )
        except FileNotFoundError as e:
            logger.error(str(e))
            sys.exit(1)
        results["findings"] = dns_results
        logger.info(f"DNS enum complete. Found {len(dns_results)} subdomain(s).")

    save_results(results, args.output)


if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        logger.info("Scan interrupted by user")
        sys.exit(130)
