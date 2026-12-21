<p align="center"><img src="docs/banner.svg" alt="NetSweep" width="100%"></p>

# NetSweep

> Fast async network scanner — port scanning, service detection, banner grabbing, SSL analysis and DNS enumeration.

![stack](https://img.shields.io/badge/python-3.12%2B-0a0f0d?style=flat-square&logo=python&logoColor=3dff73) ![license](https://img.shields.io/badge/license-MIT-0a0f0d?style=flat-square) ![tests](https://github.com/razvanwir/NetSweep/actions/workflows/tests.yml/badge.svg?style=flat-square)

Async port scanning, service detection, network discovery, banner grabbing, SSL analysis, web tech detection, and automated enumeration.

> **Authorized use only.** Only scan systems you own or have explicit
> permission to test. Unauthorized scanning may be illegal where you live.

## Features

- **Async Port Scanning** — Scan hundreds of ports concurrently
- **Service Detection** — Names SSH, HTTP, SMB, FTP, MySQL, RDP, and more by port
- **Network Discovery** — Find live hosts in a CIDR range
- **SMB Enumeration** — List shares via `smbclient`
- **NBT Scan** — NetBIOS-TS info via `nmblookup`
- **JSON Output** — Results saved automatically
- **Auto Mode** — One-command scan + banner grab + SSL info + tech detection
- **Banner Grabbing** — Grab service banners automatically
- **SSL Info** — Get cert details, ciphers, expiration
- **DNS Enum** — Subdomain brute-force with custom wordlist
- **Port Presets** — `top20`, `top100`, `top1000` port lists
- **Port Exclusion** — `--exclude-ports 22,80-90` skips ports/ranges from `-p`, presets or the default scan

## Installation

With [pipx](https://pipx.pypa.io/) (recommended), which installs the
`netsweep` command in its own isolated environment:

```bash
pipx install git+https://github.com/razvanwir/NetSweep.git
netsweep -t <TARGET> -p 22,80,443
```

Or from a local clone:

```bash
git clone https://github.com/razvanwir/NetSweep.git
cd NetSweep
pip install .
```

For development without installing, create a venv and install the
dependencies with `pip install -r requirements.txt`, then run
`python netsweep.py ...` as in the examples below.

## Usage

### Port Scan (default)

```bash
python netsweep.py -t <TARGET> -p 22,80,443,3389
```

### Excluding Ports

Skip specific ports or ranges with `--exclude-ports`. It subtracts from
whatever would be scanned: an explicit `-p` list/range, a preset, or the
default `top100` (also in auto mode). Excluding every port is an error.

```bash
python netsweep.py -t lab.example -p top100 --exclude-ports 22,80-90
python netsweep.py -t lab.example --exclude-ports 23,1723
```

### Auto Mode

```bash
python netsweep.py -t <TARGET> --scan-type auto
```

### Network Discovery

```bash
python netsweep.py -t <CIDR> --scan-type network
```

### SMB Enumeration

```bash
python netsweep.py -t <TARGET> --scan-type smb
```

### NBT Scan

```bash
python netsweep.py -t <TARGET> --scan-type nbt
```

### Aggressive Scan (banner, version, SSL, web tech)

```bash
python netsweep.py -t <TARGET> -A
```

### Multiple Targets From a File

```bash
python netsweep.py -iL targets.txt -p 22,80,443
```

### DNS Enumeration

```bash
python netsweep.py -t <DOMAIN> --scan-type dns --wordlist wordlist.txt
```

## Options

| Flag | Description | Default |
|------|-------------|---------|
| `-t, --target` | Target IP, domain, or network (CIDR) | (required) |
| `-p, --ports` | Ports (22,80,443, ranges like 1-1024, or top20/top100/top1000) | `top100` |
| `--exclude-ports` | Ports/ranges to skip (e.g. `22,80-90`); applies to `-p`, presets and the default `top100`, port/auto scans only | — |
| `--scan-type` | `port`, `network`, `nbt`, `smb`, `dns`, `auto` | `port` |
| `-c, --concurrency` | Max concurrent connections (1-1000) | `100` |
| `-o, --output` | Output JSON file | `scan_results.json` |
| `--banner` | Grab banners from open ports | false |
| `--ssl-info` | Get SSL certificate info | false |
| `--wordlist` | Wordlist for DNS subdomain brute-force | built-in list |
| `--quiet` | Log to `netsweep.log` only, nothing on the console | false |
| `--no-banner` | Do not print the ASCII banner on interactive runs | false |
| `--udp` | UDP port scan (DNS/NTP/SNMP payloads; silence reports `open\|filtered`) | false |
| `--max-hosts` | Max addresses allowed in network discovery | `4096` |
| `--timeout` | Per-port timeout in seconds (0.1-60) | `2` |
| `--format` | Output format: `json`, `csv` or `txt` | `json` |
| `--version` | Print version and exit | — |
| `-iL, --target-file` | Read targets from a file, one per line (port/auto) | — |
| `-A, --aggressive` | Banner + version detection + SSL info + web tech (like nmap `-A`) | false |

Progress is logged to the console and to `netsweep.log`. Use `--quiet` for
file-only logging. On interactive runs (a TTY, `--format txt`) an ASCII
banner is printed; it is suppressed when output is piped, with `--quiet`,
`--no-banner`, `--format json`/`csv`, or when the `NO_COLOR` environment
variable is set. Colour follows the same TTY/`NO_COLOR` rules.

## Output

Results are saved to `scan_results.json`:

```json
{
  "target": "<TARGET>",
  "scan_type": "<port|network|nbt|smb|dns|auto>",
  "timestamp": "<TIMESTAMP>",
  "findings": [
    {"port": <PORT>, "status": "open", "service": "<SERVICE>"},
    {"port": <PORT>, "status": "open", "service": "<SERVICE>"}
  ]
}
```

## Requirements

- Python 3.12+
- `aiohttp` — async HTTP client
- `netaddr` — IP network handling
- `nmblookup` / `smbclient` — for NBT/SMB scans (optional)

Install all with:
```bash
pip install -r requirements.txt
```

## Development

Run the test suite (localhost only, no external network needed):

```bash
python -m unittest discover -s tests -v
```

Tests also run in GitHub Actions on every pull request and on pushes to
`main`, on Python 3.12 and 3.13.

Contributions are welcome. Please open an issue or a pull request, and add
tests for new behavior.

## License

MIT — see [LICENSE](LICENSE)
