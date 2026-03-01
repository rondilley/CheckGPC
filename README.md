# checkGPC

A command-line tool that checks whether a website honors the [Global Privacy Control](https://globalprivacycontrol.org/) (GPC) signal.

GPC is a browser-sent `Sec-GPC: 1` HTTP header that tells websites not to sell or share user data. Under California's CCPA/CPRA, businesses must honor it. This tool helps verify compliance by making HTTP requests with and without the GPC header and comparing the responses.

## What It Checks

1. **`.well-known/gpc.json`** — Whether the site publishes a GPC support declaration
2. **Cookie analysis** — Compares cookies set with and without the `Sec-GPC: 1` header:
   - `usprivacy` (IAB US Privacy String) — checks if the opt-out flag changes
   - `OptanonConsent` — checks for `isGpcEnabled=1`
   - Other privacy-related cookies
3. **Response header differences** — Flags any meaningful header changes when GPC is active

## Installation

Requires Python 3.7+.

```bash
pip install -r requirements.txt
```

## Usage

```bash
python checkgpc.py <url>
```

Accepts a full URL or just a domain name (auto-prepends `https://`).

### Options

| Flag | Description |
|------|-------------|
| `-v`, `--verbose` | Show full cookie and header details |
| `--timeout <seconds>` | Request timeout (default: 10) |

### Examples

```bash
python checkgpc.py globalprivacycontrol.org
python checkgpc.py https://nytimes.com -v
python checkgpc.py example.com --timeout 5
```

### Sample Output

```
checkGPC - Global Privacy Control Compliance Checker
=======================================================
Target: https://globalprivacycontrol.org

[1] .well-known/gpc.json
    Status: FOUND
    GPC Support Declared: YES

[2] Cookie Analysis (with vs without Sec-GPC: 1)
    usprivacy cookie: NOT PRESENT

    OptanonConsent cookie:
      isGpcEnabled: NOT PRESENT

    Other cookie changes: None detected

[3] Response Header Differences
    No differences detected

Summary: GPC signals detected - gpc.json declares support.
```

## Limitations

- HTTP-only: does not execute JavaScript, so client-side GPC handling (e.g., OneTrust JS SDK) won't be detected
- Some sites only set privacy cookies after user interaction or consent banner clicks
- Cookie values may vary between requests due to session randomization, not GPC

## License

MIT
