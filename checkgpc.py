#!/usr/bin/env python3
"""checkGPC - Global Privacy Control Compliance Checker.

Checks whether a website honors the GPC (Sec-GPC: 1) HTTP header signal.
"""

import argparse
import json
import sys
from urllib.parse import urlparse, parse_qs

import requests

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) "
    "Chrome/120.0.0.0 Safari/537.36"
)

PRIVACY_COOKIE_KEYWORDS = [
    "usprivacy", "optanonconsent", "cookieconsent", "gdpr", "ccpa",
    "privacy", "consent", "gpc", "opt-out", "optout", "dnsmpi",
]


def normalize_url(url):
    """Ensure the URL has a scheme and return (full_url, domain)."""
    if not url.startswith(("http://", "https://")):
        url = "https://" + url
    parsed = urlparse(url)
    domain = parsed.netloc or parsed.path.split("/")[0]
    return url, domain


def check_well_known(domain, timeout):
    """Check .well-known/gpc.json for GPC support declaration."""
    url = f"https://{domain}/.well-known/gpc.json"
    result = {"status": "ERROR", "gpc_declared": "N/A", "raw": None}
    try:
        resp = requests.get(url, timeout=timeout, headers={"User-Agent": USER_AGENT})
        if resp.status_code == 200:
            result["status"] = "FOUND"
            try:
                data = resp.json()
                result["raw"] = data
                result["gpc_declared"] = "YES" if data.get("gpc") is True else "NO"
            except (json.JSONDecodeError, ValueError):
                result["gpc_declared"] = "NO"
                result["raw"] = resp.text[:200]
        else:
            result["status"] = "NOT FOUND"
            result["gpc_declared"] = "N/A"
    except requests.RequestException as e:
        result["status"] = "ERROR"
        result["error"] = str(e)
    return result


def parse_cookies(response):
    """Extract cookies from a response as a dict of {name: value}."""
    cookies = {}
    for cookie in response.cookies:
        cookies[cookie.name] = cookie.value
    return cookies


def analyze_usprivacy(cookie_val):
    """Analyze a usprivacy cookie value (IAB US Privacy String).

    Format: Version|Notice|OptOut|LSPA  (e.g. 1YYN)
    3rd char Y = user opted out of sale.
    """
    if not cookie_val or len(cookie_val) < 3:
        return None
    return cookie_val[2] == "Y"


def find_optanon_gpc(cookie_val):
    """Check OptanonConsent cookie for isGpcEnabled flag."""
    if not cookie_val:
        return None
    # OptanonConsent is usually URL-encoded key=value pairs separated by &
    try:
        params = parse_qs(cookie_val, keep_blank_values=True)
        if "isGpcEnabled" in params:
            return params["isGpcEnabled"][0] == "1"
    except Exception:
        pass
    # Fallback: raw string search
    if "isGpcEnabled=1" in cookie_val:
        return True
    if "isGpcEnabled=0" in cookie_val:
        return False
    return None


def make_requests(url, timeout):
    """Make two requests: one without GPC, one with GPC header."""
    base_headers = {"User-Agent": USER_AGENT}
    gpc_headers = {**base_headers, "Sec-GPC": "1"}

    resp_without = requests.get(
        url, timeout=timeout, headers=base_headers, allow_redirects=True
    )
    resp_with = requests.get(
        url, timeout=timeout, headers=gpc_headers, allow_redirects=True
    )
    return resp_without, resp_with


def analyze_cookies(resp_without, resp_with):
    """Compare cookies between the two responses."""
    cookies_without = parse_cookies(resp_without)
    cookies_with = parse_cookies(resp_with)

    result = {
        "usprivacy": {"without": None, "with": None, "opt_out_honored": "NOT PRESENT"},
        "optanon": {"gpc_enabled": "NOT PRESENT"},
        "other_changes": [],
    }

    # usprivacy analysis
    usp_without = cookies_without.get("usprivacy") or cookies_without.get("us_privacy")
    usp_with = cookies_with.get("usprivacy") or cookies_with.get("us_privacy")

    if usp_without or usp_with:
        result["usprivacy"]["without"] = usp_without or "Not set"
        result["usprivacy"]["with"] = usp_with or "Not set"
        opted_out_with = analyze_usprivacy(usp_with)
        opted_out_without = analyze_usprivacy(usp_without)
        if opted_out_with is True and opted_out_without is not True:
            result["usprivacy"]["opt_out_honored"] = "YES"
        elif opted_out_with is True and opted_out_without is True:
            result["usprivacy"]["opt_out_honored"] = "ALREADY OPTED OUT"
        elif usp_with:
            result["usprivacy"]["opt_out_honored"] = "NO"
    else:
        result["usprivacy"]["opt_out_honored"] = "NOT PRESENT"

    # OptanonConsent analysis
    optanon_with = cookies_with.get("OptanonConsent")
    if optanon_with:
        gpc_flag = find_optanon_gpc(optanon_with)
        if gpc_flag is True:
            result["optanon"]["gpc_enabled"] = "YES"
        elif gpc_flag is False:
            result["optanon"]["gpc_enabled"] = "NO"
        else:
            result["optanon"]["gpc_enabled"] = "NOT PRESENT"

    # Other privacy-related cookie changes
    all_keys = set(cookies_without.keys()) | set(cookies_with.keys())
    for key in sorted(all_keys):
        key_lower = key.lower()
        if key_lower in ("usprivacy", "us_privacy", "optanonconsent"):
            continue
        if any(kw in key_lower for kw in PRIVACY_COOKIE_KEYWORDS):
            val_without = cookies_without.get(key, "<not set>")
            val_with = cookies_with.get(key, "<not set>")
            if val_without != val_with:
                result["other_changes"].append(
                    {"name": key, "without": val_without, "with": val_with}
                )

    return result, cookies_without, cookies_with


def compare_headers(resp_without, resp_with):
    """Compare response headers between the two requests."""
    h1 = dict(resp_without.headers)
    h2 = dict(resp_with.headers)
    diffs = []

    all_keys = sorted(set(h1.keys()) | set(h2.keys()))
    # Skip headers that normally vary between requests
    skip = {"date", "age", "x-request-id", "x-amz-request-id", "x-amz-id-2",
            "cf-ray", "x-trace-id", "x-correlation-id", "set-cookie",
            "content-length", "etag", "last-modified", "x-served-by",
            "x-timer", "x-cache-hits", "x-origin-time",
            "x-b3-traceid", "x-b3-spanid", "x-envoy-upstream-service-time",
            "x-fastly-request-id", "x-cache", "via", "nel", "report-to",
            "server-timing"}
    for key in all_keys:
        if key.lower() in skip:
            continue
        v1 = h1.get(key)
        v2 = h2.get(key)
        if v1 != v2:
            diffs.append({"header": key, "without": v1 or "<not present>",
                          "with": v2 or "<not present>"})
    return diffs


def print_report(target, wk_result, cookie_result, header_diffs, verbose,
                 cookies_without, cookies_with):
    """Print the final formatted report."""
    print()
    print("checkGPC - Global Privacy Control Compliance Checker")
    print("=" * 55)
    print(f"Target: {target}")
    print()

    # Section 1: .well-known/gpc.json
    print("[1] .well-known/gpc.json")
    print(f"    Status: {wk_result['status']}")
    print(f"    GPC Support Declared: {wk_result['gpc_declared']}")
    if verbose and wk_result.get("raw"):
        print(f"    Raw: {wk_result['raw']}")
    if wk_result.get("error"):
        print(f"    Error: {wk_result['error']}")
    print()

    # Section 2: Cookie analysis
    print("[2] Cookie Analysis (with vs without Sec-GPC: 1)")
    usp = cookie_result["usprivacy"]
    if usp["opt_out_honored"] == "NOT PRESENT":
        print("    usprivacy cookie: NOT PRESENT")
    else:
        print(f"    usprivacy cookie:")
        print(f"      Without GPC: {usp['without']}")
        print(f"      With GPC:    {usp['with']}")
        print(f"      Opt-out honored: {usp['opt_out_honored']}")
    print()

    optanon = cookie_result["optanon"]
    print(f"    OptanonConsent cookie:")
    print(f"      isGpcEnabled: {optanon['gpc_enabled']}")
    print()

    if cookie_result["other_changes"]:
        print("    Other privacy-related cookie changes:")
        for change in cookie_result["other_changes"]:
            print(f"      {change['name']}:")
            print(f"        Without GPC: {change['without']}")
            print(f"        With GPC:    {change['with']}")
    else:
        print("    Other cookie changes: None detected")

    if verbose:
        print()
        print("    All cookies (without GPC):")
        for k, v in sorted(cookies_without.items()):
            print(f"      {k} = {v[:80]}")
        print("    All cookies (with GPC):")
        for k, v in sorted(cookies_with.items()):
            print(f"      {k} = {v[:80]}")
    print()

    # Section 3: Response header differences
    print("[3] Response Header Differences")
    if header_diffs:
        for diff in header_diffs:
            print(f"    {diff['header']}:")
            print(f"      Without GPC: {diff['without']}")
            print(f"      With GPC:    {diff['with']}")
    else:
        print("    No differences detected")
    print()

    # Summary
    signals = []
    if wk_result["gpc_declared"] == "YES":
        signals.append("gpc.json declares support")
    if usp["opt_out_honored"] == "YES":
        signals.append("usprivacy cookie reflects opt-out")
    if optanon["gpc_enabled"] == "YES":
        signals.append("OptanonConsent acknowledges GPC")
    if cookie_result["other_changes"]:
        signals.append("privacy cookie changes detected")
    if header_diffs:
        signals.append("response headers differ with GPC")

    print("Summary:", end=" ")
    if signals:
        print("GPC signals detected -", "; ".join(signals) + ".")
    else:
        print("No GPC compliance signals detected.")
    print()


def main():
    parser = argparse.ArgumentParser(
        description="Check whether a website honors the Global Privacy Control (GPC) signal."
    )
    parser.add_argument("url", help="URL or domain to check")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="Show full header/cookie details")
    parser.add_argument("--timeout", type=int, default=10,
                        help="Request timeout in seconds (default: 10)")
    args = parser.parse_args()

    url, domain = normalize_url(args.url)

    # Step 1: .well-known/gpc.json
    wk_result = check_well_known(domain, args.timeout)

    # Step 2 & 3: Make requests and analyze
    try:
        resp_without, resp_with = make_requests(url, args.timeout)
    except requests.RequestException as e:
        print(f"\nError: Could not connect to {url}")
        print(f"  {e}")
        sys.exit(1)

    cookie_result, cookies_without, cookies_with = analyze_cookies(
        resp_without, resp_with
    )
    header_diffs = compare_headers(resp_without, resp_with)

    print_report(url, wk_result, cookie_result, header_diffs, args.verbose,
                 cookies_without, cookies_with)


if __name__ == "__main__":
    main()
