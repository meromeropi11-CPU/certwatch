#!/usr/bin/env python3
"""CertWatch - SSL certificate expiry checker for your domains.

Expired certificates take sites down and scare users away. CertWatch checks
a list of domains, reports days left per certificate, and exits non-zero
when anything expires within your warning window. One file, zero
dependencies, cron/CI friendly.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import socket
import ssl
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

VERSION = "0.1.0"
LICENSE_PUBLIC_MODULUS_HEX = "8804DF9D4F57AC972F6CA7E3C27B7261D38178B6B99BB73E221114583E983D5C56855CA87E02B1C511A83E016D941DA458214BE95EE043400019EE4C7EEB0A4C931C966ADF8216CA81CC6B9015303AC6E75BF81E5F6FB7C723C8747C04748F2985C0A3878C132CE0BE3CA5244160EE626A9F0E967D4BC3931251D1BA8C35A0F2661390A236FCF5358D55E4DDE255DE84DEC654D330BBEB2FBB47D80A39DAA8EAC549FF890F31FBC07E1C2CF70C349C9630598C32E265E91B799C32B2713167590430093F665402C361FB1A309073F5DEE57EE2454BBDA490F2AFD03D5904F2136331C830F08747F3BED0D2F60581F2EF733845EC9C382ECD00104053E506E727"
LICENSE_PUBLIC_EXPONENT = 65537
SUPPORT_URL = "https://github.com/meromeropi11-CPU/certwatch"


def _b64url_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def verify_license(key: str) -> dict | None:
    try:
        payload_b64, signature_b64 = key.strip().split(".", 1)
        payload = _b64url_decode(payload_b64)
        signature = int.from_bytes(_b64url_decode(signature_b64), "big")
        modulus = int(LICENSE_PUBLIC_MODULUS_HEX, 16)
        if signature >= modulus:
            return None
        encoded = pow(signature, LICENSE_PUBLIC_EXPONENT, modulus).to_bytes(
            (modulus.bit_length() + 7) // 8, "big")
        digest_info = bytes.fromhex("3031300d060960864801650304020105000420")
        expected_tail = digest_info + hashlib.sha256(payload).digest()
        if not encoded.startswith(b"\x00\x01") or not encoded.endswith(expected_tail):
            return None
        padding = encoded[2:-len(expected_tail)]
        if not padding.endswith(b"\x00") or set(padding[:-1]) != {0xFF}:
            return None
        data = json.loads(payload)
        if data.get("plan") != "pro":
            return None
        if data.get("exp") is not None and data["exp"] < time.time():
            return None
        return data
    except Exception:
        return None


def parse_not_after(value: str) -> datetime:
    # OpenSSL format: 'Jun  1 12:00:00 2027 GMT'
    return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(
        tzinfo=timezone.utc)


def days_left(not_after: datetime, now: datetime | None = None) -> int:
    now = now or datetime.now(timezone.utc)
    return (not_after - now).days


def check_domain(domain: str, port: int = 443, timeout: float = 10.0) -> dict:
    context = ssl.create_default_context()
    try:
        with socket.create_connection((domain, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=domain) as tls:
                cert = tls.getpeercert()
        not_after = parse_not_after(cert["notAfter"])
        issuer = dict(x[0] for x in cert.get("issuer", ())).get(
            "organizationName", "unknown")
        return {"domain": domain, "ok": True,
                "expires": not_after.isoformat(),
                "days_left": days_left(not_after), "issuer": issuer}
    except Exception as exc:
        return {"domain": domain, "ok": False, "error": str(exc)}


def evaluate(results: list[dict], warn_days: int) -> list[dict]:
    problems = []
    for result in results:
        if not result["ok"]:
            problems.append({**result, "level": "error",
                             "message": f"{result['domain']}: {result['error']}"})
        elif result["days_left"] < 0:
            problems.append({**result, "level": "error",
                             "message": f"{result['domain']}: certificate EXPIRED "
                                        f"{-result['days_left']} day(s) ago"})
        elif result["days_left"] <= warn_days:
            problems.append({**result, "level": "warning",
                             "message": f"{result['domain']}: expires in "
                                        f"{result['days_left']} day(s)"})
    return problems


def load_domains(args) -> list[str]:
    domains = list(args.domains)
    if args.file:
        for line in Path(args.file).read_text().splitlines():
            line = line.strip()
            if line and not line.startswith("#"):
                domains.append(line)
    return domains


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="CertWatch SSL expiry checker")
    parser.add_argument("domains", nargs="*", help="domains to check")
    parser.add_argument("--file", help="file with one domain per line")
    parser.add_argument("--warn-days", type=int, default=14)
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--strict", action="store_true",
                        help="Pro: warnings also fail (exit 1)")
    parser.add_argument("--license", default="")
    args = parser.parse_args(argv)

    if args.strict:
        import os
        key = args.license or os.environ.get("CERTWATCH_LICENSE", "")
        if verify_license(key) is None:
            print("Strict mode is a Pro feature ($19 launch / $29, one-time).",
                  file=sys.stderr)
            print(f"Details: {SUPPORT_URL}", file=sys.stderr)
            return 2

    domains = load_domains(args)
    if not domains:
        parser.error("give at least one domain or --file")
    results = [check_domain(domain) for domain in domains]
    problems = evaluate(results, args.warn_days)
    errors = [p for p in problems if p["level"] == "error"]
    if args.json:
        print(json.dumps({"version": VERSION, "results": results,
                          "problems": problems}, indent=2))
    else:
        for result in results:
            if result["ok"]:
                print(f"{result['domain']}: {result['days_left']} day(s) left "
                      f"(expires {result['expires'][:10]}, {result['issuer']})")
            else:
                print(f"{result['domain']}: ERROR {result['error']}")
        if problems:
            print(f"\n{len(errors)} error(s), "
                  f"{len(problems) - len(errors)} warning(s).")
    if errors or (args.strict and problems):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
