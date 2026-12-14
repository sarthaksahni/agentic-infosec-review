#!/usr/bin/env python3
"""Rate limiting / resource exhaustion / request-size gap heuristics (defensive)."""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from common import Hit, iter_files, read_lines, rel, resolve_source_and_raw, write_report  # noqa: E402


AUTH_ROUTE_HINT = re.compile(
    r"(login|signin|sign-in|signup|sign-up|register|password.?reset|forgot.?password|otp|mfa|verify|token|oauth|auth)",
    re.I,
)
EXPENSIVE_HINT = re.compile(
    r"(export|upload|search|report|pdf|invoice|sendMail|sendSms|openai|anthropic|completion|embedding|crawl|scrape)",
    re.I,
)
RATE_LIMIT_LIB = re.compile(
    r"(rateLimit|rate-limit|express-rate-limit|@fastify/rate-limit|throttle|SlowAPI|django_ratelimit|flask_limiter|bucket4j|RateLimiter)",
    re.I,
)
BODY_LIMIT = re.compile(
    r"(limit\s*:\s*['\"]?\d+|bodyParser|express\.json\s*\(|urlencoded\s*\(|client_max_body_size|maxRequestSize|max_request_body|SizeLimit|MaxRequestBodySize)",
    re.I,
)
TIMEOUT = re.compile(r"(timeout\s*[:=]|server\.timeout|keepAliveTimeout|requestTimeout|proxy_read_timeout)", re.I)


def _code(path: Path) -> bool:
    return path.suffix.lower() in {
        ".js",
        ".jsx",
        ".ts",
        ".tsx",
        ".py",
        ".go",
        ".rb",
        ".java",
        ".php",
        ".yml",
        ".yaml",
        ".conf",
        ".nginx",
        ".toml",
    }


def scan(root: Path) -> list[Hit]:
    hits: list[Hit] = []
    saw_rate_limit = False
    saw_body_limit = False
    saw_timeout = False
    auth_routes_without_nearby_limit: list[tuple[str, int, str]] = []

    for path in iter_files(root):
        if not _code(path):
            continue
        lines = read_lines(path)
        text = "\n".join(lines)
        rpath = rel(root, path)

        if RATE_LIMIT_LIB.search(text):
            saw_rate_limit = True
        if BODY_LIMIT.search(text):
            saw_body_limit = True
        if TIMEOUT.search(text):
            saw_timeout = True

        for i, line in enumerate(lines, start=1):
            if AUTH_ROUTE_HINT.search(line) and re.search(
                r"(app\.(get|post|put|patch|delete)|router\.(get|post)|@(Get|Post|Put|Patch|Delete)|path\(|Route\()",
                line,
                re.I,
            ):
                window = "\n".join(lines[max(0, i - 8): i + 12])
                if not RATE_LIMIT_LIB.search(window):
                    auth_routes_without_nearby_limit.append((rpath, i, line.strip()[:200]))

            if EXPENSIVE_HINT.search(line) and re.search(
                r"(app\.(get|post)|router\.(get|post)|@(Get|Post)|def\s+\w+|async\s+function)",
                line,
                re.I,
            ):
                window = "\n".join(lines[max(0, i - 5): i + 15])
                if not RATE_LIMIT_LIB.search(window):
                    hits.append(
                        Hit(
                            scanner="rate_limit_ddos",
                            rule_id="EXPENSIVE-NO-LIMIT",
                            title="Potentially expensive endpoint without nearby rate limit",
                            severity="medium",
                            confidence="needs_verification",
                            path=rpath,
                            line=i,
                            excerpt=line.strip()[:240],
                            remediation="Add per-IP and per-user rate limits, payload caps, and timeouts; protect with WAF/CDN where appropriate.",
                            cwe="CWE-770",
                            owasp="A04:2021",
                            tags=["ddos", "rate-limit", "api4"],
                        )
                    )

    if not saw_rate_limit:
        hits.append(
            Hit(
                scanner="rate_limit_ddos",
                rule_id="NO-RATE-LIMIT-LIB",
                title="No rate-limiting library/middleware detected in codebase",
                severity="high",
                confidence="likely",
                path="(repository)",
                line=1,
                excerpt="No express-rate-limit / SlowAPI / throttle / etc. matches found",
                remediation="Introduce rate limiting on auth and expensive routes; prefer shared store (Redis) in multi-instance deploys; document CDN/WAF limits.",
                cwe="CWE-770",
                owasp="A04:2021",
                tags=["ddos", "rate-limit"],
            )
        )

    for rpath, i, excerpt in auth_routes_without_nearby_limit[:40]:
        hits.append(
            Hit(
                scanner="rate_limit_ddos",
                rule_id="AUTH-ROUTE-NO-LIMIT",
                title="Auth-related route without nearby rate-limit middleware",
                severity="high",
                confidence="needs_verification",
                path=rpath,
                line=i,
                excerpt=excerpt,
                remediation="Rate-limit login/signup/reset/OTP; add lockout/backoff; monitor brute-force alerts.",
                cwe="CWE-307",
                owasp="A07:2021",
                tags=["ddos", "auth", "rate-limit"],
            )
        )

    if not saw_body_limit:
        hits.append(
            Hit(
                scanner="rate_limit_ddos",
                rule_id="NO-BODY-SIZE-LIMIT",
                title="No explicit request body / upload size limit detected",
                severity="medium",
                confidence="likely",
                path="(repository)",
                line=1,
                excerpt="No client_max_body_size / express.json limit / MaxRequestBodySize pattern found",
                remediation="Set body and multipart limits at app and reverse-proxy (nginx/envoy) layers; document packet/body limits.",
                cwe="CWE-400",
                owasp="A04:2021",
                tags=["ddos", "resource-limit"],
            )
        )

    if not saw_timeout:
        hits.append(
            Hit(
                scanner="rate_limit_ddos",
                rule_id="NO-TIMEOUT-HINT",
                title="No server/request timeout configuration detected",
                severity="low",
                confidence="needs_verification",
                path="(repository)",
                line=1,
                excerpt="No timeout configuration patterns found",
                remediation="Configure request, upstream, and idle timeouts to mitigate slowloris / hanging workers.",
                cwe="CWE-400",
                owasp="A04:2021",
                tags=["ddos", "timeout"],
            )
        )

    return hits


def main() -> int:
    p = argparse.ArgumentParser(description="Rate limit / DoS gap scanner")
    p.add_argument("--root", type=Path, default=None)
    p.add_argument("--out", type=Path, default=None)
    args = p.parse_args()
    root, raw = resolve_source_and_raw()
    root = (args.root or root).resolve()
    out = args.out or (raw / "rate_limit_ddos.json")
    hits = scan(root)
    write_report(
        out,
        "rate_limit_ddos",
        root,
        hits,
        notes="Absence of libraries is not proof of no CDN/WAF limits — confirm in Stage B / Phase 10.",
    )
    print(f"rate_limit_ddos: {len(hits)} hits → {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
