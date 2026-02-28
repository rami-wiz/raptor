#!/usr/bin/env python3
"""
Parse security.txt (RFC 9116) from a domain.
Checks /.well-known/security.txt and /security.txt

Output: JSON to stdout
Exit codes: 0=found, 1=not found, 2=error
"""

import json
import re
import ssl
import sys
from datetime import datetime, timezone, timedelta
from typing import Optional
from urllib.parse import urljoin
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError

LOCATIONS = [
    "/.well-known/security.txt",
    "/security.txt",
]

# RFC 9116 field definitions
FIELDS = {
    "contact": {"required": True, "multiple": True},
    "expires": {"required": True, "multiple": False},
    "encryption": {"required": False, "multiple": True},
    "acknowledgments": {"required": False, "multiple": True},
    "preferred-languages": {"required": False, "multiple": False},
    "canonical": {"required": False, "multiple": True},
    "policy": {"required": False, "multiple": True},
    "hiring": {"required": False, "multiple": True},
}


def fetch_url(url: str, timeout: int = 5) -> Optional[str]:
    """Fetch URL content, return None on error."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    req = Request(url, headers={"User-Agent": "RAPTOR Security Scanner"})
    try:
        with urlopen(req, timeout=timeout, context=ctx) as resp:
            if resp.status == 200:
                return resp.read().decode("utf-8", errors="ignore")
    except (HTTPError, URLError):
        pass
    return None


def parse_security_txt(content: str) -> dict:
    """Parse security.txt content into structured data."""
    result = {
        "raw": content,
        "fields": {},
        "comments": [],
        "errors": [],
        "is_valid": True,
    }

    for line in content.strip().split("\n"):
        line = line.strip()

        # Skip empty lines
        if not line:
            continue

        # Capture comments
        if line.startswith("#"):
            result["comments"].append(line[1:].strip())
            continue

        # Parse field: value
        match = re.match(r"^([A-Za-z-]+):\s*(.+)$", line)
        if match:
            field_name = match.group(1).lower()
            field_value = match.group(2).strip()

            if field_name in FIELDS:
                if FIELDS[field_name]["multiple"]:
                    if field_name not in result["fields"]:
                        result["fields"][field_name] = []
                    result["fields"][field_name].append(field_value)
                else:
                    if field_name in result["fields"]:
                        result["errors"].append(f"Duplicate field: {field_name}")
                    result["fields"][field_name] = field_value
            else:
                result["errors"].append(f"Unknown field: {field_name}")
        elif line:
            result["errors"].append(f"Malformed line: {line[:50]}")

    # Validate required fields
    for field, spec in FIELDS.items():
        if spec["required"] and field not in result["fields"]:
            result["errors"].append(f"Missing required field: {field}")
            result["is_valid"] = False

    # Usable = has contact info, regardless of strict RFC compliance
    result["is_usable"] = "contact" in result["fields"] and len(result["fields"]["contact"]) > 0

    return result


def check_expiration(expires_str: str) -> dict:
    """Check if security.txt is expired or expiring soon."""
    try:
        # Handle ISO format with Z suffix
        expires_str = expires_str.replace("Z", "+00:00")
        expires = datetime.fromisoformat(expires_str)
        now = datetime.now(timezone.utc)
        delta = expires - now
        return {
            "is_expired": delta.total_seconds() < 0,
            "expires_soon": 0 < delta.days < 30,
            "days_until_expiry": delta.days if delta.total_seconds() > 0 else 0,
        }
    except Exception:
        return {"is_expired": None, "expires_soon": None, "days_until_expiry": None}


def check_domain(domain: str, timeout: int = 5) -> dict:
    """Check a domain for security.txt."""
    if not domain.startswith("http"):
        domain = f"https://{domain}"

    result = {
        "domain": domain,
        "found": False,
        "location": None,
        "parsed": None,
        "expiration": None,
        "fetched_at": datetime.now(timezone.utc).isoformat(),
    }

    for path in LOCATIONS:
        url = urljoin(domain, path)
        content = fetch_url(url, timeout)

        if content and "contact:" in content.lower():
            result["found"] = True
            result["location"] = url
            result["parsed"] = parse_security_txt(content)
            # Check expiration if Expires field present
            expires = result["parsed"]["fields"].get("expires")
            if expires:
                result["expiration"] = check_expiration(expires)
            break

    return result


def main():
    if len(sys.argv) < 2:
        print("Usage: check_security_txt.py <domain>", file=sys.stderr)
        print("Example: check_security_txt.py github.com", file=sys.stderr)
        sys.exit(2)

    domain = sys.argv[1]
    result = check_domain(domain)

    print(json.dumps(result, indent=2))
    sys.exit(0 if result["found"] else 1)


if __name__ == "__main__":
    main()
