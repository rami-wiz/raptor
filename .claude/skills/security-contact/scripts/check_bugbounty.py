#!/usr/bin/env python3
"""
Check bug bounty platforms for a program by domain or company name.
Uses aggregated open-source datasets (no API keys needed).

Output: JSON to stdout
Exit codes: 0=found, 1=not found, 2=error
"""

import json
import ssl
import sys
from typing import Optional
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError

# Open-source bug bounty program datasets
DATASETS = {
    "disclose.io": "https://raw.githubusercontent.com/disclose/diodb/master/program-list.json",
    "projectdiscovery": "https://raw.githubusercontent.com/projectdiscovery/public-bugbounty-programs/main/chaos-bugbounty-list.json",
}


def fetch_json(url: str, timeout: int = 10) -> Optional[list]:
    """Fetch JSON dataset."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    req = Request(url, headers={"User-Agent": "RAPTOR Security Scanner"})
    try:
        with urlopen(req, timeout=timeout, context=ctx) as resp:
            if resp.status == 200:
                return json.loads(resp.read().decode("utf-8"))
    except (HTTPError, URLError, json.JSONDecodeError):
        pass
    return None


def normalize_domain(domain: str) -> str:
    """Normalize domain for matching."""
    domain = domain.lower()
    domain = domain.replace("https://", "").replace("http://", "")
    domain = domain.split("/")[0]
    if domain.startswith("www."):
        domain = domain[4:]
    return domain


def search_disclose_io(data: list, query: str) -> list:
    """Search disclose.io dataset."""
    results = []
    query_lower = query.lower()
    query_domain = normalize_domain(query)

    for program in data:
        name = program.get("program_name", "").lower()
        policy_url = program.get("policy_url", "").lower()
        contact_url = program.get("contact_url", "")
        contact_email = program.get("contact_email", "")

        # Match on name or domain in URLs
        if query_lower in name or query_domain in policy_url:
            results.append({
                "source": "disclose.io",
                "name": program.get("program_name"),
                "policy_url": program.get("policy_url"),
                "contact_url": contact_url or None,
                "contact_email": contact_email or None,
                "offers_bounty": program.get("offers_bounty"),
                "safe_harbor": program.get("safe_harbor"),
            })

    return results


def search_projectdiscovery(data: dict, query: str) -> list:
    """Search projectdiscovery dataset."""
    results = []
    query_lower = query.lower()
    query_domain = normalize_domain(query)

    programs = data.get("programs", [])
    for program in programs:
        name = program.get("name", "").lower()
        domains = program.get("domains", [])

        # Match on name or domains
        domain_match = any(query_domain in d.lower() for d in domains)
        if query_lower in name or domain_match:
            results.append({
                "source": "projectdiscovery",
                "name": program.get("name"),
                "url": program.get("url"),
                "bounty": program.get("bounty", False),
                "domains": domains[:5],  # Limit for readability
            })

    return results


def search_all(query: str) -> dict:
    """Search all datasets for a bug bounty program."""
    result = {
        "query": query,
        "found": False,
        "programs": [],
        "sources_checked": [],
    }

    # Check disclose.io
    disclose_data = fetch_json(DATASETS["disclose.io"])
    if disclose_data:
        result["sources_checked"].append("disclose.io")
        matches = search_disclose_io(disclose_data, query)
        result["programs"].extend(matches)

    # Check projectdiscovery
    pd_data = fetch_json(DATASETS["projectdiscovery"])
    if pd_data:
        result["sources_checked"].append("projectdiscovery")
        matches = search_projectdiscovery(pd_data, query)
        result["programs"].extend(matches)

    result["found"] = len(result["programs"]) > 0
    return result


def main():
    if len(sys.argv) < 2:
        print("Usage: check_bugbounty.py <domain_or_company>", file=sys.stderr)
        print("Example: check_bugbounty.py github.com", file=sys.stderr)
        print("Example: check_bugbounty.py 'Google'", file=sys.stderr)
        sys.exit(2)

    query = sys.argv[1]
    result = search_all(query)

    print(json.dumps(result, indent=2))
    sys.exit(0 if result["found"] else 1)


if __name__ == "__main__":
    main()
