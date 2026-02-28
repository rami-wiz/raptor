#!/usr/bin/env python3
"""
Find security-related pages for a domain.
Returns list of URLs that exist (200 OK) - no analysis, just discovery.

Output: JSON with found pages
Exit codes: 0=found pages, 1=none found, 2=error
"""

import concurrent.futures
import json
import ssl
import sys
from urllib.parse import urljoin, urlparse
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError


# Page paths to check (security.txt handled by check_security_txt.py)
PAGE_PATHS = [
    '/security',
    '/security/',
    '/trust',
    '/trust/',
    '/responsible-disclosure',
    '/vulnerability-disclosure',
    '/bug-bounty',
    '/bugs',
    '/security/bug-bounty',
    '/security/vulnerability-disclosure',
    '/disclosure',
    '/report-vulnerability',
]

# Trust center subdomain patterns
TRUST_SUBDOMAINS = ['trust', 'trustcenter', 'security', 'trust-center']


def is_homepage_redirect(original_url: str, final_url: str) -> bool:
    """Check if the final URL is a homepage redirect (false positive)."""
    orig_parsed = urlparse(original_url)
    final_parsed = urlparse(final_url)

    # Check if final path is root/homepage
    final_path = final_parsed.path.rstrip('/')
    is_homepage_path = final_path == '' or final_path == '/' or final_path == '/home'

    # If same domain and redirected to homepage, it's a false positive
    orig_domain = orig_parsed.netloc.lower().replace('www.', '')
    final_domain = final_parsed.netloc.lower().replace('www.', '')

    if orig_domain == final_domain and is_homepage_path:
        return True

    # If cross-domain redirect to homepage, also a false positive
    # (e.g., suno.ai/responsible-disclosure -> suno.com/home)
    if orig_domain != final_domain and is_homepage_path:
        return True

    return False


def check_url(url: str, timeout: int = 5) -> dict:
    """Check if URL exists, return status info."""
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE

    req = Request(url, headers={'User-Agent': 'RAPTOR Security Scanner'}, method='HEAD')

    try:
        with urlopen(req, timeout=timeout, context=ctx) as resp:
            final_url = resp.geturl()
            # Detect homepage redirects as "not found"
            if is_homepage_redirect(url, final_url):
                return {'url': url, 'status': resp.status, 'exists': False, 'redirect_to_homepage': True}
            return {
                'url': url,
                'status': resp.status,
                'final_url': final_url,
                'exists': True,
            }
    except HTTPError as e:
        # Some servers don't support HEAD, try GET
        if e.code == 405:
            req = Request(url, headers={'User-Agent': 'RAPTOR Security Scanner'})
            try:
                with urlopen(req, timeout=timeout, context=ctx) as resp:
                    final_url = resp.geturl()
                    # Detect homepage redirects as "not found"
                    if is_homepage_redirect(url, final_url):
                        return {'url': url, 'status': resp.status, 'exists': False, 'redirect_to_homepage': True}
                    return {
                        'url': url,
                        'status': resp.status,
                        'final_url': final_url,
                        'exists': True,
                    }
            except Exception:
                pass
        return {'url': url, 'status': e.code, 'exists': False}
    except (URLError, Exception):
        return {'url': url, 'status': 0, 'exists': False}


def extract_base_domain(domain: str) -> str:
    """Get base domain from URL. Handles most common TLD patterns."""
    domain = domain.replace('https://', '').replace('http://', '').split('/')[0]
    parts = domain.split('.')

    if len(parts) <= 2:
        return domain

    # Handle common two-part TLDs: .co.uk, .com.au, .org.uk, etc.
    two_part_tlds = {'co.uk', 'com.au', 'org.uk', 'net.au', 'co.nz', 'co.jp', 'com.br', 'co.in'}
    if len(parts) >= 3:
        potential_two_part = '.'.join(parts[-2:])
        if potential_two_part in two_part_tlds:
            return '.'.join(parts[-3:])

    # Default: last two parts (works for .com, .io, .gov, .edu, etc.)
    return '.'.join(parts[-2:])


def find_security_pages(domain: str, timeout: int = 5) -> dict:
    """Find all security-related pages for a domain."""
    if not domain.startswith('http'):
        domain = f'https://{domain}'

    base = domain.rstrip('/')
    base_domain = extract_base_domain(domain)

    # Build URL list
    urls = []

    # Main domain paths
    for path in PAGE_PATHS:
        urls.append(urljoin(base + '/', path.lstrip('/')))

    # Trust center subdomains
    for sub in TRUST_SUBDOMAINS:
        trust_domain = f'https://{sub}.{base_domain}'
        urls.append(trust_domain)
        urls.append(f'{trust_domain}/')
        urls.append(f'{trust_domain}/security')

    # Check all URLs in parallel
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=10) as executor:
        futures = {executor.submit(check_url, url, timeout): url for url in urls}
        for future in concurrent.futures.as_completed(futures):
            result = future.result()
            if result['exists']:
                results.append(result)

    # Dedupe by final_url
    seen = set()
    unique = []
    for r in results:
        final = r.get('final_url', r['url'])
        if final not in seen:
            seen.add(final)
            unique.append(r)

    # Categorize
    trust_centers = [r for r in unique if any(sub in r['url'] for sub in TRUST_SUBDOMAINS)]
    security_pages = [r for r in unique if r not in trust_centers]

    return {
        'domain': domain,
        'found': len(unique) > 0,
        'trust_centers': trust_centers,
        'security_pages': security_pages,
        'all_pages': unique,
        'checked': len(urls),
    }


def main():
    if len(sys.argv) < 2:
        print('Usage: find_security_pages.py <domain>', file=sys.stderr)
        print('Example: find_security_pages.py example.com', file=sys.stderr)
        sys.exit(2)

    domain = sys.argv[1]
    result = find_security_pages(domain)

    print(json.dumps(result, indent=2))
    sys.exit(0 if result['found'] else 1)


if __name__ == '__main__':
    main()
