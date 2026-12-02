"""Free Clearnet & Infrastructure OSINT transforms (DNS, WHOIS, crt.sh, ASN, HTTP, Wayback)."""

from __future__ import annotations

import re
from urllib.parse import urlparse

import dns.resolver
import httpx
import whois
from bs4 import BeautifulSoup

from graph_osint.models import EntityNode, GraphCase, TransformResult
from graph_osint.registry import register_transform
from graph_osint.transforms.helpers import ResultBuilder, extract_iocs_from_text

_USER_AGENT = "Robin-OSINT-Graph/1.0 (+https://github.com/apurvsinghgautam/robin)"


def _extract_host(node: EntityNode) -> str:
    if node.type in ("url", "onion_url"):
        parsed = urlparse(node.value if "://" in node.value else f"http://{node.value}")
        return parsed.hostname or node.value
    return node.value


@register_transform(
    id="dns_resolve",
    name="DNS Records (A/AAAA/MX/NS/TXT)",
    description="Resolve A, AAAA, MX, NS, CNAME, and TXT DNS records for a domain or subdomain.",
    category="clearnet",
    input_types=["domain", "subdomain"],
    output_types=["ip", "domain", "subdomain", "email"],
)
def dns_resolve(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("dns_resolve", node)
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0
    resolver.timeout = 3.0

    for rtype, etype, edge in [
        ("A", "ip", "resolves_to"),
        ("AAAA", "ip", "resolves_to"),
        ("MX", "domain", "has_mx"),
        ("NS", "domain", "has_ns"),
        ("CNAME", "subdomain", "cname_to"),
    ]:
        try:
            answers = resolver.resolve(node.value, rtype)
            for ans in answers:
                val = str(ans.exchange if rtype == "MX" else ans).rstrip(".")
                b.add(etype, val, edge, properties={"record_type": rtype})
        except Exception:
            continue

    try:
        txt_answers = resolver.resolve(node.value, "TXT")
        txts = [str(a).strip('"') for a in txt_answers]
        if txts:
            b.note(f"TXT records ({len(txts)}): " + " | ".join(txts[:5]))
            for etype, val in extract_iocs_from_text("\n".join(txts)):
                b.add(etype, val, "txt_mentions")
    except Exception:
        pass

    return b.build()


@register_transform(
    id="reverse_dns",
    name="Reverse DNS (PTR)",
    description="Lookup PTR hostname(s) for an IP address.",
    category="clearnet",
    input_types=["ip"],
    output_types=["subdomain", "domain"],
)
def reverse_dns(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("reverse_dns", node)
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 5.0
    try:
        rev_name = dns.reversename.from_address(node.value)
        answers = resolver.resolve(rev_name, "PTR")
        for ans in answers:
            host = str(ans).rstrip(".")
            etype = "subdomain" if host.count(".") >= 2 else "domain"
            b.add(etype, host, "ptr_record")
    except Exception as exc:
        b.note(f"No PTR record: {exc}")
    return b.build()


@register_transform(
    id="whois_lookup",
    name="WHOIS / RDAP Registration",
    description="Retrieve registrar, organization, creation date, emails, and nameservers via WHOIS.",
    category="clearnet",
    input_types=["domain"],
    output_types=["organization", "email", "domain"],
)
def whois_lookup(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("whois_lookup", node)
    w = whois.whois(node.value)
    if w.org:
        org_val = w.org[0] if isinstance(w.org, list) else str(w.org)
        b.add("organization", org_val, "registered_to", properties={"registrar": str(w.registrar or "")})
    if w.registrar:
        b.add("organization", str(w.registrar), "registrar_is", tags=["registrar"])

    emails = w.emails or []
    if isinstance(emails, str):
        emails = [emails]
    for em in emails[:10]:
        b.add("email", str(em), "whois_email")

    nss = w.name_servers or []
    if isinstance(nss, str):
        nss = [nss]
    for ns in nss[:10]:
        b.add("domain", str(ns).lower().rstrip("."), "has_ns")

    b.note(f"Registrar: {w.registrar} | Created: {w.creation_date} | Expires: {w.expiration_date}")
    return b.build()


@register_transform(
    id="ip_geo_asn",
    name="IP Geolocation & ASN (Free)",
    description="Lookup ASN, ISP/Organization, and country/city for an IP via ip-api.com.",
    category="clearnet",
    input_types=["ip"],
    output_types=["asn", "organization", "location"],
)
def ip_geo_asn(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("ip_geo_asn", node)
    with httpx.Client(timeout=8.0, headers={"User-Agent": _USER_AGENT}) as client:
        resp = client.get(
            f"http://ip-api.com/json/{node.value}",
            params={"fields": "status,message,country,regionName,city,isp,org,as,asname,query"},
        )
        data = resp.json()
    if data.get("status") != "success":
        return b.build(error=data.get("message", "ip-api lookup failed"))

    as_str = data.get("as", "")
    m = re.match(r"^(AS\d+)\s*(.*)$", as_str)
    if m:
        b.add("asn", m.group(1), "announced_by", properties={"asname": m.group(2)})
    if data.get("org"):
        b.add("organization", data["org"], "operated_by")
    loc_parts = [p for p in (data.get("city"), data.get("regionName"), data.get("country")) if p]
    if loc_parts:
        b.add("location", ", ".join(loc_parts), "located_in")
    return b.build()


@register_transform(
    id="crt_sh_subdomains",
    name="Certificate Transparency (crt.sh)",
    description="Discover subdomains and SSL issuers from public Certificate Transparency logs (crt.sh).",
    category="clearnet",
    input_types=["domain"],
    output_types=["subdomain", "organization"],
)
def crt_sh_subdomains(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("crt_sh_subdomains", node)
    limit = int(options.get("limit", 50))
    with httpx.Client(timeout=15.0, headers={"User-Agent": _USER_AGENT}) as client:
        resp = client.get(f"https://crt.sh/?q=%.{node.value}&output=json")
        resp.raise_for_status()
        entries = resp.json()

    seen_subs = set()
    for entry in entries:
        name_val = entry.get("name_value", "")
        for raw in name_val.splitlines():
            sub = raw.strip().lstrip("*.").lower()
            if sub and sub.endswith(node.value) and sub != node.value and sub not in seen_subs:
                seen_subs.add(sub)
                b.add("subdomain", sub, "has_subdomain", properties={"issuer": entry.get("issuer_name", "")})
                if len(seen_subs) >= limit:
                    break
        if len(seen_subs) >= limit:
            break

    b.note(f"Found {len(seen_subs)} unique subdomains in crt.sh (cap {limit}).")
    return b.build()


@register_transform(
    id="http_inspect",
    name="HTTP Page & Tech Inspect",
    description="Fetch HTTP headers, page title, tech server, and extract emails, links, and IOCs.",
    category="clearnet",
    input_types=["domain", "subdomain", "url"],
    output_types=["url", "tech", "email", "onion_url", "ip", "cve"],
)
def http_inspect(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("http_inspect", node)
    url = node.value if node.type == "url" else f"https://{node.value}"
    with httpx.Client(timeout=10.0, follow_redirects=True, headers={"User-Agent": _USER_AGENT}) as client:
        resp = client.get(url)

    server = resp.headers.get("server")
    powered_by = resp.headers.get("x-powered-by")
    if server:
        b.add("tech", server, "runs_tech")
    if powered_by:
        b.add("tech", powered_by, "runs_tech")

    soup = BeautifulSoup(resp.text, "html.parser")
    title = soup.title.string.strip() if soup.title and soup.title.string else ""
    b.note(f"HTTP {resp.status_code} | Final URL: {resp.url} | Title: {title[:120]}")

    for etype, val in extract_iocs_from_text(resp.text[:100_000]):
        b.add(etype, val, "page_mentions")

    # Extract outbound domains
    host = _extract_host(node)
    seen_domains = set()
    for a in soup.find_all("a", href=True):
        href = a["href"]
        if href.startswith(("http://", "https://")):
            parsed = urlparse(href)
            if parsed.hostname and parsed.hostname != host and parsed.hostname not in seen_domains:
                seen_domains.add(parsed.hostname)
                etype = "onion_url" if parsed.hostname.endswith(".onion") else "domain"
                b.add(etype, href if etype == "onion_url" else parsed.hostname, "links_to")
                if len(seen_domains) >= 20:
                    break

    return b.build()


@register_transform(
    id="wayback_urls",
    name="Wayback Machine Historical URLs",
    description="Query archive.org CDX API for historical archived URLs on a domain.",
    category="clearnet",
    input_types=["domain", "subdomain"],
    output_types=["url"],
)
def wayback_urls(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("wayback_urls", node)
    limit = int(options.get("limit", 25))
    with httpx.Client(timeout=12.0, headers={"User-Agent": _USER_AGENT}) as client:
        resp = client.get(
            "https://web.archive.org/cdx/search/cdx",
            params={
                "url": f"{node.value}/*",
                "output": "json",
                "fl": "original,timestamp,statuscode",
                "collapse": "urlkey",
                "limit": str(limit),
            },
        )
        resp.raise_for_status()
        rows = resp.json()

    if len(rows) > 1:
        for row in rows[1:]:
            orig, ts, code = row[0], row[1], row[2]
            b.add("url", orig, "archived_url", properties={"timestamp": ts, "status": code})
        b.note(f"Retrieved {len(rows) - 1} archived URLs from Wayback Machine.")
    else:
        b.note("No archived URLs found in Wayback Machine.")
    return b.build()
