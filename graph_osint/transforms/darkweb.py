"""Dark Web & Tor OSINT transforms powered by Robin's search and scraper."""

from __future__ import annotations

from graph_osint.models import EntityNode, GraphCase, TransformResult
from graph_osint.registry import register_transform
from graph_osint.transforms.helpers import ResultBuilder, extract_iocs_from_text
from scrape import scrape_single_detailed
from search import engines_unreachable, get_search_results_detailed


@register_transform(
    id="robin_darkweb_search",
    name="Dark Web Search (Tor Engines)",
    description="Search Tor dark web search engines for this entity using Robin's search engine pool.",
    category="darkweb",
    input_types=["query", "domain", "email", "username", "person", "organization", "btc_address", "eth_address", "cve", "hash"],
    output_types=["onion_url"],
    requires_tor=True,
)
def robin_darkweb_search(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("robin_darkweb_search", node)
    max_results = int(options.get("limit", 25))
    data = get_search_results_detailed(node.value, max_workers=5)
    stats = data.get("stats", {})
    if engines_unreachable(stats):
        return b.build(error="All Tor search engines are unreachable. Ensure Tor is running on 127.0.0.1:9050.")

    results = data.get("results", [])[:max_results]
    for item in results:
        link = item.get("link", "")
        title = item.get("title") or link
        if link:
            b.add(
                "onion_url",
                link,
                "found_on_darkweb",
                label=title[:80],
                properties={"title": title, "source": item.get("source", "")},
            )
    b.note(f"Engines answered: {stats.get('engines_answered', 0)}/{stats.get('engines_queried', 0)} | Results: {len(results)}")
    return b.build()


@register_transform(
    id="robin_onion_scrape",
    name="Scrape .onion & Extract IOCs",
    description="Scrape a .onion URL over Tor and extract emails, crypto wallets, IPs, CVEs, and linked .onion sites.",
    category="darkweb",
    input_types=["onion_url"],
    output_types=["onion_url", "email", "btc_address", "eth_address", "ip", "cve", "hash", "document"],
    requires_tor=True,
)
def robin_onion_scrape(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("robin_onion_scrape", node)
    rec = scrape_single_detailed({"link": node.value, "title": node.label}, allow_clearweb=False)
    if rec.get("status") != "ok":
        return b.build(error=f"Scrape failed ({rec.get('status')}): {rec.get('detail', '')}")

    text = rec.get("text", "")
    title = rec.get("title") or node.label
    b.note(f"Scraped '{title[:80]}' ({len(text)} chars)")

    # Store snippet on a document node or extract IOCs directly
    for etype, val in extract_iocs_from_text(text):
        b.add(etype, val, "onion_mentions")

    for linked in rec.get("links") or []:
        if isinstance(linked, dict) and linked.get("link"):
            b.add("onion_url", linked["link"], "links_to", label=linked.get("title", "")[:80])
        elif isinstance(linked, str) and linked:
            b.add("onion_url", linked, "links_to")

    return b.build()
