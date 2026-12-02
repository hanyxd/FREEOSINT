"""Free Crypto & Threat Intelligence OSINT transforms."""

from __future__ import annotations

import httpx

from graph_osint.models import EntityNode, GraphCase, TransformResult
from graph_osint.registry import register_transform
from graph_osint.transforms.helpers import ResultBuilder, extract_iocs_from_text

_USER_AGENT = "Robin-OSINT-Graph/1.0"


@register_transform(
    id="btc_lookup",
    name="Bitcoin Address & Tx Graph (Blockstream)",
    description="Lookup BTC balance, transaction count, and recent counterparty addresses via free Blockstream API.",
    category="crypto_threat",
    input_types=["btc_address"],
    output_types=["btc_address", "hash"],
)
def btc_lookup(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("btc_lookup", node)
    addr = node.value
    with httpx.Client(timeout=12.0, headers={"User-Agent": _USER_AGENT}) as client:
        info_resp = client.get(f"https://blockstream.info/api/address/{addr}")
        info_resp.raise_for_status()
        info = info_resp.json()

        txs_resp = client.get(f"https://blockstream.info/api/address/{addr}/txs")
        txs_resp.raise_for_status()
        txs = txs_resp.json()[:10]

    chain = info.get("chain_stats", {})
    funded = chain.get("funded_txo_sum", 0) / 1e8
    spent = chain.get("spent_txo_sum", 0) / 1e8
    tx_count = chain.get("tx_count", 0)
    b.note(f"BTC Balance: {funded - spent:.8f} BTC | Total Received: {funded:.8f} BTC | Tx Count: {tx_count}")

    seen_peers = set()
    for tx in txs:
        txid = tx.get("txid", "")
        if txid:
            b.add("hash", txid, "involved_in_tx", tags=["btc_tx"])
        for vin in tx.get("vin", []):
            prev = vin.get("prevout") or {}
            p_addr = prev.get("scriptpubkey_address")
            if p_addr and p_addr != addr and p_addr not in seen_peers:
                seen_peers.add(p_addr)
                b.add("btc_address", p_addr, "sent_funds_to", reverse_edge=True)
        for vout in tx.get("vout", []):
            o_addr = vout.get("scriptpubkey_address")
            if o_addr and o_addr != addr and o_addr not in seen_peers:
                seen_peers.add(o_addr)
                b.add("btc_address", o_addr, "sent_funds_to")
        if len(seen_peers) >= 25:
            break

    return b.build()


@register_transform(
    id="eth_lookup",
    name="Ethereum Address & Tx Lookup (Blockscout)",
    description="Lookup ETH balance and recent transactions via free Blockscout API.",
    category="crypto_threat",
    input_types=["eth_address"],
    output_types=["eth_address", "hash"],
)
def eth_lookup(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("eth_lookup", node)
    addr = node.value
    with httpx.Client(timeout=12.0, headers={"User-Agent": _USER_AGENT}) as client:
        info = client.get(f"https://eth.blockscout.com/api/v2/addresses/{addr}").json()
        txs_data = client.get(f"https://eth.blockscout.com/api/v2/addresses/{addr}/transactions").json()

    bal_wei = int(info.get("coin_balance") or 0)
    b.note(f"ETH Balance: {bal_wei / 1e18:.6f} ETH | Contract: {bool(info.get('is_contract'))}")

    for tx in (txs_data.get("items") or [])[:15]:
        tx_hash = tx.get("hash")
        if tx_hash:
            b.add("hash", tx_hash, "involved_in_tx", tags=["eth_tx"])
        frm = (tx.get("from") or {}).get("hash")
        to = (tx.get("to") or {}).get("hash")
        if frm and frm.lower() != addr.lower():
            b.add("eth_address", frm, "transacted_with", reverse_edge=True)
        if to and to.lower() != addr.lower():
            b.add("eth_address", to, "transacted_with")

    return b.build()


@register_transform(
    id="cve_lookup",
    name="CVE Vulnerability Details (CIRCL)",
    description="Fetch CVE summary, CVSS score, affected products, and references from cve.circl.lu.",
    category="crypto_threat",
    input_types=["cve"],
    output_types=["tech", "url", "organization"],
)
def cve_lookup(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("cve_lookup", node)
    with httpx.Client(timeout=10.0, headers={"User-Agent": _USER_AGENT}) as client:
        resp = client.get(f"https://cve.circl.lu/api/cve/{node.value}")
        resp.raise_for_status()
        data = resp.json()

    if not data:
        return b.build(error=f"No CVE record found for {node.value}")

    # Support both CVE 4.0 and 5.x CIRCL shapes
    cna = ((data.get("containers") or {}).get("cna") or {})
    descs = cna.get("descriptions") or []
    summary = data.get("summary") or (descs[0].get("value") if descs else "")
    cvss = data.get("cvss") or ""
    b.note(f"CVSS: {cvss or 'N/A'} | {summary[:240]}")

    for ref in (data.get("references") or cna.get("references") or [])[:10]:
        url = ref.get("url") if isinstance(ref, dict) else str(ref)
        if url and url.startswith("http"):
            b.add("url", url, "cve_reference")

    for aff in (cna.get("affected") or [])[:10]:
        vendor = aff.get("vendor")
        product = aff.get("product")
        if vendor and vendor.lower() != "n/a":
            b.add("organization", vendor, "affects_vendor")
        if product and product.lower() != "n/a":
            b.add("tech", product, "affects_product")

    return b.build()


@register_transform(
    id="hash_threat_lookup",
    name="Malware Hash Lookup (MalwareBazaar)",
    description="Query abuse.ch MalwareBazaar for a MD5/SHA1/SHA256 hash.",
    category="crypto_threat",
    input_types=["hash"],
    output_types=["tech", "url", "organization"],
)
def hash_threat_lookup(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("hash_threat_lookup", node)
    with httpx.Client(timeout=10.0, headers={"User-Agent": _USER_AGENT}) as client:
        resp = client.post("https://mb-api.abuse.ch/api/v1/", data={"query": "get_info", "hash": node.value})
        data = resp.json()

    if data.get("query_status") != "ok":
        b.note(f"MalwareBazaar status: {data.get('query_status', 'not_found')}")
        return b.build()

    for entry in (data.get("data") or [])[:5]:
        sig = entry.get("signature")
        ftype = entry.get("file_type")
        if sig:
            b.add("tech", sig, "malware_family", tags=["malware"])
        if ftype:
            b.add("tech", ftype, "file_type")
        b.note(f"File: {entry.get('file_name')} | Family: {sig} | First seen: {entry.get('first_seen')}")
    return b.build()


@register_transform(
    id="regex_ioc_extract",
    name="Instant IOC Extractor (Offline)",
    description="Extract IPs, emails, .onion URLs, CVEs, hashes, and BTC/ETH addresses from node text/properties.",
    category="crypto_threat",
    input_types=["*"],
    output_types=["onion_url", "email", "ip", "cve", "btc_address", "eth_address", "hash"],
)
def regex_ioc_extract(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("regex_ioc_extract", node)
    blob = "\n".join(
        [
            node.value,
            node.notes,
            " ".join(f"{k}:{v}" for k, v in node.properties.items()),
        ]
    )
    items = extract_iocs_from_text(blob)
    for etype, val in items:
        b.add(etype, val, "extracted_ioc")
    b.note(f"Extracted {len(items)} IOCs from node metadata.")
    return b.build()
