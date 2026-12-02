"""Shared helpers for building transform results and extracting IOCs."""

from __future__ import annotations

import ipaddress
import re
from typing import Dict, List, Optional, Tuple

from graph_osint.models import EntityNode, GraphEdge, TransformResult, make_node_id

# Shared IOC regexes used across clearnet, darkweb, and crypto_threat transforms.
IOC_PATTERNS = {
    "onion_url": re.compile(r"https?://[a-z2-7]{16,56}\.onion(?:/[^\s\"'<>]*)?", re.IGNORECASE),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "ipv4": re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b"),
    "cve": re.compile(r"\bCVE-\d{4}-\d{4,}\b", re.IGNORECASE),
    "btc_address": re.compile(r"\b(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{25,59})\b"),
    "eth_address": re.compile(r"\b0x[a-fA-F0-9]{40}\b"),
    "sha256": re.compile(r"\b[a-fA-F0-9]{64}\b"),
    "md5": re.compile(r"\b[a-fA-F0-9]{32}\b"),
}


class ResultBuilder:
    """Ergonomic builder for TransformResult with automatic deduplication."""

    def __init__(self, transform_id: str, source_node: EntityNode):
        self.transform_id = transform_id
        self.source_node = source_node
        self._nodes: Dict[str, EntityNode] = {}
        self._edges: Dict[str, GraphEdge] = {}
        self.messages: List[str] = []

    def add(
        self,
        entity_type: str,
        value: str,
        edge_label: str,
        *,
        label: str = "",
        properties: Optional[Dict] = None,
        tags: Optional[List[str]] = None,
        confidence: float = 1.0,
        reverse_edge: bool = False,
    ) -> Optional[EntityNode]:
        val = (value or "").strip()
        if not val:
            return None
        nid = make_node_id(entity_type, val)
        if nid == self.source_node.id:
            return None

        if nid in self._nodes:
            existing = self._nodes[nid]
            if properties:
                existing.properties.update(properties)
            if tags:
                existing.tags = sorted(set(existing.tags) | set(tags))
            node = existing
        else:
            node = EntityNode(
                id=nid,
                type=entity_type,
                value=val,
                label=label or val,
                properties=dict(properties or {}),
                tags=sorted(set(tags or [])),
                source_transform=self.transform_id,
            )
            self._nodes[nid] = node

        src = node.id if reverse_edge else self.source_node.id
        tgt = self.source_node.id if reverse_edge else node.id
        edge = GraphEdge(
            source=src,
            target=tgt,
            label=edge_label,
            transform=self.transform_id,
            confidence=confidence,
        )
        self._edges[edge.id] = edge
        return node

    def note(self, msg: str) -> None:
        self.messages.append(msg)

    def build(self, error: Optional[str] = None) -> TransformResult:
        return TransformResult(
            transform_id=self.transform_id,
            source_node_id=self.source_node.id,
            nodes=list(self._nodes.values()),
            edges=list(self._edges.values()),
            messages=self.messages,
            error=error,
        )


def extract_iocs_from_text(text: str, limit_per_type: int = 25) -> List[Tuple[str, str]]:
    """Extract (entity_type, value) pairs from arbitrary text."""
    if not text:
        return []
    found: List[Tuple[str, str]] = []
    seen = set()

    def _add(etype: str, val: str) -> None:
        key = (etype, val.lower())
        if key not in seen:
            seen.add(key)
            found.append((etype, val))

    for m in IOC_PATTERNS["onion_url"].findall(text)[:limit_per_type]:
        _add("onion_url", m)
    for m in IOC_PATTERNS["email"].findall(text)[:limit_per_type]:
        _add("email", m)
    for m in IOC_PATTERNS["cve"].findall(text)[:limit_per_type]:
        _add("cve", m.upper())
    for m in IOC_PATTERNS["btc_address"].findall(text)[:limit_per_type]:
        _add("btc_address", m)
    for m in IOC_PATTERNS["eth_address"].findall(text)[:limit_per_type]:
        _add("eth_address", m)
    for m in IOC_PATTERNS["sha256"].findall(text)[:limit_per_type]:
        _add("hash", m.lower())
    for m in IOC_PATTERNS["md5"].findall(text)[:limit_per_type]:
        _add("hash", m.lower())
    for m in IOC_PATTERNS["ipv4"].findall(text)[:limit_per_type]:
        try:
            ip_obj = ipaddress.ip_address(m)
            if not ip_obj.is_private and not ip_obj.is_loopback:
                _add("ip", str(ip_obj))
        except ValueError:
            continue

    return found
