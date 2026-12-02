"""Core entity, edge, graph case, and transform data models."""

from __future__ import annotations

import ipaddress
import re
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, Field

# Canonical entity types with display metadata for the graph UI.
ENTITY_TYPES: Dict[str, Dict[str, str]] = {
    "domain": {"label": "Domain", "color": "#3b82f6", "icon": "globe"},
    "subdomain": {"label": "Subdomain", "color": "#60a5fa", "icon": "layers"},
    "ip": {"label": "IP Address", "color": "#10b981", "icon": "server"},
    "cidr": {"label": "CIDR / Netblock", "color": "#059669", "icon": "network"},
    "asn": {"label": "ASN", "color": "#14b8a6", "icon": "cpu"},
    "url": {"label": "URL", "color": "#6366f1", "icon": "link"},
    "onion_url": {"label": "Onion URL", "color": "#a855f7", "icon": "shield"},
    "email": {"label": "Email", "color": "#f59e0b", "icon": "mail"},
    "username": {"label": "Username", "color": "#eab308", "icon": "user"},
    "person": {"label": "Person", "color": "#ec4899", "icon": "user-check"},
    "organization": {"label": "Organization", "color": "#f43f5e", "icon": "building"},
    "btc_address": {"label": "Bitcoin Address", "color": "#f97316", "icon": "bitcoin"},
    "eth_address": {"label": "Ethereum Address", "color": "#8b5cf6", "icon": "hexagon"},
    "hash": {"label": "File / IOC Hash", "color": "#ef4444", "icon": "hash"},
    "cve": {"label": "CVE", "color": "#dc2626", "icon": "alert-triangle"},
    "pgp_key": {"label": "PGP Key", "color": "#84cc16", "icon": "key"},
    "ssl_cert": {"label": "SSL Certificate", "color": "#06b6d4", "icon": "lock"},
    "tech": {"label": "Technology", "color": "#64748b", "icon": "code"},
    "location": {"label": "Location", "color": "#22c55e", "icon": "map-pin"},
    "document": {"label": "Document / Page", "color": "#94a3b8", "icon": "file-text"},
    "query": {"label": "Search Query", "color": "#38bdf8", "icon": "search"},
}

_EMAIL_RE = re.compile(r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$")
_DOMAIN_RE = re.compile(r"^(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,63}$")
_ONION_RE = re.compile(r"^(?:https?://)?[a-z2-7]{16,56}\.onion(?:/.*)?$", re.IGNORECASE)
_CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)
_BTC_RE = re.compile(r"^(?:[13][a-km-zA-HJ-NP-Z1-9]{25,34}|bc1[a-z0-9]{25,59})$")
_ETH_RE = re.compile(r"^0x[a-fA-F0-9]{40}$")
_HASH_RE = re.compile(r"^(?:[a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})$")
_ASN_RE = re.compile(r"^(?:AS)?\d{1,10}$", re.IGNORECASE)


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def normalize_entity_value(entity_type: str, value: str) -> str:
    """Normalize an entity value so equivalent entities deduplicate cleanly."""
    val = (value or "").strip()
    if entity_type in ("domain", "subdomain", "email", "eth_address", "hash", "onion_url"):
        val = val.lower()
    if entity_type == "domain":
        val = val.rstrip(".")
    elif entity_type == "cve":
        val = val.upper()
    elif entity_type == "asn":
        val = val.upper()
        if not val.startswith("AS") and val.isdigit():
            val = f"AS{val}"
    elif entity_type == "url":
        val = val.rstrip("/")
    return val


def make_node_id(entity_type: str, value: str) -> str:
    """Deterministic node ID for an entity."""
    norm = normalize_entity_value(entity_type, value)
    return f"{entity_type}:{norm}"


def detect_entity_type(raw_value: str) -> str:
    """Best-effort entity type detection from raw user input."""
    val = (raw_value or "").strip()
    if not val:
        return "query"

    if _ONION_RE.match(val):
        return "onion_url"
    if val.lower().startswith(("http://", "https://")):
        return "url"
    if _CVE_RE.match(val):
        return "cve"
    if _EMAIL_RE.match(val):
        return "email"
    if _ETH_RE.match(val):
        return "eth_address"
    if _BTC_RE.match(val):
        return "btc_address"
    if _HASH_RE.match(val):
        return "hash"

    # IP or CIDR
    try:
        ipaddress.ip_address(val)
        return "ip"
    except ValueError:
        pass
    try:
        ipaddress.ip_network(val, strict=False)
        if "/" in val:
            return "cidr"
    except ValueError:
        pass

    if _ASN_RE.match(val) and val.upper().startswith("AS"):
        return "asn"

    if _DOMAIN_RE.match(val):
        labels = val.split(".")
        if len(labels) >= 3 and labels[0].lower() not in ("www",):
            return "subdomain"
        return "domain"

    if val.startswith("@") and len(val) > 1 and " " not in val:
        return "username"

    return "query"


class EntityNode(BaseModel):
    """A single node (entity) on the OSINT graph."""

    id: str = ""
    type: str
    value: str
    label: str = ""
    properties: Dict[str, Any] = Field(default_factory=dict)
    tags: List[str] = Field(default_factory=list)
    notes: str = ""
    source_transform: str = "manual"
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)

    def model_post_init(self, __context: Any) -> None:
        self.value = normalize_entity_value(self.type, self.value)
        if not self.id:
            self.id = make_node_id(self.type, self.value)
        if not self.label:
            self.label = self.value


class GraphEdge(BaseModel):
    """A directed relationship between two entities."""

    id: str = ""
    source: str
    target: str
    label: str
    transform: str = "manual"
    confidence: float = 1.0
    properties: Dict[str, Any] = Field(default_factory=dict)
    created_at: str = Field(default_factory=utc_now_iso)

    def model_post_init(self, __context: Any) -> None:
        if not self.id:
            self.id = f"{self.source}--[{self.label}]-->{self.target}"


class GraphCase(BaseModel):
    """A complete saved OSINT investigation graph."""

    case_id: str
    name: str
    description: str = ""
    nodes: Dict[str, EntityNode] = Field(default_factory=dict)
    edges: Dict[str, GraphEdge] = Field(default_factory=dict)
    history: List[Dict[str, Any]] = Field(default_factory=list)
    created_at: str = Field(default_factory=utc_now_iso)
    updated_at: str = Field(default_factory=utc_now_iso)


class TransformMeta(BaseModel):
    """Metadata describing an OSINT transform."""

    id: str
    name: str
    description: str
    category: str  # clearnet, darkweb, crypto_threat, identity, ai
    input_types: List[str]
    output_types: List[str]
    requires_tor: bool = False
    requires_llm: bool = False
    is_free: bool = True


class TransformResult(BaseModel):
    """Output returned by running a transform on a source node."""

    transform_id: str
    source_node_id: str
    nodes: List[EntityNode] = Field(default_factory=list)
    edges: List[GraphEdge] = Field(default_factory=list)
    messages: List[str] = Field(default_factory=list)
    error: Optional[str] = None
    elapsed_ms: float = 0.0
