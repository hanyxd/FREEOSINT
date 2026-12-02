"""AI-powered OSINT transforms using Robin's multi-provider LLM backend (Ollama, OpenAI, Gemini, etc.)."""

from __future__ import annotations

import json
import re
from typing import Any, Dict, List

from langchain_core.messages import HumanMessage, SystemMessage

from graph_osint.models import ENTITY_TYPES, EntityNode, GraphCase, TransformResult
from graph_osint.registry import register_transform
from graph_osint.transforms.helpers import ResultBuilder
from llm import get_llm
from llm_utils import default_model, get_model_choices, response_text


def _resolve_llm(options: dict):
    choices = get_model_choices()
    model_name = options.get("model") or (default_model(choices) if choices else None)
    if not model_name:
        raise ValueError("No LLM model configured. Set an API key in .env or start Ollama.")
    return get_llm(model_name), model_name


def _parse_json_block(text: str) -> Any:
    text = text.strip()
    m = re.search(r"```(?:json)?\s*([\s\S]*?)```", text)
    if m:
        text = m.group(1).strip()
    return json.loads(text)


@register_transform(
    id="ai_extract_entities",
    name="AI Entity & Relationship Extractor",
    description="Use an LLM to extract entities (people, orgs, domains, IOCs, crypto) and relationships from node context.",
    category="ai",
    input_types=["*"],
    output_types=list(ENTITY_TYPES.keys()),
    requires_llm=True,
)
def ai_extract_entities(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("ai_extract_entities", node)
    llm, model_name = _resolve_llm(options)

    context_parts = [
        f"Source Entity: [{node.type}] {node.value}",
        f"Label: {node.label}",
        f"Notes: {node.notes}" if node.notes else "",
        f"Properties: {json.dumps(node.properties)[:3000]}" if node.properties else "",
    ]
    if case is not None:
        neighbors = [
            f"- {e.label}: {e.source} -> {e.target}"
            for e in list(case.edges.values())[:30]
            if e.source == node.id or e.target == node.id
        ]
        if neighbors:
            context_parts.append("Connected edges:\n" + "\n".join(neighbors))

    valid_types = ", ".join(sorted(ENTITY_TYPES.keys()))
    sys_msg = SystemMessage(
        content=(
            "You are an OSINT link-analysis AI. Given an entity and its context, extract concrete "
            "new entities and relationships. Return ONLY valid JSON with key 'entities' as a list of objects: "
            '{"type": "<one of: ' + valid_types + '>", "value": "<exact value>", "edge_label": "<snake_case_relation>"}. '
            "Do not invent fake IPs or emails; only extract or infer high-confidence pivots."
        )
    )
    hum_msg = HumanMessage(content="\n".join(p for p in context_parts if p))
    raw = response_text(llm.invoke([sys_msg, hum_msg]))

    data = _parse_json_block(raw)
    items: List[Dict[str, Any]] = data.get("entities", []) if isinstance(data, dict) else []
    added = 0
    for item in items[:30]:
        etype = str(item.get("type", "")).strip()
        val = str(item.get("value", "")).strip()
        rel = str(item.get("edge_label", "ai_related")).strip() or "ai_related"
        if etype in ENTITY_TYPES and val:
            if b.add(etype, val, rel, confidence=0.8):
                added += 1

    b.note(f"AI ({model_name}) extracted {added} entities.")
    return b.build()


@register_transform(
    id="ai_suggest_pivots",
    name="AI Suggest Next Pivots",
    description="Ask the AI analyst to suggest high-value OSINT follow-up queries and pivots from this entity.",
    category="ai",
    input_types=["*"],
    output_types=["query", "domain", "username"],
    requires_llm=True,
)
def ai_suggest_pivots(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("ai_suggest_pivots", node)
    llm, model_name = _resolve_llm(options)

    neighbor_summary = ""
    if case is not None:
        rels = [
            f"{e.source} -[{e.label}]-> {e.target}"
            for e in case.edges.values()
            if e.source == node.id or e.target == node.id
        ][:25]
        if rels:
            neighbor_summary = "\nKnown connections:\n" + "\n".join(rels)

    sys_msg = SystemMessage(
        content=(
            "You are a senior OSINT & threat-intel analyst. Suggest 3 to 5 concrete investigative pivots "
            "for the target entity. Return ONLY JSON: "
            '{"pivots": [{"type": "query|domain|username", "value": "...", "reason": "..."}]}'
        )
    )
    hum_msg = HumanMessage(
        content=f"Target: [{node.type}] {node.value}\nProperties: {json.dumps(node.properties)[:1500]}{neighbor_summary}"
    )
    raw = response_text(llm.invoke([sys_msg, hum_msg]))
    data = _parse_json_block(raw)
    pivots = data.get("pivots", []) if isinstance(data, dict) else []
    for p in pivots[:6]:
        ptype = p.get("type", "query")
        if ptype not in ("query", "domain", "username"):
            ptype = "query"
        val = str(p.get("value", "")).strip()
        if val:
            b.add(ptype, val, "ai_suggested_pivot", properties={"reason": p.get("reason", "")}, confidence=0.75)

    b.note(f"AI ({model_name}) suggested {len(pivots)} pivots.")
    return b.build()
