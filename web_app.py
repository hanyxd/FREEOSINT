"""Robin Graph OSINT Web Server — Free, AI-native Maltego-style workbench."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, List, Optional

import uvicorn
from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse, PlainTextResponse, Response
from fastapi.staticfiles import StaticFiles
from langchain_core.messages import HumanMessage, SystemMessage
from pydantic import BaseModel

import graph_osint.transforms  # noqa: F401  (registers all transform packs)
from graph_osint import ENTITY_TYPES, GraphEngine, detect_entity_type, get_registry
from health import check_tor_proxy
from llm import get_llm
from llm_utils import default_model, get_model_choices, response_text
from store import load_investigations

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(title="FREEOSINT", version="1.0.0")
engine = GraphEngine(BASE_DIR / "investigations" / "graphs")
registry = get_registry()

if STATIC_DIR.exists():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class CreateCaseReq(BaseModel):
    name: str
    description: str = ""


class AddNodeReq(BaseModel):
    type: Optional[str] = None
    value: str
    label: str = ""
    properties: Dict[str, Any] = {}
    tags: List[str] = []


class AddEdgeReq(BaseModel):
    source: str
    target: str
    label: str = "related_to"


class RunTransformReq(BaseModel):
    node_id: str
    transform_id: str
    options: Dict[str, Any] = {}


class AutoInvestigateReq(BaseModel):
    node_id: str
    max_hops: int = 2
    max_transforms: int = 12
    include_tor: bool = False
    model: Optional[str] = None


class AiSummarizeReq(BaseModel):
    model: Optional[str] = None
    question: Optional[str] = None


class ImportRobinReq(BaseModel):
    filename: str


def _case_payload(case) -> Dict[str, Any]:
    return {
        "case": case.model_dump(),
        "stats": engine.graph_stats(case),
    }


@app.get("/favicon.ico")
def favicon():
    return Response(status_code=204)


@app.get("/")
def index():
    index_file = STATIC_DIR / "index.html"
    if not index_file.exists():
        raise HTTPException(status_code=404, detail="UI not found")
    return FileResponse(index_file)


@app.get("/api/health")
def health():
    tor_ok = False
    try:
        tor_status = check_tor_proxy()
        tor_ok = bool(tor_status.get("ok")) if isinstance(tor_status, dict) else bool(tor_status)
    except Exception:
        tor_ok = False
    models = get_model_choices()
    return {
        "status": "ok",
        "tor_available": tor_ok,
        "models": models,
        "default_model": default_model(models) if models else None,
        "transform_count": len(registry.list_all()),
        "entity_types": ENTITY_TYPES,
    }


@app.get("/api/transforms")
def list_transforms(entity_type: Optional[str] = None):
    items = registry.list_for_type(entity_type) if entity_type else registry.list_all()
    return {"transforms": [t.model_dump() for t in items]}


@app.get("/api/mcp-info")
def mcp_info():
    return {
        "command": "python3 freeosint_mcp.py",
        "cwd": str(BASE_DIR),
        "tools": [
            "robin_graph_list_cases",
            "robin_graph_create_case",
            "robin_graph_add_entity",
            "robin_graph_list_transforms",
            "robin_graph_run_transform",
            "robin_graph_export",
        ],
    }


@app.get("/api/cases")
def list_cases():
    return {"cases": engine.list_cases()}


@app.post("/api/cases")
def create_case(req: CreateCaseReq):
    case = engine.create_case(req.name, req.description)
    return _case_payload(case)


@app.get("/api/cases/{case_id}")
def get_case(case_id: str):
    try:
        case = engine.load_case(case_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Case not found")
    return _case_payload(case)


@app.delete("/api/cases/{case_id}")
def delete_case(case_id: str):
    if not engine.delete_case(case_id):
        raise HTTPException(status_code=404, detail="Case not found")
    return {"deleted": True}


@app.post("/api/cases/{case_id}/nodes")
def add_node(case_id: str, req: AddNodeReq):
    try:
        case = engine.load_case(case_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Case not found")

    etype = req.type if req.type and req.type != "auto" else detect_entity_type(req.value)
    node, created = engine.add_node(
        case,
        entity_type=etype,
        value=req.value,
        label=req.label,
        properties=req.properties,
        tags=req.tags,
    )
    engine.save_case(case)
    return {"node": node.model_dump(), "created": created, **_case_payload(case)}


@app.delete("/api/cases/{case_id}/nodes/{node_id:path}")
def remove_node(case_id: str, node_id: str):
    try:
        case = engine.load_case(case_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Case not found")
    if not engine.remove_node(case, node_id):
        raise HTTPException(status_code=404, detail="Node not found")
    engine.save_case(case)
    return _case_payload(case)


@app.post("/api/cases/{case_id}/edges")
def add_edge(case_id: str, req: AddEdgeReq):
    try:
        case = engine.load_case(case_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Case not found")
    if req.source not in case.nodes or req.target not in case.nodes:
        raise HTTPException(status_code=404, detail="Source or target node not found")
    edge, created = engine.add_edge(case, req.source, req.target, req.label)
    engine.save_case(case)
    return {"edge": edge.model_dump(), "created": created, **_case_payload(case)}


@app.delete("/api/cases/{case_id}/edges/{edge_id:path}")
def remove_edge(case_id: str, edge_id: str):
    try:
        case = engine.load_case(case_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Case not found")
    if not engine.remove_edge(case, edge_id):
        raise HTTPException(status_code=404, detail="Edge not found")
    engine.save_case(case)
    return _case_payload(case)


@app.post("/api/cases/{case_id}/transform")
def run_transform(case_id: str, req: RunTransformReq):
    try:
        case = engine.load_case(case_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Case not found")

    node = case.nodes.get(req.node_id)
    if node is None:
        raise HTTPException(status_code=404, detail=f"Node '{req.node_id}' not found")

    results = []
    if req.transform_id == "__all_safe__":
        applicable = [
            t
            for t in registry.list_for_type(node.type)
            if not t.requires_tor and not t.requires_llm and t.id != "regex_ioc_extract"
        ]
        for t in applicable:
            res = registry.run(t.id, node, case, req.options)
            merged = engine.merge_transform_result(case, res)
            results.append({"transform_id": t.id, "merged": merged, "error": res.error, "messages": res.messages})
    else:
        res = registry.run(req.transform_id, node, case, req.options)
        merged = engine.merge_transform_result(case, res)
        results.append({"transform_id": req.transform_id, "merged": merged, "error": res.error, "messages": res.messages})

    engine.save_case(case)
    return {"results": results, **_case_payload(case)}


@app.post("/api/cases/{case_id}/auto-investigate")
def auto_investigate(case_id: str, req: AutoInvestigateReq):
    """Autonomous multi-hop free OSINT pivot runner."""
    try:
        case = engine.load_case(case_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Case not found")

    if req.node_id not in case.nodes:
        raise HTTPException(status_code=404, detail="Seed node not found")

    max_hops = min(max(req.max_hops, 1), 3)
    max_transforms = min(max(req.max_transforms, 1), 30)
    executed = []
    frontier = [req.node_id]
    visited_runs = set()

    for _hop in range(max_hops):
        next_frontier: List[str] = []
        for nid in frontier:
            if len(executed) >= max_transforms:
                break
            node = case.nodes.get(nid)
            if not node:
                continue
            candidates = [
                t
                for t in registry.list_for_type(node.type)
                if not t.requires_llm
                and (req.include_tor or not t.requires_tor)
                and t.id not in ("regex_ioc_extract", "wayback_urls")
            ]
            for t in candidates:
                if len(executed) >= max_transforms:
                    break
                run_key = (nid, t.id)
                if run_key in visited_runs:
                    continue
                visited_runs.add(run_key)
                res = registry.run(t.id, node, case, {"limit": 15})
                merged = engine.merge_transform_result(case, res)
                executed.append(
                    {
                        "node_id": nid,
                        "transform_id": t.id,
                        "new_nodes": merged["new_nodes"],
                        "new_edges": merged["new_edges"],
                        "error": res.error,
                    }
                )
                for n in res.nodes:
                    if n.id not in next_frontier:
                        next_frontier.append(n.id)
        frontier = next_frontier[:10]
        if not frontier or len(executed) >= max_transforms:
            break

    engine.save_case(case)
    return {"executed": executed, **_case_payload(case)}


def _resolve_node_id(case, ref: str) -> Optional[str]:
    if ref in case.nodes:
        return ref
    ref_low = (ref or "").strip().lower()
    for nid, n in case.nodes.items():
        if n.value.lower() == ref_low or n.label.lower() == ref_low:
            return nid
    return None


def _parse_ai_json(raw: str) -> Dict[str, Any]:
    text = raw.strip()
    m = re.search(r"```(?:json)?\s*([\s\S]*?)```", text)
    if m:
        text = m.group(1).strip()
    try:
        data = json.loads(text)
        if isinstance(data, dict) and ("reply" in data or "actions" in data):
            return data
    except Exception:
        pass
    return {"reply": raw, "actions": []}


def _apply_ai_actions(case, actions: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    applied: List[Dict[str, Any]] = []
    for act in actions or []:
        if not isinstance(act, dict):
            continue
        op = str(act.get("op", "")).strip().lower()
        if op == "add_node":
            val = str(act.get("value", "")).strip()
            if not val:
                continue
            raw_type = str(act.get("type", "")).strip()
            etype = raw_type if raw_type in ENTITY_TYPES else detect_entity_type(val)
            node, created = engine.add_node(
                case,
                entity_type=etype,
                value=val,
                label=str(act.get("label", "")).strip(),
                source_transform="ai_copilot",
            )
            applied.append({"op": "add_node", "node_id": node.id, "created": created})
        elif op == "remove_node":
            target = _resolve_node_id(case, str(act.get("node_id") or act.get("value") or ""))
            if target and engine.remove_node(case, target):
                applied.append({"op": "remove_node", "node_id": target})
        elif op == "add_edge":
            src = _resolve_node_id(case, str(act.get("source", "")))
            tgt = _resolve_node_id(case, str(act.get("target", "")))
            lbl = str(act.get("label", "related_to")).strip() or "related_to"
            if src and tgt:
                edge, created = engine.add_edge(case, src, tgt, lbl, transform="ai_copilot")
                applied.append({"op": "add_edge", "edge_id": edge.id, "created": created})
        elif op == "remove_edge":
            eid = str(act.get("edge_id", "")).strip()
            if eid and engine.remove_edge(case, eid):
                applied.append({"op": "remove_edge", "edge_id": eid})
            else:
                src = _resolve_node_id(case, str(act.get("source", "")))
                tgt = _resolve_node_id(case, str(act.get("target", "")))
                if src and tgt:
                    matches = [k for k, e in case.edges.items() if e.source == src and e.target == tgt]
                    for k in matches:
                        engine.remove_edge(case, k)
                        applied.append({"op": "remove_edge", "edge_id": k})
        elif op == "run_transform":
            nid = _resolve_node_id(case, str(act.get("node_id") or act.get("value") or ""))
            tid = str(act.get("transform_id", "")).strip()
            if nid and tid and nid in case.nodes:
                res = registry.run(tid, case.nodes[nid], case, {})
                merged = engine.merge_transform_result(case, res)
                applied.append({"op": "run_transform", "node_id": nid, "transform_id": tid, "merged": merged, "error": res.error})
    return applied


@app.post("/api/cases/{case_id}/ai-summarize")
def ai_summarize(case_id: str, req: AiSummarizeReq):
    try:
        case = engine.load_case(case_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Case not found")

    choices = get_model_choices()
    model_name = req.model or (default_model(choices) if choices else None)
    if not model_name:
        raise HTTPException(status_code=400, detail="No LLM model configured. Add an API key in .env or run Ollama.")

    try:
        llm = get_llm(model_name)
        node_catalog = [
            {"id": n.id, "type": n.type, "value": n.value}
            for n in list(case.nodes.values())[:80]
        ]
        edge_catalog = [
            {"id": e.id, "source": e.source, "target": e.target, "label": e.label}
            for e in list(case.edges.values())[:100]
        ]
        transform_ids = [t.id for t in registry.list_all()]
        prompt = req.question.strip() if req.question else (
            "Provide a concise, actionable intelligence summary of this OSINT graph: "
            "key infrastructure, identities, risk indicators, and recommended next investigative pivots."
        )
        sys_prompt = (
            "You are FREEOSINT's AI Graph Copilot. You can BOTH analyze the graph AND modify it when asked "
            "(add/remove nodes, add/remove edges, or run transforms).\n"
            "Return ONLY valid JSON: {\"reply\": \"<concise response>\", \"actions\": [ ... ]}.\n"
            "Supported actions:\n"
            "- {\"op\": \"add_node\", \"type\": \"<entity_type>\", \"value\": \"<val>\", \"label\": \"<optional>\"}\n"
            "- {\"op\": \"remove_node\", \"node_id\": \"<exact node id or value>\"}\n"
            "- {\"op\": \"add_edge\", \"source\": \"<node id or value>\", \"target\": \"<node id or value>\", \"label\": \"<relation>\"}\n"
            "- {\"op\": \"remove_edge\", \"edge_id\": \"<edge id>\"}\n"
            "- {\"op\": \"run_transform\", \"node_id\": \"<node id or value>\", \"transform_id\": \"<transform id>\"}\n"
            f"Valid entity types: {', '.join(sorted(ENTITY_TYPES.keys()))}\n"
            f"Available transforms: {', '.join(transform_ids)}\n"
            "If the user only asks a question/summary and does not ask to edit the graph, return \"actions\": []."
        )
        raw = response_text(
            llm.invoke(
                [
                    SystemMessage(content=sys_prompt),
                    HumanMessage(
                        content=(
                            f"User request: {prompt}\n\n"
                            f"Current nodes ({len(case.nodes)}): {json.dumps(node_catalog)}\n"
                            f"Current edges ({len(case.edges)}): {json.dumps(edge_catalog)}"
                        )
                    ),
                ]
            )
        )
        parsed = _parse_ai_json(raw)
        actions = parsed.get("actions") or []
        applied = _apply_ai_actions(case, actions) if isinstance(actions, list) else []
        if applied:
            engine.save_case(case)
        return {
            "model": model_name,
            "answer": parsed.get("reply") or raw,
            "applied": applied,
            **_case_payload(case),
        }
    except Exception as exc:
        msg = str(exc)
        if "401" in msg or "Invalid API key" in msg or "authentication_error" in msg.lower():
            raise HTTPException(
                status_code=401,
                detail=(
                    f"Authentication failed for model '{model_name}': Invalid API key. "
                    "Check your .env API key (e.g. FREELLMAPI_API_KEY / CUSTOM_API_KEY) or start local Ollama."
                ),
            )
        raise HTTPException(status_code=502, detail=f"LLM error for '{model_name}': {msg}")


@app.get("/api/cases/{case_id}/path")
def shortest_path(case_id: str, start: str = Query(...), end: str = Query(...)):
    try:
        case = engine.load_case(case_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Case not found")
    path = engine.find_shortest_path(case, start, end)
    return {"path": path}


@app.get("/api/cases/{case_id}/export")
def export_case(case_id: str, fmt: str = Query("markdown")):
    try:
        case = engine.load_case(case_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Case not found")

    if fmt == "graphml":
        return Response(
            content=engine.export_graphml(case),
            media_type="application/xml",
            headers={"Content-Disposition": f'attachment; filename="{case.case_id}.graphml"'},
        )
    if fmt == "json":
        return Response(
            content=case.model_dump_json(indent=2),
            media_type="application/json",
            headers={"Content-Disposition": f'attachment; filename="{case.case_id}.json"'},
        )
    return PlainTextResponse(
        content=engine.export_markdown(case),
        headers={"Content-Disposition": f'attachment; filename="{case.case_id}.md"'},
    )


@app.get("/api/robin-investigations")
def list_robin_investigations():
    invs = load_investigations()
    return {
        "investigations": [
            {
                "filename": i.get("_filename"),
                "query": i.get("query", ""),
                "timestamp": i.get("timestamp", ""),
                "results_count": len(i.get("filtered") or i.get("results") or []),
            }
            for i in invs
        ]
    }


@app.post("/api/cases/{case_id}/import-robin")
def import_robin(case_id: str, req: ImportRobinReq):
    try:
        case = engine.load_case(case_id)
    except FileNotFoundError:
        raise HTTPException(status_code=404, detail="Case not found")

    invs = {i.get("_filename"): i for i in load_investigations()}
    inv = invs.get(req.filename)
    if inv is None:
        raise HTTPException(status_code=404, detail="Robin investigation not found")

    counts = engine.import_robin_investigation(case, inv)
    engine.save_case(case)
    return {"imported": counts, **_case_payload(case)}


if __name__ == "__main__":
    uvicorn.run("web_app:app", host="0.0.0.0", port=8502, reload=False)
