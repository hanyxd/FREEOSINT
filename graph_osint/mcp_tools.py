"""MCP tool registrations for Robin Graph OSINT."""

from __future__ import annotations

import json
from typing import Optional

import anyio
from mcp.server.fastmcp import FastMCP

import graph_osint.transforms  # noqa: F401
from graph_osint import GraphEngine, detect_entity_type, get_registry


def register_graph_mcp_tools(mcp: FastMCP, engine: Optional[GraphEngine] = None) -> None:
    """Register Maltego-style Graph OSINT tools on an existing FastMCP server."""
    graph_engine = engine or GraphEngine()
    registry = get_registry()

    @mcp.tool(title="List OSINT graph cases")
    async def robin_graph_list_cases() -> str:
        """List saved Graph OSINT investigation cases."""
        cases = await anyio.to_thread.run_sync(graph_engine.list_cases)
        return json.dumps({"cases": cases}, indent=2)

    @mcp.tool(title="Create OSINT graph case")
    async def robin_graph_create_case(name: str, description: str = "") -> str:
        """Create a new Graph OSINT case and return its case_id."""
        case = await anyio.to_thread.run_sync(graph_engine.create_case, name, description)
        return json.dumps({"case_id": case.case_id, "name": case.name}, indent=2)

    @mcp.tool(title="Add entity to OSINT graph")
    async def robin_graph_add_entity(case_id: str, value: str, entity_type: str = "auto") -> str:
        """Add an entity node (auto-detecting domain, IP, email, BTC/ETH, CVE, .onion, etc.) to a graph case."""
        def _add():
            case = graph_engine.load_case(case_id)
            etype = detect_entity_type(value) if not entity_type or entity_type == "auto" else entity_type
            node, created = graph_engine.add_node(case, etype, value)
            graph_engine.save_case(case)
            return {"node": node.model_dump(), "created": created}

        return json.dumps(await anyio.to_thread.run_sync(_add), indent=2)

    @mcp.tool(title="List free OSINT transforms")
    async def robin_graph_list_transforms(entity_type: str = "") -> str:
        """List available free OSINT transforms, optionally filtered by entity_type."""
        items = registry.list_for_type(entity_type) if entity_type else registry.list_all()
        return json.dumps(
            {
                "transforms": [
                    {
                        "id": t.id,
                        "name": t.name,
                        "category": t.category,
                        "input_types": t.input_types,
                        "requires_tor": t.requires_tor,
                        "requires_llm": t.requires_llm,
                    }
                    for t in items
                ]
            },
            indent=2,
        )

    @mcp.tool(title="Run OSINT transform on graph node")
    async def robin_graph_run_transform(case_id: str, node_id: str, transform_id: str = "__all_safe__") -> str:
        """Run a specific transform (or '__all_safe__' for all free non-Tor/non-LLM transforms) on a node."""
        def _run():
            case = graph_engine.load_case(case_id)
            node = case.nodes.get(node_id)
            if node is None:
                return {"error": f"Node '{node_id}' not found in case '{case_id}'"}
            results = []
            if transform_id == "__all_safe__":
                targets = [
                    t for t in registry.list_for_type(node.type)
                    if not t.requires_tor and not t.requires_llm and t.id != "regex_ioc_extract"
                ]
            else:
                meta = registry.get_meta(transform_id)
                targets = [meta] if meta else []
            if not targets:
                return {"error": f"No matching transform for '{transform_id}'"}
            for t in targets:
                res = registry.run(t.id, node, case, {})
                merged = graph_engine.merge_transform_result(case, res)
                results.append({"transform_id": t.id, "merged": merged, "error": res.error, "messages": res.messages})
            graph_engine.save_case(case)
            return {"results": results, "stats": graph_engine.graph_stats(case)}

        return json.dumps(await anyio.to_thread.run_sync(_run), indent=2)

    @mcp.tool(title="Export OSINT graph report")
    async def robin_graph_export(case_id: str, fmt: str = "markdown") -> str:
        """Export a Graph OSINT case as 'markdown', 'graphml', or 'json'."""
        def _export():
            case = graph_engine.load_case(case_id)
            if fmt == "graphml":
                return graph_engine.export_graphml(case)
            if fmt == "json":
                return case.model_dump_json(indent=2)
            return graph_engine.export_markdown(case)

        return await anyio.to_thread.run_sync(_export)
