"""Graph manipulation, persistence, pathfinding, and export engine."""

from __future__ import annotations

import json
import re
import uuid
import xml.etree.ElementTree as ET
from collections import Counter, deque
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from graph_osint.models import (
    EntityNode,
    GraphCase,
    GraphEdge,
    TransformResult,
    detect_entity_type,
    make_node_id,
    utc_now_iso,
)

DEFAULT_GRAPHS_DIR = Path("investigations") / "graphs"


class GraphEngine:
    """Manages OSINT graph cases on disk and in memory."""

    def __init__(self, storage_dir: Optional[Path | str] = None):
        self.storage_dir = Path(storage_dir) if storage_dir else DEFAULT_GRAPHS_DIR
        self.storage_dir.mkdir(parents=True, exist_ok=True)

    def _case_path(self, case_id: str) -> Path:
        safe_id = re.sub(r"[^a-zA-Z0-9_-]", "", case_id)
        if not safe_id:
            raise ValueError("Invalid case_id")
        return self.storage_dir / f"{safe_id}.json"

    def create_case(self, name: str, description: str = "") -> GraphCase:
        case_id = uuid.uuid4().hex[:12]
        case = GraphCase(case_id=case_id, name=name.strip() or "Untitled Case", description=description)
        self.save_case(case)
        return case

    def save_case(self, case: GraphCase) -> GraphCase:
        case.updated_at = utc_now_iso()
        path = self._case_path(case.case_id)
        path.write_text(case.model_dump_json(indent=2), encoding="utf-8")
        return case

    def load_case(self, case_id: str) -> GraphCase:
        path = self._case_path(case_id)
        if not path.exists():
            raise FileNotFoundError(f"Case '{case_id}' not found")
        return GraphCase.model_validate_json(path.read_text(encoding="utf-8"))

    def delete_case(self, case_id: str) -> bool:
        path = self._case_path(case_id)
        if path.exists():
            path.unlink()
            return True
        return False

    def list_cases(self) -> List[Dict[str, Any]]:
        cases: List[Dict[str, Any]] = []
        for path in sorted(self.storage_dir.glob("*.json"), key=lambda p: p.stat().st_mtime, reverse=True):
            try:
                data = json.loads(path.read_text(encoding="utf-8"))
                cases.append(
                    {
                        "case_id": data.get("case_id", path.stem),
                        "name": data.get("name", path.stem),
                        "description": data.get("description", ""),
                        "node_count": len(data.get("nodes", {})),
                        "edge_count": len(data.get("edges", {})),
                        "created_at": data.get("created_at", ""),
                        "updated_at": data.get("updated_at", ""),
                    }
                )
            except Exception:
                continue
        return cases

    def add_node(
        self,
        case: GraphCase,
        entity_type: Optional[str],
        value: str,
        label: str = "",
        properties: Optional[Dict[str, Any]] = None,
        tags: Optional[List[str]] = None,
        source_transform: str = "manual",
    ) -> Tuple[EntityNode, bool]:
        """Add or merge an entity node. Returns (node, created_new)."""
        resolved_type = entity_type or detect_entity_type(value)
        node_id = make_node_id(resolved_type, value)
        now = utc_now_iso()

        if node_id in case.nodes:
            existing = case.nodes[node_id]
            if properties:
                existing.properties.update(properties)
            if tags:
                existing.tags = sorted(set(existing.tags) | set(tags))
            if label and existing.label == existing.value:
                existing.label = label
            existing.updated_at = now
            return existing, False

        node = EntityNode(
            id=node_id,
            type=resolved_type,
            value=value,
            label=label,
            properties=dict(properties or {}),
            tags=sorted(set(tags or [])),
            source_transform=source_transform,
            created_at=now,
            updated_at=now,
        )
        case.nodes[node.id] = node
        return node, True

    def add_edge(
        self,
        case: GraphCase,
        source_id: str,
        target_id: str,
        label: str,
        transform: str = "manual",
        confidence: float = 1.0,
        properties: Optional[Dict[str, Any]] = None,
    ) -> Tuple[GraphEdge, bool]:
        """Add or update a directed edge. Returns (edge, created_new)."""
        edge = GraphEdge(
            source=source_id,
            target=target_id,
            label=label,
            transform=transform,
            confidence=confidence,
            properties=dict(properties or {}),
        )
        if edge.id in case.edges:
            existing = case.edges[edge.id]
            if properties:
                existing.properties.update(properties)
            existing.confidence = max(existing.confidence, confidence)
            return existing, False
        case.edges[edge.id] = edge
        return edge, True

    def remove_node(self, case: GraphCase, node_id: str) -> bool:
        if node_id not in case.nodes:
            return False
        del case.nodes[node_id]
        to_delete = [eid for eid, e in case.edges.items() if e.source == node_id or e.target == node_id]
        for eid in to_delete:
            del case.edges[eid]
        return True

    def remove_edge(self, case: GraphCase, edge_id: str) -> bool:
        if edge_id not in case.edges:
            return False
        del case.edges[edge_id]
        return True

    def merge_transform_result(self, case: GraphCase, result: TransformResult) -> Dict[str, int]:
        """Merge nodes & edges produced by a transform into the case."""
        new_nodes = 0
        new_edges = 0
        for n in result.nodes:
            _, created = self.add_node(
                case,
                entity_type=n.type,
                value=n.value,
                label=n.label,
                properties=n.properties,
                tags=n.tags,
                source_transform=n.source_transform or result.transform_id,
            )
            if created:
                new_nodes += 1
        for e in result.edges:
            if e.source in case.nodes and e.target in case.nodes:
                _, created = self.add_edge(
                    case,
                    source_id=e.source,
                    target_id=e.target,
                    label=e.label,
                    transform=e.transform or result.transform_id,
                    confidence=e.confidence,
                    properties=e.properties,
                )
                if created:
                    new_edges += 1
        case.history.append(
            {
                "timestamp": utc_now_iso(),
                "transform_id": result.transform_id,
                "source_node_id": result.source_node_id,
                "new_nodes": new_nodes,
                "new_edges": new_edges,
                "elapsed_ms": result.elapsed_ms,
                "error": result.error,
            }
        )
        return {"new_nodes": new_nodes, "new_edges": new_edges}

    def find_shortest_path(self, case: GraphCase, start_id: str, end_id: str) -> List[str]:
        """Find shortest undirected path of node IDs between two entities."""
        if start_id not in case.nodes or end_id not in case.nodes:
            return []
        if start_id == end_id:
            return [start_id]

        adj: Dict[str, List[str]] = {nid: [] for nid in case.nodes}
        for e in case.edges.values():
            if e.source in adj and e.target in adj:
                adj[e.source].append(e.target)
                adj[e.target].append(e.source)

        queue: deque[List[str]] = deque([[start_id]])
        visited = {start_id}
        while queue:
            path = queue.popleft()
            curr = path[-1]
            for nxt in adj.get(curr, []):
                if nxt == end_id:
                    return path + [nxt]
                if nxt not in visited:
                    visited.add(nxt)
                    queue.append(path + [nxt])
        return []

    def graph_stats(self, case: GraphCase) -> Dict[str, Any]:
        """Compute node type breakdown and top hub entities."""
        type_counts = Counter(n.type for n in case.nodes.values())
        degree = Counter()
        for e in case.edges.values():
            degree[e.source] += 1
            degree[e.target] += 1
        top_hubs = [
            {
                "id": nid,
                "label": case.nodes[nid].label,
                "type": case.nodes[nid].type,
                "degree": deg,
            }
            for nid, deg in degree.most_common(10)
            if nid in case.nodes
        ]
        return {
            "total_nodes": len(case.nodes),
            "total_edges": len(case.edges),
            "by_type": dict(type_counts),
            "top_hubs": top_hubs,
        }

    def import_robin_investigation(self, case: GraphCase, inv: Dict[str, Any]) -> Dict[str, int]:
        """Import an existing Robin investigation JSON into the entity graph."""
        query = inv.get("query") or "Robin Investigation"
        seed, created_seed = self.add_node(
            case,
            "query",
            query,
            properties={"summary": inv.get("summary", "")[:1500], "preset": inv.get("preset", "")},
            source_transform="robin_import",
        )
        new_nodes = 1 if created_seed else 0
        new_edges = 0

        for item in inv.get("filtered") or inv.get("results") or []:
            link = item.get("link") or ""
            title = item.get("title") or link
            if not link:
                continue
            etype = "onion_url" if ".onion" in link.lower() else "url"
            n, c_n = self.add_node(
                case,
                etype,
                link,
                label=title[:80],
                properties={"title": title, "source_engine": item.get("source", "")},
                source_transform="robin_import",
            )
            if c_n:
                new_nodes += 1
            _, c_e = self.add_edge(case, seed.id, n.id, "found_result", transform="robin_import")
            if c_e:
                new_edges += 1

        for pivot in inv.get("pivots") or []:
            p_node, c_n = self.add_node(case, "query", pivot, source_transform="robin_import")
            if c_n:
                new_nodes += 1
            _, c_e = self.add_edge(case, seed.id, p_node.id, "suggested_pivot", transform="robin_import")
            if c_e:
                new_edges += 1

        return {"new_nodes": new_nodes, "new_edges": new_edges}

    def export_graphml(self, case: GraphCase) -> str:
        """Export the graph in GraphML XML format."""
        root = ET.Element("graphml", xmlns="http://graphml.graphdrawing.org/xmlns")
        for key_id, attr_name, for_what in [
            ("d_type", "type", "node"),
            ("d_value", "value", "node"),
            ("d_label", "label", "node"),
            ("e_label", "label", "edge"),
            ("e_transform", "transform", "edge"),
        ]:
            ET.SubElement(
                root,
                "key",
                id=key_id,
                **{"for": for_what, "attr.name": attr_name, "attr.type": "string"},
            )
        graph_el = ET.SubElement(root, "graph", id=case.case_id, edgedefault="directed")
        for nid, node in case.nodes.items():
            n_el = ET.SubElement(graph_el, "node", id=nid)
            for k, val in [("d_type", node.type), ("d_value", node.value), ("d_label", node.label)]:
                d = ET.SubElement(n_el, "data", key=k)
                d.text = val
        for eid, edge in case.edges.items():
            e_el = ET.SubElement(graph_el, "edge", id=eid, source=edge.source, target=edge.target)
            for k, val in [("e_label", edge.label), ("e_transform", edge.transform)]:
                d = ET.SubElement(e_el, "data", key=k)
                d.text = val
        return ET.tostring(root, encoding="unicode")

    def export_markdown(self, case: GraphCase) -> str:
        """Export a human-readable Markdown intelligence report."""
        stats = self.graph_stats(case)
        lines = [
            f"# FREEOSINT Graph Report: {case.name}",
            "",
            f"- **Case ID:** `{case.case_id}`",
            f"- **Updated:** {case.updated_at}",
            f"- **Entities:** {stats['total_nodes']} | **Relationships:** {stats['total_edges']}",
            "",
        ]
        if case.description:
            lines += [case.description, ""]

        lines += ["## Entity Breakdown", ""]
        for etype, count in sorted(stats["by_type"].items()):
            lines.append(f"- **{etype}**: {count}")
        lines.append("")

        if stats["top_hubs"]:
            lines += ["## Key Pivot Hubs", ""]
            for hub in stats["top_hubs"]:
                lines.append(f"- `{hub['type']}` **{hub['label']}** ({hub['degree']} connections)")
            lines.append("")

        lines += ["## Entities", ""]
        for node in sorted(case.nodes.values(), key=lambda n: (n.type, n.value)):
            lines.append(f"- **[{node.type}]** `{node.value}` *(via {node.source_transform})*")
        lines.append("")

        lines += ["## Relationships", ""]
        for edge in case.edges.values():
            src = case.nodes.get(edge.source)
            tgt = case.nodes.get(edge.target)
            src_lbl = src.value if src else edge.source
            tgt_lbl = tgt.value if tgt else edge.target
            lines.append(f"- `{src_lbl}` —**[{edge.label}]**→ `{tgt_lbl}` *(via {edge.transform})*")
        lines.append("")
        return "\n".join(lines)
