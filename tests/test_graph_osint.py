"""Tests for the Maltego-style Graph OSINT engine, transforms, and FastAPI web_app."""

from pathlib import Path

from fastapi.testclient import TestClient

import graph_osint.transforms  # noqa: F401
from graph_osint import GraphEngine, detect_entity_type, get_registry, make_node_id
from graph_osint.models import EntityNode
from web_app import app


def test_entity_detection_and_normalization():
    assert detect_entity_type("example.com") == "domain"
    assert detect_entity_type("api.sub.example.com") == "subdomain"
    assert detect_entity_type("8.8.8.8") == "ip"
    assert detect_entity_type("10.0.0.0/24") == "cidr"
    assert detect_entity_type("Alice@Example.COM") == "email"
    assert detect_entity_type("cve-2024-3094") == "cve"
    assert detect_entity_type("bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq") == "btc_address"
    assert detect_entity_type("0x742d35Cc6634C0532925a3b844Bc454e4438f44e") == "eth_address"
    assert detect_entity_type("http://duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion") == "onion_url"
    assert detect_entity_type("@satoshi") == "username"
    assert make_node_id("Domain", "Example.COM.") == "Domain:Example.COM."
    assert make_node_id("domain", "Example.COM.") == "domain:example.com"


def test_graph_engine_crud_path_and_exports(tmp_path: Path):
    eng = GraphEngine(tmp_path)
    case = eng.create_case("Test Case", "Unit test graph")

    n1, c1 = eng.add_node(case, "domain", "Example.com", properties={"a": 1})
    n1_dup, c1_dup = eng.add_node(case, "domain", "example.com.", properties={"b": 2}, tags=["seed"])
    assert c1 is True
    assert c1_dup is False
    assert n1.id == n1_dup.id
    assert n1_dup.properties == {"a": 1, "b": 2}
    assert "seed" in n1_dup.tags

    n2, _ = eng.add_node(case, "ip", "93.184.216.34")
    n3, _ = eng.add_node(case, "asn", "15133")
    eng.add_edge(case, n1.id, n2.id, "resolves_to")
    eng.add_edge(case, n2.id, n3.id, "announced_by")
    eng.save_case(case)

    reloaded = eng.load_case(case.case_id)
    assert len(reloaded.nodes) == 3
    assert len(reloaded.edges) == 2
    assert eng.find_shortest_path(reloaded, n1.id, n3.id) == [n1.id, n2.id, n3.id]

    graphml = eng.export_graphml(reloaded)
    assert "<graphml" in graphml
    assert "example.com" in graphml

    md = eng.export_markdown(reloaded)
    assert "# FREEOSINT Graph Report: Test Case" in md
    assert "resolves_to" in md


def test_import_robin_investigation(tmp_path: Path):
    eng = GraphEngine(tmp_path)
    case = eng.create_case("Import Test")
    inv = {
        "query": "ransomware leak",
        "filtered": [{"link": "http://aaaaaaaaaaaaaaaa.onion", "title": "Leak Site"}],
        "pivots": ["lockbit mirror"],
    }
    counts = eng.import_robin_investigation(case, inv)
    assert counts["new_nodes"] == 3
    assert counts["new_edges"] == 2


def test_registry_and_offline_regex_transform():
    reg = get_registry()
    all_tx = reg.list_all()
    ids = {t.id for t in all_tx}
    for expected in (
        "dns_resolve",
        "crt_sh_subdomains",
        "robin_darkweb_search",
        "btc_lookup",
        "cve_lookup",
        "github_user_osint",
        "ai_extract_entities",
        "regex_ioc_extract",
    ):
        assert expected in ids

    node = EntityNode(
        type="document",
        value="incident-notes",
        notes="Contact admin@evil.org, IP 8.8.8.8, CVE-2024-3094, wallet bc1qar0srrr7xfkvy5l643lydnw9re59gtzzwf5mdq",
    )
    res = reg.run("regex_ioc_extract", node)
    assert res.error is None
    found_types = {n.type for n in res.nodes}
    assert {"email", "ip", "cve", "btc_address"}.issubset(found_types)


def test_web_app_endpoints(tmp_path: Path, monkeypatch):
    import web_app

    monkeypatch.setattr(web_app, "engine", GraphEngine(tmp_path))
    client = TestClient(app)

    assert client.get("/").status_code == 200
    h = client.get("/api/health").json()
    assert h["status"] == "ok"
    assert h["transform_count"] >= 15

    created = client.post("/api/cases", json={"name": "API Case"}).json()
    cid = created["case"]["case_id"]

    added = client.post(
        f"/api/cases/{cid}/nodes",
        json={"value": "note-1", "type": "document", "properties": {"body": "see CVE-2024-3094 and 1.1.1.1"}},
    ).json()
    nid = added["node"]["id"]

    tx_res = client.post(
        f"/api/cases/{cid}/transform",
        json={"node_id": nid, "transform_id": "regex_ioc_extract"},
    ).json()
    assert tx_res["results"][0]["merged"]["new_nodes"] == 2

    assert client.get(f"/api/cases/{cid}/export?fmt=graphml").status_code == 200
    assert client.get(f"/api/cases/{cid}/export?fmt=markdown").status_code == 200
    assert client.get("/api/mcp-info").json()["command"] == "python3 freeosint_mcp.py"
    assert client.delete(f"/api/cases/{cid}").json()["deleted"] is True


def test_freeosint_mcp_server():
    import freeosint_mcp

    assert freeosint_mcp.mcp.name == "FREEOSINT"


def test_ai_actions_add_and_remove(tmp_path: Path, monkeypatch):
    import web_app

    eng = GraphEngine(tmp_path)
    monkeypatch.setattr(web_app, "engine", eng)
    case = eng.create_case("AI Edit Case")

    applied = web_app._apply_ai_actions(
        case,
        [
            {"op": "add_node", "type": "domain", "value": "example.com"},
            {"op": "add_node", "type": "ip", "value": "93.184.216.34"},
            {"op": "add_edge", "source": "example.com", "target": "93.184.216.34", "label": "resolves_to"},
        ],
    )
    assert len(applied) == 3
    assert "domain:example.com" in case.nodes
    assert "ip:93.184.216.34" in case.nodes
    assert len(case.edges) == 1

    removed = web_app._apply_ai_actions(
        case,
        [
            {"op": "remove_edge", "source": "example.com", "target": "93.184.216.34"},
            {"op": "remove_node", "value": "93.184.216.34"},
        ],
    )
    assert len(removed) == 2
    assert len(case.edges) == 0
    assert "ip:93.184.216.34" not in case.nodes
