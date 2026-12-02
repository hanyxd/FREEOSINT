"""Free Identity & Social OSINT transforms (Email, GitHub, Usernames, OpenPGP)."""

from __future__ import annotations

import hashlib

import dns.resolver
import httpx

from graph_osint.models import EntityNode, GraphCase, TransformResult
from graph_osint.registry import register_transform
from graph_osint.transforms.helpers import ResultBuilder

_USER_AGENT = "Robin-OSINT-Graph/1.0"


@register_transform(
    id="email_domain_split",
    name="Email -> Domain, MX & Gravatar",
    description="Extract domain from email, check Gravatar profile existence, and resolve mail servers.",
    category="identity",
    input_types=["email"],
    output_types=["domain", "username", "url"],
)
def email_domain_split(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("email_domain_split", node)
    local, _, domain = node.value.partition("@")
    if domain:
        b.add("domain", domain, "email_domain")
        try:
            mx_ans = dns.resolver.resolve(domain, "MX", lifetime=4.0)
            for ans in mx_ans:
                b.add("domain", str(ans.exchange).rstrip("."), "uses_mail_server")
        except Exception:
            pass
    if local:
        b.add("username", local, "local_part")

    md5_hex = hashlib.md5(node.value.strip().lower().encode("utf-8")).hexdigest()
    grav_url = f"https://www.gravatar.com/{md5_hex}.json"
    try:
        with httpx.Client(timeout=6.0, headers={"User-Agent": _USER_AGENT}) as client:
            resp = client.get(grav_url)
            if resp.status_code == 200:
                entry = (resp.json().get("entry") or [{}])[0]
                disp = entry.get("displayName") or entry.get("preferredUsername")
                if disp:
                    b.add("person", disp, "gravatar_profile")
                b.add("url", f"https://www.gravatar.com/{md5_hex}", "has_gravatar")
                b.note(f"Gravatar profile found for {node.value}")
    except Exception:
        pass

    return b.build()


@register_transform(
    id="github_user_osint",
    name="GitHub User & Public Events OSINT",
    description="Fetch GitHub profile, company, blog/URL, orgs, and emails leaked in public push events.",
    category="identity",
    input_types=["username"],
    output_types=["person", "organization", "url", "email", "location"],
)
def github_user_osint(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("github_user_osint", node)
    uname = node.value.lstrip("@")
    with httpx.Client(timeout=10.0, headers={"User-Agent": _USER_AGENT}) as client:
        user_resp = client.get(f"https://api.github.com/users/{uname}")
        if user_resp.status_code == 404:
            b.note(f"GitHub user '{uname}' not found.")
            return b.build()
        user_resp.raise_for_status()
        u = user_resp.json()

        if u.get("name"):
            b.add("person", u["name"], "github_name")
        if u.get("company"):
            b.add("organization", u["company"].lstrip("@"), "works_at")
        if u.get("location"):
            b.add("location", u["location"], "located_in")
        if u.get("blog"):
            blog = u["blog"] if u["blog"].startswith("http") else f"https://{u['blog']}"
            b.add("url", blog, "has_website")
        if u.get("email"):
            b.add("email", u["email"], "public_email")
        b.add("url", u["html_url"], "has_profile")

        # Check public events for commit author emails
        ev_resp = client.get(f"https://api.github.com/users/{uname}/events/public?per_page=15")
        if ev_resp.status_code == 200:
            for ev in ev_resp.json():
                if ev.get("type") == "PushEvent":
                    for c in (ev.get("payload") or {}).get("commits") or []:
                        email = ((c.get("author") or {}).get("email") or "").strip()
                        if email and "noreply.github.com" not in email:
                            b.add("email", email, "commit_author_email")

        orgs_resp = client.get(f"https://api.github.com/users/{uname}/orgs")
        if orgs_resp.status_code == 200:
            for org in orgs_resp.json()[:10]:
                if org.get("login"):
                    b.add("organization", org["login"], "member_of_org")

    b.note(f"GitHub: {u.get('public_repos', 0)} repos | {u.get('followers', 0)} followers")
    return b.build()


@register_transform(
    id="username_osint",
    name="Username Cross-Platform Check",
    description="Check username presence across GitHub, GitLab, Reddit, HackerNews, and Keybase.",
    category="identity",
    input_types=["username"],
    output_types=["url"],
)
def username_osint(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("username_osint", node)
    uname = node.value.lstrip("@")
    targets = [
        ("GitHub", f"https://api.github.com/users/{uname}", f"https://github.com/{uname}"),
        ("GitLab", f"https://gitlab.com/api/v4/users?username={uname}", f"https://gitlab.com/{uname}"),
        ("HackerNews", f"https://hacker-news.firebaseio.com/v0/user/{uname}.json", f"https://news.ycombinator.com/user?id={uname}"),
        ("Keybase", f"https://keybase.io/_/api/1.0/user/lookup.json?usernames={uname}", f"https://keybase.io/{uname}"),
    ]
    found = 0
    with httpx.Client(timeout=7.0, headers={"User-Agent": _USER_AGENT}) as client:
        for platform, api_url, profile_url in targets:
            try:
                r = client.get(api_url)
                if r.status_code != 200:
                    continue
                data = r.json()
                exists = False
                if platform == "GitHub":
                    exists = bool(data.get("login"))
                elif platform == "GitLab":
                    exists = isinstance(data, list) and len(data) > 0
                elif platform == "HackerNews":
                    exists = isinstance(data, dict) and bool(data.get("id"))
                elif platform == "Keybase":
                    exists = bool((data.get("them") or [None])[0])
                if exists:
                    found += 1
                    b.add("url", profile_url, f"profile_on_{platform.lower()}", properties={"platform": platform})
            except Exception:
                continue

    b.note(f"Found {found}/{len(targets)} matching public profiles for '{uname}'.")
    return b.build()


@register_transform(
    id="pgp_key_lookup",
    name="OpenPGP Keyserver Lookup",
    description="Search keys.openpgp.org for PGP public keys associated with an email.",
    category="identity",
    input_types=["email"],
    output_types=["pgp_key", "url"],
)
def pgp_key_lookup(node: EntityNode, case: GraphCase | None, options: dict) -> TransformResult:
    b = ResultBuilder("pgp_key_lookup", node)
    with httpx.Client(timeout=8.0, headers={"User-Agent": _USER_AGENT}) as client:
        resp = client.get(f"https://keys.openpgp.org/vks/v1/by-email/{node.value}")
        if resp.status_code == 200 and "BEGIN PGP PUBLIC KEY BLOCK" in resp.text:
            fp = hashlib.sha256(resp.text.encode("utf-8")).hexdigest()[:16].upper()
            b.add("pgp_key", f"PGP:{fp}", "has_pgp_key")
            b.add("url", f"https://keys.openpgp.org/search?q={node.value}", "pgp_keyserver_url")
            b.note("Verified OpenPGP key found on keys.openpgp.org.")
        else:
            b.note("No verified key found on keys.openpgp.org.")
    return b.build()
