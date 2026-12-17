"""Website triage: what a page loads and what it is built with."""

from __future__ import annotations

import re
import urllib.request
from html.parser import HTMLParser
from urllib.parse import urljoin, urlparse

MAX_PAGE_BYTES = 2 * 1024 * 1024

TECH_HINTS = [
    ("wp-content", "WordPress"),
    ("__NEXT_DATA__", "Next.js"),
    ("data-reactroot", "React"),
    ("ng-version", "Angular"),
    ("vue", "Vue.js"),
    ("Shopify", "Shopify"),
    ("cdn.shopify.com", "Shopify"),
    ("googletagmanager", "Google Tag Manager"),
    ("gtag(", "Google Analytics"),
]


class _PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.title = ""
        self._in_title = False
        self.scripts: list[str] = []
        self.links: list[str] = []
        self.forms = 0
        self.meta_generator = ""

    def handle_starttag(self, tag, attrs):
        attr = dict(attrs)
        if tag == "title":
            self._in_title = True
        elif tag == "script" and attr.get("src"):
            self.scripts.append(attr["src"])
        elif tag == "a" and attr.get("href"):
            self.links.append(attr["href"])
        elif tag == "form":
            self.forms += 1
        elif tag == "meta" and attr.get("name", "").lower() == "generator":
            self.meta_generator = attr.get("content", "")

    def handle_endtag(self, tag):
        if tag == "title":
            self._in_title = False

    def handle_data(self, data):
        if self._in_title:
            self.title += data.strip()


def analyze_url(url: str, timeout: float = 15.0) -> dict:
    if urlparse(url).scheme not in ("http", "https"):
        raise ValueError("URL must start with http:// or https://")
    request = urllib.request.Request(
        url, headers={"User-Agent": "ReForge/0.1 (static triage)"}
    )
    with urllib.request.urlopen(request, timeout=timeout) as response:
        status = response.status
        final_url = response.geturl()
        headers = {
            key: response.headers.get(key)
            for key in ("Server", "Content-Type", "X-Powered-By")
            if response.headers.get(key)
        }
        body = response.read(MAX_PAGE_BYTES).decode("utf-8", "replace")

    parser = _PageParser()
    parser.feed(body)
    script_urls = [urljoin(final_url, src) for src in parser.scripts]
    tech = sorted({name for marker, name in TECH_HINTS if marker in body})
    if parser.meta_generator:
        tech.append(f"generator: {parser.meta_generator}")

    findings = []
    if tech:
        findings.append({
            "claim": "Page technology hints detected",
            "evidence": ", ".join(tech),
            "confidence": "medium",
        })
    if script_urls:
        findings.append({
            "claim": "Page loads external JavaScript bundles",
            "evidence": f"{len(script_urls)} script(s), first: {script_urls[0]}",
            "confidence": "high",
        })

    return {
        "target": url,
        "final_url": final_url,
        "kind": "Website",
        "status": status,
        "title": parser.title,
        "headers": headers,
        "technology_hints": tech,
        "script_urls": script_urls[:50],
        "link_count": len(parser.links),
        "form_count": parser.forms,
        "findings": findings,
        "limitations": [
            "Only the initial HTML was read; JavaScript was not executed.",
            "Technology hints are markers in markup, not proof of stack.",
        ],
        "next_questions": [
            "Which feature on this page should be traced?",
            "Should the main JS bundle be downloaded and triaged next?",
        ],
    }
