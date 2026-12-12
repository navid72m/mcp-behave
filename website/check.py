"""Check the static site without fetching URLs or launching any MCP servers."""

import json
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit
from xml.etree import ElementTree

ROOT = Path(__file__).resolve().parents[1]
DOCS = ROOT / "docs"
BASE = "https://www.navidmirnouri.com/mcp-behave/"
BLOB = "https://github.com/navid72m/mcp-behave/blob/main/"
LEGACY = set("top main features workflow architecture docs release setup trust "
             "assistant demo demo-preview faq".split())


class Page(HTMLParser):
    def __init__(self, path):
        super().__init__()
        self.ids = set()
        self.links = []
        self.h1 = 0
        self.canonical = None
        self.structured = False
        self.schema = None
        self.feed(path.read_text(encoding="utf-8"))
        self.close()

    def handle_starttag(self, tag, attrs):
        props = dict(attrs)
        if "id" in props:
            assert props["id"] not in self.ids, props["id"]
            self.ids.add(props["id"])
        if tag == "h1":
            self.h1 += 1
        if tag == "img":
            assert "alt" in props
        if tag == "script":
            self.structured = props.get("type") == "application/ld+json"
        if props.get("rel") == "canonical":
            self.canonical = props["href"]
        if tag in {"a", "link", "img", "script"}:
            self.links.append(props.get("href") or props.get("src"))
        if props.get("property") == "og:image":
            self.links.append(props["content"].removeprefix(BASE))

    def handle_endtag(self, tag):
        if tag == "script":
            self.structured = False

    def handle_data(self, data):
        if self.structured:
            self.schema = json.loads(data)


def main():
    pages = {path: Page(path) for path in DOCS.glob("*.html")}
    home = pages[DOCS / "index.html"]
    assert LEGACY <= home.ids, LEGACY - home.ids
    assert home.schema["@type"] == "SoftwareSourceCode"
    sitemap = ElementTree.parse(DOCS / "sitemap.xml")
    locations = {el.text for el in sitemap.iterfind(".//{*}loc")}
    for path, page in pages.items():
        assert page.h1 == 1 and page.canonical in locations, path
        for link in filter(None, page.links):
            if link.startswith(BLOB):
                assert (ROOT / link[len(BLOB):]).is_file(), link
            url = urlsplit(link)
            if url.scheme:
                continue
            target = (DOCS / url.path).resolve() if url.path else path
            if target.is_dir():
                target /= "index.html"
            assert target.is_file(), target
            if url.fragment:
                assert url.fragment in pages[target].ids, link
    print("Static pages, metadata, local assets and legacy anchors passed.")


if __name__ == "__main__":
    main()
