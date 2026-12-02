"""HTML smoke test: self-contained, valid embedded JSON, no external URLs, no en/em dashes."""
import html.parser
import json
import re

import pytest

import sfscan
from helpers import NOW


class _Collector(html.parser.HTMLParser):
    def __init__(self):
        super().__init__()
        self.tags = []
        self.data_blob = None
        self._in_data = False

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        self.tags.append((tag, a))
        self._in_data = tag == "script" and a.get("id") == "sfdata"

    def handle_endtag(self, tag):
        self._in_data = False

    def handle_data(self, data):
        if self._in_data:
            self.data_blob = (self.data_blob or "") + data


@pytest.fixture(scope="module", params=["en", "fr"])
def page(request, contoso):
    lang = request.param
    model = sfscan.build_model(contoso, lang=lang, now=NOW)
    return lang, model, sfscan.render_html(model, lang)


def test_renders_and_embeds_valid_json(page):
    lang, model, text = page
    assert text.startswith("<!DOCTYPE html>")
    assert "__SFDATA__" not in text
    p = _Collector()
    p.feed(text)
    data = json.loads(p.data_blob)
    assert data["score"] == model["score"] == 55
    assert data["meta"]["lang"] == lang
    assert len(data["findings"]) == 418
    assert "_all" not in data


def test_no_external_resources(page):
    _lang, _model, text = page
    urls = re.findall(r"(?:https?:)?//[A-Za-z0-9.-]+\.[A-Za-z]{2,}[^\s\"'<>)]*", text)
    assert urls, "expected Learn links"
    assert all(u.startswith("https://learn.microsoft.com/") for u in urls), \
        sorted({u for u in urls if not u.startswith("https://learn.microsoft.com/")})[:5]
    p = _Collector()
    p.feed(text)
    for tag, attrs in p.tags:
        assert not (tag in ("script", "img", "iframe", "link", "source") and (attrs.get("src") or attrs.get("href"))), tag
    assert "default-src 'none'" in text and "connect-src 'none'" in text
    assert not re.search(r"\b(fetch|XMLHttpRequest|WebSocket|sendBeacon)\s*\(", text)


def test_no_en_or_em_dashes(page):
    _lang, _model, text = page
    assert "\u2013" not in text and "\u2014" not in text


def test_script_breakout_is_escaped(contoso):
    model = sfscan.build_model(contoso, now=NOW)
    model["findings"][0]["detail_en"] = "</script><script>alert(1)</script>"
    text = sfscan.render_html(model)
    assert text.count("</script>") == text.count("<script")


def test_print_and_theme_css_present(page):
    _lang, _model, text = page
    assert "@media print" in text
    assert "[data-theme=dark]" in text
    for el in ("tiles", "fixes", "explorerbody", "subsec", "nasec", "footer", "fcsv"):
        assert f'id="{el}"' in text, el
