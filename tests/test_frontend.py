"""Frontend checks (no browser needed): pages are served with security headers, markup is
CSP-compatible and accessible, and the JavaScript never turns data into HTML."""
from __future__ import annotations

import re
from html.parser import HTMLParser
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

FRONTEND = Path(__file__).resolve().parents[1] / "frontend"
PAGES = ["index.html", "upload.html", "dashboard.html", "scan.html", "admin.html"]
APP_PAGES = [p for p in PAGES if p != "index.html"]
JS_FILES = sorted(p.name for p in (FRONTEND / "js").glob("*.js"))


class PageParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.tags: list[tuple[str, dict[str, str | None]]] = []
        self.inline_script = False
        self._in_script = False

    def handle_starttag(self, tag, attrs):
        attributes = dict(attrs)
        self.tags.append((tag, attributes))
        self._in_script = tag == "script"

    def handle_endtag(self, tag):
        if tag == "script":
            self._in_script = False

    def handle_data(self, data):
        if self._in_script and data.strip():
            self.inline_script = True


def parse(page: str) -> PageParser:
    parser = PageParser()
    parser.feed((FRONTEND / page).read_text(encoding="utf-8"))
    return parser


def strip_js(source: str) -> str:
    """Remove comments and string/template literals so checks only see real code."""
    out: list[str] = []
    i, n = 0, len(source)
    while i < n:
        ch = source[i]
        if source.startswith("//", i):
            while i < n and source[i] != "\n":
                i += 1
        elif source.startswith("/*", i):
            end = source.find("*/", i + 2)
            i = n if end == -1 else end + 2
        elif ch in "\"'`":
            i += 1
            while i < n and source[i] != ch:
                i += 2 if source[i] == "\\" else 1
            i += 1
            out.append('""')
        else:
            out.append(ch)
            i += 1
    return "".join(out)


# --- serving --------------------------------------------------------------------------


@pytest.mark.parametrize("page", PAGES)
def test_pages_served_with_security_headers(client: TestClient, page: str) -> None:
    response = client.get(f"/{page}")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/html")
    assert "default-src 'self'" in response.headers["Content-Security-Policy"]
    assert response.headers["X-Frame-Options"] == "DENY"


@pytest.mark.parametrize("name", JS_FILES)
def test_js_served_as_javascript(client: TestClient, name: str) -> None:
    response = client.get(f"/js/{name}")
    assert response.status_code == 200
    assert "javascript" in response.headers["content-type"]  # module scripts need this with nosniff


def test_root_serves_login_page(client: TestClient) -> None:
    assert 'id="login-form"' in client.get("/").text


# --- markup: CSP compatible and accessible -----------------------------------------------------


@pytest.mark.parametrize("page", PAGES)
def test_markup_is_csp_compatible(page: str) -> None:
    parser = parse(page)
    assert not parser.inline_script, "inline <script> is blocked by the CSP"
    for tag, attrs in parser.tags:
        assert "style" not in attrs, f"inline style on <{tag}> is blocked by the CSP"
        assert not [a for a in attrs if a.startswith("on")], f"inline event handler on <{tag}>"
        if tag == "script":
            assert attrs.get("type") == "module" and (FRONTEND / attrs["src"]).is_file()
        if tag == "link" and attrs.get("rel") == "stylesheet":
            assert (FRONTEND / attrs["href"]).is_file()
        for url_attr in ("src", "href"):
            value = attrs.get(url_attr) or ""
            assert not value.startswith(("http:", "https:", "//")), "no external resources"


@pytest.mark.parametrize("page", PAGES)
def test_markup_basics_for_accessibility(page: str) -> None:
    parser = parse(page)
    tags = parser.tags
    html_attrs = next(a for t, a in tags if t == "html")
    assert html_attrs.get("lang") == "en"
    assert any(t == "meta" and a.get("name") == "viewport" for t, a in tags)
    assert any(t == "main" and a.get("id") == "main" for t, a in tags)
    assert any(t == "a" and a.get("class") == "skip-link" for t, a in tags)
    labels = {a.get("for") for t, a in tags if t == "label"}
    for tag, attrs in tags:
        if tag in ("input", "select", "textarea") and attrs.get("type") != "hidden":
            assert attrs.get("id") in labels, f"<{tag} id={attrs.get('id')}> has no <label>"


@pytest.mark.parametrize("page", APP_PAGES)
def test_app_pages_have_shared_header(page: str) -> None:
    assert any(t == "header" and a.get("id") == "site-header" for t, a in parse(page).tags)


# --- JavaScript safety ---------------------------------------------------------------------------

DANGEROUS = [
    r"\.innerHTML\b",
    r"\.outerHTML\b",
    r"insertAdjacentHTML",
    r"document\.write",
    r"\beval\s*\(",
    r"\bnew\s+Function\b",
    r"setTimeout\s*\(\s*\"",
    r"setInterval\s*\(\s*\"",
    r"localStorage",
    r"sessionStorage",
]


@pytest.mark.parametrize("name", JS_FILES)
def test_js_never_turns_data_into_html(name: str) -> None:
    code = strip_js((FRONTEND / "js" / name).read_text(encoding="utf-8"))
    for pattern in DANGEROUS:
        assert not re.search(pattern, code), f"{name}: {pattern}"


@pytest.mark.parametrize("name", JS_FILES)
def test_js_imports_resolve(name: str) -> None:
    source = (FRONTEND / "js" / name).read_text(encoding="utf-8")
    for target in re.findall(r"""(?:from|import\()\s*["'](\.[^"']+)["']""", source):
        assert (FRONTEND / "js" / target).resolve().is_file(), f"{name} imports missing {target}"


def test_mock_mode_is_off_by_default() -> None:
    source = (FRONTEND / "js" / "api.js").read_text(encoding="utf-8")
    assert re.search(r"export const MOCK_MODE = false;", source)


def test_api_wrapper_sends_cookie_and_csrf_header() -> None:
    source = (FRONTEND / "js" / "api.js").read_text(encoding="utf-8")
    assert 'credentials: "same-origin"' in source
    assert '"X-CSRF-Token"' in source
    assert '"/api/auth/me"' in source


def test_every_stable_error_code_has_a_friendly_message() -> None:
    source = (FRONTEND / "js" / "api.js").read_text(encoding="utf-8")
    from backend.app.errors import ErrorCode

    for code in ErrorCode:
        assert re.search(rf"\b{code.value}:", source), f"no message for {code.value}"


def test_strip_js_helper_ignores_strings_and_comments() -> None:
    assert "innerHTML" not in strip_js('const a = "x.innerHTML = 1"; // innerHTML\n/* innerHTML */')
    assert "innerHTML" in strip_js("node.innerHTML = value;")
