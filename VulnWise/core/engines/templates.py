"""Finds places in HTML templates (Jinja, Django) where escaping is switched off."""

from __future__ import annotations

import re

from ..collector import SourceFile
from ..models import POTENTIAL
from .python_checks import Found

SAFE_FILTER = re.compile(r"\{\{\s*(?P<value>[^}|]+?)\s*\|[^}]*\bsafe\b[^}]*\}\}")
AUTOESCAPE_OFF = re.compile(r"\{%-?\s*autoescape\s+(?:false|off)\s*-?%\}", re.I)


def check_template(source: SourceFile) -> list[Found]:
    found = []
    for number, line in enumerate(source.lines, 1):
        match = SAFE_FILTER.search(line)
        harmless = match and (match["value"].startswith(("'", '"')) or "tojson" in match.group(0)
                              or re.match(r"(?:form\.\w+|\w*field)\(", match["value"]))
        if match and not harmless:
            found.append(Found("xss", source.rel, number, POTENTIAL,
                               f"`{match['value']}` is marked as safe, so the template does not escape it. "
                               "This is a problem if a user can influence it."))
        if AUTOESCAPE_OFF.search(line):
            found.append(Found("xss", source.rel, number, POTENTIAL,
                               "Automatic escaping is switched off in this part of the template."))
    return found


EJS_RAW = re.compile(r"<%-\s*(?P<value>.+?)\s*-?%>")
BRACES_RAW = re.compile(r"\{\{\{\s*(?P<value>[^}]+?)\s*\}\}\}|\{\{&\s*(?P<b>[^}]+?)\s*\}\}")
PUG_RAW = re.compile(r"^\s*[\w.#\-]*(?:\([^)]*\))?!=\s*(?P<value>\w.*)|!\{(?P<b>[^}]+)\}")
TWIG_RAW = re.compile(r"\{\{\s*(?P<value>[^}|]+?)\s*\|\s*raw\s*\}\}")
FINE = re.compile(r"^(?:include|partial|contentFor|body\b|yield|block|render|layout|JSON\.stringify|csrf|content\b|script|style|['\"`])|"
                  r"escape|sanitiz|purif", re.I)


def check_page_template(source: SourceFile) -> list[Found]:
    """EJS, Handlebars, Pug and Twig: the tags that print text without escaping."""
    kind = source.rel.rpartition(".")[2].lower()
    pattern = {"ejs": EJS_RAW, "pug": PUG_RAW, "twig": TWIG_RAW}.get(kind, BRACES_RAW)
    found = []
    for number, line in enumerate(source.lines, 1):
        for match in pattern.finditer(line):
            value = (match["value"] or match.groupdict().get("b") or "").strip()
            if value and not FINE.search(value):
                found.append(Found("xss", source.rel, number, POTENTIAL,
                                   f"`{value}` is printed without escaping. This is a problem if a user can influence it."))
    return found


RAW_HTML = re.compile(r"\bv-html\s*=\s*[\"'](?P<a>[^\"']+)|\{@html\s+(?P<b>[^}]+)\}|\bset:html\s*=\s*\{(?P<c>[^}]+)\}")


def check_component(source: SourceFile) -> list[Found]:
    """Vue, Svelte and Astro: places where HTML is not escaped."""
    found = []
    for number, line in enumerate(source.lines, 1):
        for match in RAW_HTML.finditer(line):
            value = (match["a"] or match["b"] or match["c"]).strip()
            if match["c"] and not re.search(r"Astro\.(?:url|request|params|cookies)|searchParams", value):
                continue                             # Astro pages are normally built from your own content
            if not re.search(r"purify|sanitiz|escape|JSON\.stringify", value, re.I) and value[:1] not in "'\"`":
                found.append(Found("xss", source.rel, number, POTENTIAL,
                                   f"`{value}` is put into the page as HTML, without escaping. This is a problem if a user can influence it."))
    return found
