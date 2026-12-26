"""Finds places in HTML templates (Jinja, Django) where escaping is switched off."""

from __future__ import annotations

import re

from ..collector import SourceFile
from ..models import POTENTIAL
from ..safe import between
from .python_checks import Found

AUTOESCAPE_OFF = re.compile(r"\{%-?\s{0,20}autoescape\s{1,20}(?:false|off)\s{0,20}-?%\}", re.I)


def check_template(source: SourceFile) -> list[Found]:
    found = []
    for number, line in enumerate(source.short_lines, 1):
        for value, filters in _parts(line, "{{", "}}"):
            if not value or not re.search(r"\bsafe\b", filters):
                continue
            if not value.startswith(("'", '"')) and "tojson" not in value + filters and not re.match(r"(?:form\.\w{1,60}|\w{0,60}field)\(", value):
                found.append(Found("xss", source.rel, number, POTENTIAL,
                                   f"`{value}` is marked as safe, so the template does not escape it. "
                                   "This is a problem if a user can influence it."))
            break
        if AUTOESCAPE_OFF.search(line):
            found.append(Found("xss", source.rel, number, POTENTIAL,
                               "Automatic escaping is switched off in this part of the template."))
    return found


def _parts(line: str, start: str, end: str):
    """Yields the value and its filters for every {{ value | filters }} in a line."""
    for _, inside in between(line, start, end):
        value, _, filters = inside.rpartition(start)[2].partition("|")
        yield value.strip(), filters.strip()


def _raw_ejs(line):
    return [inside.strip().removesuffix("-").strip() for _, inside in between(line, "<%-", "%>")]


def _raw_braces(line):
    return [inside.strip() for _, inside in between(line, "{{{", "}}}")] + [inside.strip() for _, inside in between(line, "{{&", "}}")]


PUG_LINE = re.compile(r"[\w.#\-]{0,200}(?:\([^)]*\))?!=\s*(?P<value>\w.*)")


def _raw_pug(line):
    first = PUG_LINE.match(line.strip())
    return ([first["value"]] if first else []) + [inside.strip() for _, inside in between(line, "!{", "}")]


def _raw_twig(line):
    return [value for value, filters in _parts(line, "{{", "}}") if filters == "raw"]


FINE = re.compile(r"^(?:include|partial|contentFor|body\b|yield|block|render|layout|JSON\.stringify|csrf|content\b|script|style|['\"`])|"
                  r"escape|sanitiz|purif", re.I)


def check_page_template(source: SourceFile) -> list[Found]:
    """EJS, Handlebars, Pug and Twig: the tags that print text without escaping."""
    kind = source.rel.rpartition(".")[2].lower()
    read = {"ejs": _raw_ejs, "pug": _raw_pug, "twig": _raw_twig}.get(kind, _raw_braces)
    found = []
    for number, line in enumerate(source.short_lines, 1):
        for value in read(line):
            if value and not FINE.search(value):
                found.append(Found("xss", source.rel, number, POTENTIAL,
                                   f"`{value}` is printed without escaping. This is a problem if a user can influence it."))
    return found


RAW_HTML = re.compile(r"\bv-html\s{0,9}=\s{0,9}[\"'](?P<a>[^\"']{1,500})|\{@html\s{1,9}(?P<b>[^}]{1,500})\}|\bset:html\s{0,9}=\s{0,9}\{(?P<c>[^}]{1,500})\}")


def check_component(source: SourceFile) -> list[Found]:
    """Vue, Svelte and Astro: places where HTML is not escaped."""
    found = []
    for number, line in enumerate(source.short_lines, 1):
        for match in RAW_HTML.finditer(line):
            value = (match["a"] or match["b"] or match["c"]).strip()
            if match["c"] and not re.search(r"Astro\.(?:url|request|params|cookies)|searchParams", value):
                continue                             # Astro pages are normally built from your own content
            if not re.search(r"purify|sanitiz|escape|JSON\.stringify", value, re.I) and value[:1] not in "'\"`":
                found.append(Found("xss", source.rel, number, POTENTIAL,
                                   f"`{value}` is put into the page as HTML, without escaping. This is a problem if a user can influence it."))
    return found
