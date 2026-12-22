"""How the analyzers describe a value while they follow it through code.

Words used here:
  source  a place where untrusted data enters, e.g. request.args
  sink    a dangerous function, e.g. cursor.execute
  flow    one piece of untrusted data, with the path it has taken so far
"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace

from ..models import Step

ALL = "*"            # a protection that works against every vulnerability type
NO_DOTS = "path without .."   # half a protection: also needs a fixed folder in front
MAX_FLOWS = 6        # keep the analysis fast on very large functions
MAX_STEPS = 14
MAX_TEXT = 4000       # longer fixed texts are not remembered
MAX_ITEMS = 40        # longer lists and dicts are treated as one value

SQL_WORDS = re.compile(
    r"\b(select\s.+\sfrom|insert\s+into|update\s+\S+\s+set|delete\s+from|drop\s+table|"
    r"create\s+table|alter\s+table|union\s+select|where\s|order\s+by\s)", re.I | re.S)


@dataclass(frozen=True)
class Flow:
    kind: str                               # "web", "page" (browser), "stored" (database), "local", "param", "random"
    label: str                              # e.g. request.args.get('name')
    steps: tuple[Step, ...] = ()
    param: int = -1                         # which parameter, when kind == "param"
    safe: frozenset = frozenset()           # {(vuln_id or ALL, reason)}
    weak: frozenset = frozenset()           # {(vuln_id or ALL, reason)} cannot be verified
    structured: bool = False                # JSON body: may be a dict, not only text
    part: str = ""                          # "*": the whole request body; for a parameter: the property that was read

    @property
    def key(self):
        origin = self.steps[0] if self.steps and self.kind != "param" else None
        return self.kind, self.label, self.param, origin, self.safe, self.weak, self.structured, self.part

    @property
    def origin(self):
        """Identifies where the data came from, whatever happened to it later."""
        first = self.steps[0] if self.steps else None
        if first is None or self.kind in ("web", "page"):           # request.args["x"] is the same input on every line
            return self.kind, self.label, self.param, first.file if first else None
        return self.kind, self.label, self.param, (first.file, first.line)

    def step(self, step: Step) -> "Flow":
        if self.steps and self.steps[-1].file == step.file and self.steps[-1].line == step.line:
            return self
        if len(self.steps) >= MAX_STEPS:
            return self
        return replace(self, steps=self.steps + (step,))

    def add_safe(self, reason: str, *vulns: str) -> "Flow":
        if self.kind == "random":          # a predictable number stays predictable
            return self
        return replace(self, safe=self.safe | {(v, reason) for v in (vulns or (ALL,))})

    def add_weak(self, reason: str, *vulns: str) -> "Flow":
        return replace(self, weak=self.weak | {(v, reason) for v in (vulns or (ALL,))})

    def safe_reasons(self, vuln: str) -> list[str]:
        return sorted({reason for v, reason in self.safe if v in (vuln, ALL)})

    def weak_reasons(self, vuln: str) -> list[str]:
        return sorted({reason for v, reason in self.weak if v in (vuln, ALL)})


def merge_flows(*groups) -> tuple[Flow, ...]:
    seen: dict = {}
    for group in groups:
        for flow in group:
            seen.setdefault(flow.key, flow)
    # Unprotected web data is the most important thing to keep.
    ordered = sorted(seen.values(), key=lambda f: (bool(f.safe), bool(f.weak), f.kind != "web"))
    return tuple(ordered[:MAX_FLOWS])


@dataclass(frozen=True)
class Val:
    """What is known about one value."""

    flows: tuple[Flow, ...] = ()
    const: bool = False          # made only of fixed text and numbers
    text: str | None = None      # the exact text, when it is known
    prefix: str = ""             # fixed text at the start, e.g. "https://api.example.com/"
    sql: bool = False            # text that contains SQL
    built: bool = False          # text put together from several parts
    cls: str = ""                # project class or a known type, e.g. "pathlib.Path"
    kind: str = ""               # "json", "template", "redirect", "urlparts", "realpath", "upload"
    items: tuple["Val", ...] | None = None      # the entries of a list, when they are known
    fields: tuple | None = None                 # the entries of a dict: ((key, Val), ...)
    known: tuple | None = None                  # (value,) of a local constant, e.g. (86,)
    fn: str = ""                                # a function: its ID in the project, or "ext:child_process.exec"

    def map(self, change) -> "Val":
        return replace(self, flows=tuple(change(f) for f in self.flows))

    def step(self, step: Step) -> "Val":
        return self.map(lambda f: f.step(step)) if self.flows else self


UNKNOWN = Val()
CONST = Val(const=True)


def join_text(parts: list[Val]) -> Val:
    """The result of putting text parts together: f-strings, +, %, format, join."""
    prefix = ""
    for part in parts:
        if part.text is None:
            prefix += part.prefix
            break
        prefix += part.text
    fixed_text = " ".join(p.text for p in parts if p.text)[:MAX_TEXT]
    const = all(p.const for p in parts)
    prefix = prefix[:MAX_TEXT]
    size = sum(len(p.text) for p in parts if p.text is not None)
    starts_fixed = bool(parts) and not parts[0].flows and parts[0].text != ""
    flows = merge_flows(*_after_fixed_start(parts))
    if starts_fixed:
        flows = tuple(f.add_safe("the text .. is rejected and the folder is fixed", "path")
                      if any(v == NO_DOTS for v, _ in f.safe) else f for f in flows)
    flows = tuple(_protect_by_prefix(replace(f, structured=False, part=f.part if f.kind == "param" else ""), prefix)
                  for f in flows)
    return Val(
        flows=merge_flows(flows),
        const=const,
        text="".join(p.text for p in parts) if parts and size <= MAX_TEXT and all(
            p.text is not None for p in parts) else None,
        prefix=prefix,
        sql=any(p.sql for p in parts) or bool(SQL_WORDS.search(fixed_text)),
        built=len(parts) > 1,
    )


def _after_fixed_start(parts: list[Val]):
    """In `${BASE}/users/${id}` the value `id` cannot change the host, because a / or ? comes before it."""
    before, fixed = "", False
    for number, part in enumerate(parts):
        if number and not fixed:
            rest = re.sub(r"^[a-z][a-z0-9+.\-]*:/{0,2}", "", before, flags=re.I)
            fixed = bool(re.match(r"[^/?#\\]+[/?#]", rest)) or bool(re.match(r"/[^/\\]|[?#]", before))
        yield tuple(f.add_safe("the start of the address is fixed", "ssrf", "redirect") for f in part.flows) if fixed else part.flows
        if len(before) < 300:
            before += "\0" if part.text is None else part.text


def _protect_by_prefix(flow: Flow, prefix: str) -> Flow:
    """https://api.example.com/ + data cannot change the host any more."""
    if re.match(r"https?://[^/?#\\]+[/?#]", prefix, re.I):
        return flow.add_safe("the host name in the address is fixed", "ssrf", "redirect")
    if re.match(r"/[^/\\]|[?#]", prefix):
        return flow.add_safe("the address always starts with a path on this site", "redirect")
    return flow


def merge_vals(a: Val | None, b: Val | None) -> Val:
    """The value after an if/else, where it could have come from either side."""
    if a is None or b is None or a == b:
        return a or b or UNKNOWN
    return Val(
        flows=merge_flows(a.flows, b.flows),
        const=a.const and b.const,
        text=a.text if a.text == b.text else None,
        prefix=a.prefix if a.prefix == b.prefix else "",
        sql=a.sql or b.sql,
        built=a.built or b.built,
        cls=a.cls if a.cls == b.cls else "",
        kind=a.kind if a.kind == b.kind else "",
        items=_merge_items(a.items, b.items),
        fields=_merge_fields(a.fields, b.fields),
        known=a.known if a.known == b.known else None,
        fn=a.fn or b.fn,
    )


def _merge_items(a, b):
    if a is None or b is None or len(a) != len(b):
        return None
    return tuple(merge_vals(x, y) for x, y in zip(a, b))


def _merge_fields(a, b):
    if a is None or b is None:
        return None
    left, right = dict(a), dict(b)
    return tuple((key, merge_vals(left.get(key), right.get(key))) for key in {**left, **right})


def strict_pattern(pattern: str, function: str) -> bool:
    """True for patterns such as ^[a-z0-9_-]+$ that leave no room for special characters."""
    body = pattern
    if function != "re.fullmatch":
        starts = body.startswith("^") or body.startswith(r"\A") or function == "re.match"
        if not starts or not body.endswith(("$", r"\Z")):
            return False
    body = re.sub(r"^(\^|\\A)|(\$|\\Z)$", "", body)
    return bool(re.fullmatch(r"(?:(?:\[[\w\-\\]+\]|\\w|\\d|[A-Za-z0-9_\-])(?:[+*?]|\{\d+(?:,\d*)?\})?)+", body)) \
        and not re.search(r"\\[^wd\-]", body)


def element_of(value: Val) -> Val:
    """The value of one item of a list."""
    if value.items:
        result = value.items[0]
        for item in value.items[1:]:
            result = merge_vals(result, item)
        return result
    return Val(value.flows, const=value.const, kind=value.kind if value.kind == "upload" else "")


def shallow(value: Val, depth: int = 2) -> Val:
    """Forget the entries of lists inside lists inside lists, so values cannot grow without end."""
    if value.items is None and value.fields is None:
        return value
    if depth == 0:
        return replace(value, items=None, fields=None)
    return replace(value,
                   items=None if value.items is None else tuple(shallow(i, depth - 1) for i in value.items),
                   fields=None if value.fields is None else tuple((k, shallow(v, depth - 1)) for k, v in value.fields))


def dict_val(entries: dict) -> Val:
    entries = {key: shallow(value) for key, value in entries.items()}
    values = list(entries.values())
    return Val(merge_flows(*(v.flows for v in values)), const=all(v.const for v in values), kind="json",
               fields=tuple(entries.items()))


def list_val(items: tuple[Val, ...], kind: str = "") -> Val:
    if len(items) > MAX_ITEMS:
        return Val(merge_flows(*(i.flows for i in items)), const=all(i.const for i in items), kind=kind)
    items = tuple(shallow(i) for i in items)
    return Val(merge_flows(*(i.flows for i in items)), const=all(i.const for i in items), items=items, kind=kind)


def merge_env(*envs: dict[str, Val]) -> dict[str, Val]:
    result = dict(envs[0])
    for env in envs[1:]:
        for key, value in env.items():
            result[key] = merge_vals(result[key], value) if key in result else value
    return result


def extend(outer: Flow, inner: Flow) -> Flow:
    """Join the path before a function call with the path inside the function."""
    joined = outer
    for step in inner.steps:
        joined = joined.step(step)
    return replace(joined, safe=outer.safe | inner.safe, weak=outer.weak | inner.weak,
                   structured=outer.structured and inner.structured if inner.kind != "param" else outer.structured)


def finish(flow: Flow, final: Step) -> Flow:
    last = flow.steps[-1] if flow.steps else None
    if last and (last.file, last.line) == (final.file, final.line):
        label = f"{last.label}. {final.label}" if last.label else final.label
        return replace(flow, steps=flow.steps[:-1] + (replace(last, label=label),))
    return replace(flow, steps=flow.steps + (final,))
