"""Follows untrusted data through JavaScript, TypeScript and PHP (taint analysis).

The idea is the same as in `python_flow.py`:
  1. Each function is read from top to bottom, remembering what every variable holds.
  2. For every function a Summary says which parameters reach a dangerous call or the result.
  3. When one function calls another, that summary is applied, also across files.
  4. This repeats until nothing changes.

This file knows nothing about a certain language. `js_flow.py` and `php_flow.py`
add the sources, dangerous functions and protections of their language.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field, replace

from ..models import LIKELY, LIKELY_FALSE, POTENTIAL, Step
from . import tree as T
from .python_flow import Hit, must_be_secret
from .tree import dotted
from .values import (CONST, NO_DOTS, UNKNOWN, Flow, Val, element_of, extend, finish, join_text, list_val, merge_env,
                     merge_flows, merge_vals, shallow, strict_pattern)

MAX_ROUNDS = 7
MAX_DEPTH = 40
SLOTS = 64                       # parameter i of function n has the number n * SLOTS + i
RANK = {LIKELY: 0, POTENTIAL: 1, LIKELY_FALSE: 2}
PAGE_ONLY = {"xss", "redirect", "codei"}      # what can go wrong with data that never leaves the browser
MESSAGES = {
    "sqli": "SQL text is put together from parts that are not fixed.",
    "cmdi": "A shell command is put together from a value that is not fixed.",
    "codei": "Text that is not fixed is run as code.",
    "deser": "Data is loaded with a function that can run code.",
    "ssti": "A template is made from text that is not fixed.",
    "xss": "HTML that is not fixed is put into the page without escaping.",
    "fileinc": "The file that is loaded and run is not fixed.",
}


@dataclass(frozen=True)
class ParamSink:
    vuln: str
    file: str
    line: int
    sink: str
    flow: Flow

    @property
    def key(self):
        return self.vuln, self.file, self.line, self.flow.param, self.flow.part, self.flow.safe, self.flow.weak


@dataclass
class Summary:
    returns: Val | None = None
    sinks: dict = field(default_factory=dict)

    @property
    def signature(self):
        value = self.returns
        return (frozenset(f.key for f in value.flows), value.const, value.kind, value.fn) if value else None, \
            frozenset(self.sinks)


def _signature(value: Val) -> tuple:
    inside = tuple((key, item.fn, item.cls, bool(item.flows)) for key, item in value.fields) if value.fields else None
    return frozenset(f.key for f in value.flows), value.const, value.kind, value.fn, value.cls, inside


def _declared(item):
    """The names that one line at the top of a file gives a value."""
    target = item.target if isinstance(item, (T.Let, T.Assign)) else None
    if target is not None:
        yield from (n.id for n in T.walk(target) if isinstance(n, T.Name))
    elif isinstance(item, (T.FnDef, T.ClassDef)):
        yield item.fn.name if isinstance(item, T.FnDef) else item.name


@dataclass
class Report:
    hits: dict = field(default_factory=dict)
    patterns: dict = field(default_factory=dict)      # risky code without proof of untrusted data
    calls: dict = field(default_factory=dict)         # function -> {parameter: values it was given}
    used: set = field(default_factory=set)            # functions, classes and files that this file depends on


class FlowEngine:
    walker: type

    def __init__(self, modules: list[T.Module], should_stop=lambda: False):
        self.modules = modules
        self.should_stop = should_stop
        self.by_rel = {m.rel: m for m in modules}
        self.functions: dict[str, T.Fn] = {}
        self.home: dict[str, T.Module] = {}
        self.classes: dict[str, tuple[T.ClassDef, T.Module]] = {}
        self.methods: dict[str, list[str]] = {}
        for module in modules:
            for fn in module.functions:
                fn.number = len(self.functions) + 1
                self.functions[fn.uid], self.home[fn.uid] = fn, module
                if "assigned" in fn.marks and fn.name:
                    self.methods.setdefault(fn.name, []).append(fn.uid)
            for cls in module.classes:
                self.classes[f"{module.rel}:{cls.name}"] = cls, module
                for method in cls.methods:
                    self.methods.setdefault(method.name, []).append(method.uid)
        self.constructors: dict[str, dict[str, str]] = {}       # function Users() { this.find = ... }
        for fn in list(self.functions.values()):
            for item in fn.body:
                if isinstance(item, T.Assign) and isinstance(item.value, T.Fn) and dotted(item.target).startswith("this."):
                    self.constructors.setdefault(fn.uid, {})[item.target.name] = item.value.uid
        self.numbers = {fn.number: uid for uid, fn in self.functions.items()}
        self.summaries = {uid: Summary() for uid in self.functions}
        self.module_env: dict[str, dict[str, Val]] = {}
        self.class_values: dict[tuple[str, str], Val] = {}
        self.class_slots: dict[str, set[str]] = {}
        self.top_names = {m.rel: {name for item in m.body for name in _declared(item)} | set(m.exports) for m in modules}
        self.reports: dict[str, Report] = {}       # what was found while reading each file
        self.now = Report()
        self.hits: dict[tuple[str, int, str], Hit] = {}
        self.unread: set[str] = set()

    def run(self) -> list[Hit]:
        order, clock = self._order(), 0
        changed: dict = {}             # when a function, a class or a file last gave something new
        read: dict[str, int] = {}      # when each file was last read
        for _ in range(MAX_ROUNDS):
            again = False
            for module in order:
                if self.should_stop():
                    return []
                rel = module.rel
                if rel in read and not any(changed.get(key, 0) > read[rel] for key in self.reports[rel].used):
                    continue
                again = True
                clock += 1
                read[rel] = clock
                before = self._gives(module)
                self.now = self.reports[rel] = Report()
                try:
                    self.walker(self, module, None, {}).run_module()
                except RecursionError:
                    self.unread.add(rel)
                clock += 1
                for key, value in self._gives(module).items():
                    if before.get(key) != value:
                        changed[key] = clock
            if not again:
                break
        return self._collect()

    def _order(self) -> list[T.Module]:
        """Files that others depend on come first, so most files have to be read only once."""
        order, seen = [], set()

        def visit(module: T.Module, depth: int) -> None:
            if module.rel in seen:
                return
            seen.add(module.rel)
            if depth < 60:
                for target in self.depends_on(module):
                    visit(target, depth + 1)
            order.append(module)
        for module in self.modules:
            visit(module, 0)
        return order

    def depends_on(self, module: T.Module) -> list[T.Module]:
        return []

    def _gives(self, module: T.Module) -> dict:
        """What other files, or an earlier part of the same file, can learn from this file."""
        gives: dict = {fn.uid: self.summaries[fn.uid].signature for fn in module.functions}
        for cls in module.classes:
            name = f"{module.rel}:{cls.name}"
            for slot in self.class_slots.get(name, ()):
                gives[name, slot] = _signature(self.class_values[name, slot])
        gives["env", module.rel] = {name: _signature(value) for name, value in self.module_env.get(module.rel, {}).items()}
        return gives

    def _collect(self) -> list[Hit]:
        self.hits, patterns, self.calls = {}, {}, {}
        for report in self.reports.values():
            for hit in report.hits.values():
                self.keep(self.hits, hit)
            for key, pattern in report.patterns.items():
                patterns.setdefault(key, pattern)
            for uid, seen in report.calls.items():
                for index, values in seen.items():
                    self.calls.setdefault(uid, {}).setdefault(index, []).extend(values)
        for key, pattern in patterns.items():
            known = self.hits.get(key)
            if (known is None or known.evidence == LIKELY_FALSE) and not self._harmless_callers(pattern):
                self.hits[key] = pattern
        return [hit for hit in self.hits.values() if not self._repeated(hit)]

    def _repeated(self, hit: Hit) -> bool:
        """A weak token is reported once, where it is made, and not again where it is stored."""
        return hit.vuln == "random" and hit.flow is not None and any(
            other.vuln == "random" and other.flow and other.flow.origin == hit.flow.origin
            and len(other.flow.steps) < len(hit.flow.steps) for other in self.hits.values())

    def _harmless_callers(self, hit: Hit) -> bool:
        calls = self.calls.get(hit.owner)
        if not calls or not hit.params:
            return False
        return all(value.const or value.flows and all(f.safe_reasons(hit.vuln) for f in value.flows)
                   for parameter in hit.params for value in calls.get(parameter, (UNKNOWN,)))

    def add(self, hit: Hit) -> None:
        self.keep(self.now.hits, hit)

    @staticmethod
    def keep(hits: dict, hit: Hit) -> None:
        key = (hit.file, hit.line, hit.vuln)
        old = hits.get(key)
        if old is None or RANK[hit.evidence] < RANK[old.evidence] or (
                RANK[hit.evidence] == RANK[old.evidence] and hit.flow and old.flow
                and len(hit.flow.steps) < len(old.flow.steps)):
            hits[key] = hit


class Walker:
    """Reads the top level of one file, or one function."""

    harmless_calls: set[str] = set()       # x.trim() is still x when it is tested

    def __init__(self, engine: FlowEngine, module: T.Module, fn: T.Fn | None, env: dict, depth: int = 0):
        self.a, self.module, self.fn, self.env, self.depth = engine, module, fn, env, depth
        self.returns: Val | None = None
        self.exits: list[list[dict]] = []
        self.own: set[str] = set()         # variables that belong to this function

    # === Language hooks ==========================================================
    def param_value(self, index: int, param: T.Param) -> Val:
        return self.plain_param(index, param)

    def member_hook(self, value: Val, name: str, node) -> Val | None:
        return None

    def name_hook(self, node: T.Name) -> Val:
        return UNKNOWN

    def call_hook(self, node: T.Call, full: str, last: str, receiver: Val) -> Val | None:
        return None

    def callback(self, node: T.Call, full: str, last: str, receiver: Val, index: int, fn: T.Fn) -> dict | None:
        return None

    def check_call(self, node, full, last, receiver, args) -> None:
        pass

    def result(self, node, full, last, receiver, args, returned) -> Val:
        return UNKNOWN

    def check_assign(self, target, value: Val, line: int) -> None:
        pass

    def guard_call(self, node: T.Call, yes: dict, no: dict) -> None:
        pass

    def stops(self, node) -> bool:
        return False

    def entry_lines(self, fn: T.Fn) -> set[tuple[str, int]]:
        """Where untrusted data enters through the parameters of `fn`. Our own calls give their own values instead."""
        return set()

    # === Starting points ===========================================================
    def run_module(self) -> None:
        self.block(self.module.body)
        self.a.module_env[self.module.rel] = self.env

    def run_fn(self, fn: T.Fn, bound: dict | None = None) -> "Walker":
        """Read a function that is written here. `bound` holds the values of its parameters, when known."""
        child = type(self)(self.a, self.module, fn, dict(self.env), self.depth + 1)
        if self.depth > MAX_DEPTH:
            return child
        for index, param in enumerate(fn.params):
            value = bound[index] if bound and index in bound else child.param_value(index, param)
            if param.default is not None and not value.flows:
                value = merge_vals(value, self.eval(param.default))
            child.own |= {n.id for n in T.walk(param.target) if isinstance(n, T.Name)}
            child.bind(param.target, value, param.line, quiet=True)
        child.block(fn.body)
        self.a.summaries[fn.uid].returns = child.returns
        if bound is not None:                              # a callback may fill variables outside itself
            for key, value in child.env.items():
                if key in self.env and key.partition(".")[0] not in child.own and value is not self.env[key]:
                    self.env[key] = merge_vals(self.env[key], value)
        return child

    def plain_param(self, index: int, param: T.Param) -> Val:
        return Val((Flow("param", param.name or f"parameter {index + 1}", param=self.fn.number * SLOTS + index),))

    # === Small helpers ===============================================================
    def code(self, line: int) -> str:
        lines = self.module.source.lines
        return lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ""

    def step(self, line: int, label: str) -> Step:
        return Step(self.module.rel, line, self.code(line), label)

    def new_source(self, line: int, label: str, intro="Untrusted data enters", kind="web", **options) -> Val:
        flow = Flow(kind, label, (self.step(line, f"{intro}: `{label}`"),), **options)
        return Val((flow,))

    @staticmethod
    def relabel(flow: Flow, label: str) -> Flow:
        """`request.body` followed by `.email` becomes one source: request.body.email."""
        if len(flow.steps) != 1:
            return flow
        first = replace(flow.steps[0], label=flow.steps[0].label.replace(f"`{flow.label}`", f"`{label}`"))
        return replace(flow, label=label, steps=(first,))

    def full(self, node) -> str:
        """The complete name of what is called: `exec` becomes child_process.exec."""
        if isinstance(node, T.Name):
            value = self.lookup(node.id)
            if value is not None and value.fn.startswith("ext:"):
                return value.fn[4:]
            return node.id
        if isinstance(node, T.Member):
            owner = self.full(node.obj)
            return f"{owner}.{node.name}" if owner else ""
        if isinstance(node, T.Call):
            owner = self.full(node.func)
            return f"{owner}()" if owner else ""
        return ""

    def lookup(self, name: str) -> Val | None:
        if name in self.env:
            return self.env[name]
        if name in self.a.top_names[self.module.rel]:
            self.a.now.used.add(("env", self.module.rel))
        return self.a.module_env.get(self.module.rel, {}).get(name)

    def class_key(self, name: str) -> str:
        return ""

    def find_method(self, cls: str, name: str, depth: int = 0) -> str:
        entry = self.a.classes.get(cls)
        if entry is None or depth > 5:
            return ""
        for method in entry[0].methods:
            if method.name == name:
                return method.uid
        if entry[0].base:
            parent = type(self)(self.a, entry[1], None, {}).class_key(entry[0].base.rpartition(".")[2])
            return self.find_method(parent, name, depth + 1) if parent and parent != cls else ""
        return ""

    # === Statements ====================================================================
    def block(self, statements: list) -> bool:
        """Run statements in order. Returns True when the code cannot continue after them."""
        for statement in statements:
            if isinstance(statement, T.FnDef):                # functions can be used before they are written
                self.env[statement.fn.name] = Val(fn=statement.fn.uid)
            elif isinstance(statement, T.ClassDef):
                self.env[statement.name] = Val(fn=f"class:{self.module.rel}:{statement.name}")
        for statement in statements:
            handler = getattr(self, "s_" + type(statement).__name__, None)
            if handler:
                if handler(statement):
                    return True
            else:
                self.eval(statement)
                if self.stops(statement):
                    return True
        return False

    def s_FnDef(self, node):
        self.run_fn(node.fn)

    def s_ClassDef(self, node):
        key = f"{self.module.rel}:{node.name}"
        for name, kind, value, line in node.fields:
            typed = self.class_key(re.split(r"[<|\[ ]", kind)[0]) if kind else ""
            read = self.eval(value) if value is not None else UNKNOWN
            if typed and not read.cls:
                read = replace(read, cls=typed)
            if read != UNKNOWN:
                self.set_class_value(key, name, read)
        for method in node.methods:
            self.run_fn(method)

    def s_Block(self, node):
        return self.block(node.body)

    def s_Let(self, node):
        value = self.eval(node.value)
        self.own |= {n.id for n in T.walk(node.target) if isinstance(n, T.Name)}
        self.check_assign(node.target, value, node.line)
        self.bind(node.target, value, node.line)

    def s_Return(self, node):
        value = self.eval(node.value) if node.value is not None else CONST
        name = self.fn.name if self.fn else ""
        if name:
            value = self.stepped(value, node.line, f"Returned by `{name}`")
            if must_be_secret(name):
                self.sink(node.line, "random", f"the result of `{name}`", value, risky=False)
        self.returns = value if self.returns is None else merge_vals(self.returns, value)
        return True

    def s_Throw(self, node):
        if node.value is not None:
            self.eval(node.value)
        return True

    def s_Jump(self, node):
        if self.exits:
            self.exits[-1].append(self.env)
        return True

    def s_If(self, node):
        self.eval(node.test)
        yes, no = self.refine(node.test, self.env)
        self.env = yes
        yes_stops = self.block(node.yes)
        yes = self.env
        self.env = no
        no_stops = self.block(node.no)
        no = self.env
        if yes_stops and no_stops:
            return True
        self.env = no if yes_stops else yes if no_stops else merge_env(yes, no)

    def s_Loop(self, node):
        items = self.eval(node.items) if node.items is not None else UNKNOWN
        start = self.env
        after = start
        if node.test is not None:
            self.eval(node.test)
            start, after = self.refine(node.test, start)
        for _ in range(2):                     # twice, so data from one round reaches the next
            self.env = dict(start)
            if node.target is not None:
                self.bind(node.target, element_of(items), node.line)
            if node.key is not None:
                self.bind(node.key, Val(items.flows) if items.fields is None else CONST, node.line)
            self.exits.append([])
            stopped = self.block(node.body)
            exits = self.exits.pop()
            start = merge_env(start, *(exits if stopped else exits + [self.env]))
        self.env = merge_env(after, start)

    def s_Try(self, node):
        start = dict(self.env)
        stopped = self.block(node.body)
        after = self.env
        ends = [] if stopped else [after]
        if node.caught:
            self.env = merge_env(start, after)
            if node.name is not None:
                self.bind(node.name, UNKNOWN, node.line)
            if not self.block(node.handler):
                ends.append(self.env)
        self.env = merge_env(*ends) if ends else after
        return self.block(node.final) or not ends

    def s_Switch(self, node):
        subject = self.eval(node.subject)
        start, ends, has_default, falling = self.env, [], False, None
        for value, body in node.cases:
            self.env = dict(start)
            if value is None:
                has_default = True
            elif subject.flows and self.eval(value).const:
                self.checked(self.env, node.subject, subject, "compared with one fixed value")
            if falling is not None:
                self.env = merge_env(self.env, falling)
            self.exits.append([])
            stopped = self.block(body)
            exits = self.exits.pop()
            ends += exits
            falling = None if stopped else self.env
        if falling is not None:
            ends.append(falling)
        if not has_default:
            ends.append(start)
        if not ends:
            return True
        self.env = merge_env(*ends)

    # === Storing values ===================================================================
    def stepped(self, value: Val, line: int, label: str) -> Val:
        return value.step(self.step(line, label)) if value.flows else value

    def bind(self, target, value: Val, line: int, quiet=False) -> None:
        value = shallow(value, 3)
        if isinstance(target, T.Name):
            if not quiet:
                value = self.stepped(value, line, f"Stored in `{target.id}`")
            self.forget(target.id)
            self.env[target.id] = value
        elif isinstance(target, T.Member):
            self._bind_member(target, value, line)
        elif isinstance(target, T.ObjPat):
            for key, place, default in target.items:
                part = self.member(value, key, target)
                if default is not None and not part.flows:
                    part = merge_vals(part, self.eval(default))
                self.bind(place, part, line, quiet)
            if target.rest is not None:
                self.bind(target.rest, replace(value, fields=None), line, quiet)
        elif isinstance(target, T.ArrPat):
            for index, place in enumerate(target.items):
                if place is not None:
                    known = value.items is not None and index < len(value.items)
                    self.bind(place, value.items[index] if known else element_of(replace(value, items=None)), line, quiet)
        elif isinstance(target, T.Index):
            self._grow(target.obj, value)

    def set_class_value(self, cls: str, name: str, value: Val) -> None:
        self.a.class_values[cls, name] = merge_vals(self.a.class_values.get((cls, name)), value)
        self.a.class_slots.setdefault(cls, set()).add(name)

    def forget(self, name: str) -> None:
        """A new value for `x` replaces what was known about x.a and x.b."""
        for key in [k for k in self.env if k.startswith(name + ".")]:
            del self.env[key]

    def _bind_member(self, target: T.Member, value: Val, line: int) -> None:
        key = dotted(target)
        value = self.stepped(value, line, f"Stored in `{key or target.name}`")
        if key.startswith("this.") and key.count(".") == 1 and self.fn is not None and self.fn.owner:
            kept = replace(value, flows=tuple(f for f in value.flows if f.kind != "param"))
            self.set_class_value(f"{self.module.rel}:{self.fn.owner}", target.name, kept)
        if key:
            self.env[key] = value
        self._grow(target.obj, value, target.name)

    def _grow(self, owner, value: Val, name: str | None = None) -> None:
        """list.push(x), object.key = x: the container now holds x as well."""
        key = dotted(owner)
        old = self.env.get(key) if key else None
        if old is None:
            return
        fields = old.fields
        if fields is not None:
            fields = tuple((k, v) for k, v in fields if k != name) + ((name, value),) if name else None
        self.env[key] = replace(old, flows=merge_flows(old.flows, value.flows), const=old.const and value.const,
                                text=None, items=None, fields=fields)

    # === Expressions ========================================================================
    def eval(self, node) -> Val:
        if node is None:
            return CONST
        return getattr(self, "e_" + type(node).__name__)(node)

    def e_Name(self, node):
        value = self.lookup(node.id)
        return value if value is not None else self.name_hook(node)

    def e_Const(self, node):
        value = node.value
        if node.kind == "regex":
            return Val(const=True, prefix=str(value), kind="regex")
        text = value if isinstance(value, str) else str(value) if isinstance(value, (int, float)) and not isinstance(
            value, bool) else None
        if text is None:
            return CONST
        return join_text([Val(const=True, text=text[:4000])])

    def e_Join(self, node):
        value = join_text([self.as_text(self.eval(p)) for p in node.parts])
        return value.map(lambda f: f.add_safe("part of a longer text", "nosqli") if f.kind == "param" else f)

    @staticmethod
    def as_text(value: Val) -> Val:
        return replace(value, items=None, fields=None, fn="") if value.items or value.fields or value.fn else value

    def remember(self, key: str, value: Val, line: int) -> Val:
        """`$_GET["url"]` is the same input when it is read again, so a check that was done before still counts."""
        if not key or not value.flows or any(f.kind not in ("web", "page") or len(f.steps) != 1 or f.part == "*" for f in value.flows):
            return value
        known = self.env.get(key)
        if known is None:
            self.env[key] = value
            return value
        return known.map(lambda f: replace(f, steps=(Step(self.module.rel, line, self.code(line), f.steps[0].label),))
                         if len(f.steps) == 1 else f)

    def e_Member(self, node):
        key = dotted(node)
        if key and key in self.env:
            return self.env[key]
        if key.startswith("this.") and key.count(".") == 1 and self.fn is not None and self.fn.owner:
            found = self._class_value(f"{self.module.rel}:{self.fn.owner}", node.name)
            if found is not None:
                return found
        value = self.member(self.eval(node.obj), node.name, node)
        return self.remember("@" + value.flows[0].label if len(value.flows) == 1 else "", value, node.line)

    def _class_value(self, cls: str, name: str) -> Val | None:
        for _ in range(5):
            self.a.now.used.add((cls, name))
            if (cls, name) in self.a.class_values:
                return self.a.class_values[(cls, name)]
            entry = self.a.classes.get(cls)
            if entry is None or not entry[0].base:
                return None
            cls = type(self)(self.a, entry[1], None, {}).class_key(entry[0].base.rpartition(".")[2])
        return None

    def member(self, value: Val, name: str, node) -> Val:
        """`value.name`"""
        special = self.member_hook(value, name, node)
        if special is not None:
            return special
        if value.fields is not None:
            for key, item in value.fields:
                if key == name:
                    return item
            if not any(f.part == "*" for f in value.flows):
                return UNKNOWN
        if value.cls in self.a.constructors:
            return Val(fn=self.a.constructors[value.cls].get(name, ""))
        if value.cls and value.cls in self.a.classes:
            uid = self.find_method(value.cls, name)
            self.a.now.used.add((value.cls, name))
            return Val(fn=uid) if uid else self.a.class_values.get((value.cls, name), UNKNOWN)
        if value.fn.startswith("class:"):
            uid = self.find_method(value.fn[6:], name)
            return Val(fn=uid) if uid else self.a.class_values.get((value.fn[6:], name), UNKNOWN)
        if value.fn.startswith("ext:"):
            return Val(fn=f"{value.fn}.{name}")
        if value.flows:
            return Val(tuple(self.part_of(f, name) for f in value.flows))
        return UNKNOWN

    def part_of(self, flow: Flow, name: str) -> Flow:
        if flow.kind == "param":
            return flow if flow.part else replace(flow, part=name)
        if flow.part == "*":
            return replace(self.relabel(flow, self.part_label(flow.label, name)), part="")
        return flow

    @staticmethod
    def part_label(label: str, name: str) -> str:
        return f"{label}.{name}"

    def e_Index(self, node):
        value, key = self.eval(node.obj), self.eval(node.key)
        if value.fields is not None or value.items is not None:      # MAP[x] can only give one of the fixed entries
            entries = [v for _, v in value.fields] if value.fields is not None else list(value.items)
            result = entries[0] if entries else UNKNOWN
            for item in entries[1:]:
                result = merge_vals(result, item)
            return result
        if value.flows:
            return Val(tuple(replace(f, part="" if f.part == "*" else f.part) for f in value.flows))
        return CONST if value.const and not key.flows else UNKNOWN

    def e_Tagged(self, node):
        for part in node.parts:
            self.eval(part)
        return UNKNOWN

    def e_Obj(self, node):
        fields, spread = {}, ()
        for key, item in node.items:
            value = self.eval(item)
            if key is None:
                spread = merge_flows(spread, value.flows)
                if value.fields is not None:
                    fields.update(dict(value.fields))
            else:
                fields[key] = shallow(value)
                if must_be_secret(key):
                    self.sink(getattr(item, "line", node.line), "random", f"`{key}`", value, risky=False)
        flows = merge_flows(spread, *(tuple(replace(f, part="" if f.kind != "param" else f.part) for f in v.flows)
                                      for v in fields.values()))
        return Val(flows, const=all(v.const for v in fields.values()) and not spread,
                   fields=tuple(fields.items()) if len(fields) <= 60 else None, kind="object")

    def e_Arr(self, node):
        return list_val(tuple(self.eval(i) for i in node.items))

    def e_Logic(self, node):
        left = self.eval(node.left)
        yes, no = self.refine(node.left, self.env)
        before = self.env
        self.env = yes if node.op == "and" else no
        right = self.eval(node.right)
        self.env = before
        if node.op == "and":
            return replace(right, const=right.const)
        return right if left.const and left.text is None and not left.fields else merge_vals(left, right)

    def e_Choice(self, node):
        self.eval(node.test)
        yes, no = self.refine(node.test, self.env)
        before = self.env
        self.env = yes
        first = self.eval(node.yes)
        self.env = no
        second = self.eval(node.no)
        self.env = before
        return merge_vals(first, second)

    def e_Compare(self, node):
        self.eval(node.left)
        self.eval(node.right)
        return CONST

    def e_Not(self, node):
        self.eval(node.value)
        return CONST

    def e_Group(self, node):
        values = [self.eval(i) for i in node.items]
        if node.number:
            return Val(tuple(f for v in values for f in v.flows if f.kind == "random"), const=True)
        return UNKNOWN

    def e_Assign(self, node):
        value = self.eval(node.value)
        if node.op == "+=" or node.op == ".=":
            value = join_text([self.as_text(self.eval(node.target)), self.as_text(value)])
        elif node.op in ("||=", "&&=", "??="):
            value = merge_vals(self.eval(node.target), value)
        elif node.op != "=":
            value = CONST
        self.check_assign(node.target, value, node.line)
        self.bind(node.target, value, node.line)
        return value

    def e_Fn(self, node):
        self.run_fn(node)
        return Val(fn=node.uid)

    def e_Jsx(self, node):
        for _, value, _ in node.attrs:
            self.eval(value)
        for child in node.children:
            self.eval(child)
        return UNKNOWN

    # === Conditions ===========================================================================
    def refine(self, test, env: dict) -> tuple[dict, dict]:
        """What is known after the test is true, and after it is false."""
        yes, no = dict(env), dict(env)
        before = self.env
        self.env = env
        try:
            if isinstance(test, T.Not):
                inner_yes, inner_no = self.refine(test.value, env)
                return inner_no, inner_yes
            if isinstance(test, T.Logic):
                first_yes, first_no = self.refine(test.left, env)
                if test.op == "and":
                    second_yes, second_no = self.refine(test.right, first_yes)
                    return second_yes, merge_env(first_no, second_no)
                second_yes, second_no = self.refine(test.right, first_no)
                return merge_env(first_yes, second_yes), second_no
            if isinstance(test, T.Compare):
                self.refine_compare(test, yes, no)
            elif isinstance(test, T.Call):
                self.guard_call(test, yes, no)
            return yes, no
        finally:
            self.env = before

    def refine_compare(self, test: T.Compare, yes: dict, no: dict) -> None:
        good = yes if test.op == "==" else no if test.op == "!=" else None
        for side, other in ((test.left, test.right), (test.right, test.left)):
            if isinstance(side, T.Call) and dotted(side.func) in ("typeof", "gettype") and side.args and good is not None:
                self.typed(good, side.args[0], self.eval(other).text or "")
                return
            if (isinstance(side, T.Call) and isinstance(side.func, T.Member) and side.func.name in ("indexOf", "search")
                    and isinstance(other, (T.Const, T.Group))):
                if test.op in (">=", ">") or test.op == "!=":           # LIST.indexOf(x) !== -1
                    self.guard_call(T.Call(T.Member(side.func.obj, "includes", side.line), side.args, side.line), yes, no)
                elif test.op in ("==", "<"):
                    self.guard_call(T.Call(T.Member(side.func.obj, "includes", side.line), side.args, side.line), no, yes)
                return
        if test.op == "in":
            left, right = self.eval(test.left), self.eval(test.right)
            if left.flows and not right.flows:
                self.checked(yes, test.left, left, "compared with a list of allowed values")
            return
        if good is None:
            return
        for side, other in ((test.left, test.right), (test.right, test.left)):
            value, fixed = self.eval(side), self.eval(other)
            if value.flows and not fixed.flows and (fixed.text or fixed.fn.startswith("ext:process.env")
                                                    or fixed == UNKNOWN and value.kind == "urlparts"):
                self.checked(good, side, value, "compared with one fixed value")

    def typed(self, env: dict, node, name: str) -> None:
        """typeof x === "string": x is not an object with database operators any more."""
        key = self.variable(node)
        if not key:
            return
        value = env.get(key) or self.eval(node)
        if name in ("number", "boolean", "bigint", "integer", "double"):
            env[key] = value.map(lambda f: f.add_safe(f"must be a {name}"))
        elif name == "string":
            env[key] = value.map(lambda f: replace(f, structured=False, part="" if f.part == "*" else f.part))

    def checked(self, env: dict, node, value: Val, reason: str) -> None:
        if value.kind == "urlparts":
            for flow in value.flows:
                self.mark_origin(env, flow.origin, f"host name {reason}", ("ssrf", "redirect"))
            return
        if value.kind == "urlscheme":
            for flow in value.flows:
                self.mark_origin(env, flow.origin, "only the start of the address (http or https) is checked", None)
            return
        key = self.variable(node)
        if key:
            self.mark(env, node, "safe", reason)
        else:
            for flow in value.flows:
                self.mark_origin(env, flow.origin, "only a part of the value is checked", None)

    def variable(self, node) -> str:
        """The variable being tested, looking through harmless calls such as x.trim()."""
        while isinstance(node, T.Call) and isinstance(node.func, T.Member) and node.func.name in self.harmless_calls:
            node = node.func.obj
        return dotted(node)

    def mark(self, env: dict, node, how: str, reason: str, vulns=()) -> None:
        key = self.variable(node)
        if not key:
            return
        value = env.get(key) or self.eval(node)
        if value.flows:
            env[key] = value.map(lambda f: f.add_safe(reason, *vulns) if how == "safe" else f.add_weak(reason, *vulns))

    @staticmethod
    def mark_origin(env: dict, origin, reason: str, vulns) -> None:
        def change(flow: Flow) -> Flow:
            if flow.origin != origin:
                return flow
            return flow.add_weak(reason) if vulns is None else flow.add_safe(reason, *vulns)
        for key, value in env.items():
            if any(f.origin == origin for f in value.flows):
                env[key] = value.map(change)

    def guard_contains(self, owner, value: Val, text: str, yes: dict, no: dict) -> None:
        """if (name.includes("..")) return: what is known when the text does not contain it."""
        self.mark(yes, owner, "weak", f"only checks that the text contains {text!r}")
        if text == "..":
            self.mark(no, owner, "safe", "the text .. is rejected", (NO_DOTS,))
        if re.search(r"\.\.|/|\\|'|\"|;|<", text):
            self.mark(no, owner, "weak", f"only rejects text that contains {text!r}")

    def guard_start(self, owner, value: Val, start: Val, yes: dict) -> None:
        text = start.text or ""
        if value.kind == "realpath":
            for flow in value.flows:
                self.mark_origin(yes, flow.origin, "the real path must stay inside a fixed folder", ("path",))
        elif re.match(r"https?://[^/]+/", text):
            self.mark(yes, owner, "safe", f"must start with {text}", ("ssrf", "redirect"))
        elif text.startswith("http"):
            self.mark(yes, owner, "weak", f"only has to start with {text}, so other addresses can pass too",
                      ("ssrf", "redirect"))
        elif text == "//" or text == "/\\":
            pass
        elif text == "/":
            self.mark(yes, owner, "weak", "only has to start with /, so //evil.example also passes", ("redirect",))
            self.mark(yes, owner, "safe", "must start with /", ("slash",))
        elif re.match(r"/[^/\\]", text):
            self.mark(yes, owner, "safe", f"must start with {text}", ("redirect", "ssrf"))
        else:
            self.mark(yes, owner, "weak", "only the start of the text is checked")

    def guard_regex(self, pattern: Val, owner, yes: dict) -> None:
        if strict_pattern(pattern.prefix, "test"):
            self.mark(yes, owner, "safe", f"must match the strict pattern {pattern.prefix}")
        else:
            self.mark(yes, owner, "weak", "checked with a regular expression that may be too loose")

    # === Calls =====================================================================================
    def e_Call(self, node: T.Call) -> Val:
        func = node.func
        is_method = isinstance(func, T.Member)
        full = self.full(func)
        last = func.name if is_method else full.rpartition(".")[2]
        receiver = self.eval(func.obj) if is_method else UNKNOWN
        special = self.call_hook(node, full, last, receiver)
        if special is not None:
            return self.remember("@" + special.flows[0].label if len(special.flows) == 1 else "", special, node.line)

        args, returned = [], None
        for index, argument in enumerate(node.args):
            if isinstance(argument, T.Fn):
                bound = self.callback(node, full, last, receiver, index, argument)
                child = self.run_fn(argument, bound)
                if bound is not None:
                    returned = child.returns if returned is None else merge_vals(returned, child.returns)
                args.append(Val(fn=argument.uid))
            else:
                args.append(self.eval(argument))
        callee = self.eval(func).fn if not is_method else self.member(receiver, last, func).fn
        if is_method and dotted(func) in self.env:
            callee = self.env[dotted(func)].fn or callee
        if is_method and isinstance(func.obj, T.Name) and func.obj.id == "this" and self.fn is not None and self.fn.owner:
            callee = self.find_method(f"{self.module.rel}:{self.fn.owner}", last) or callee
        if callee.startswith("class:"):
            return self.construct(node, callee[6:], args)
        if callee and not callee.startswith("ext:"):
            answer = self.call_project(node, callee, args)
            return Val(cls=callee) if node.new and callee in self.a.constructors else answer
        if not callee:
            guessed = self._guess(node, func, last, receiver, args)
            if guessed is not None:
                return guessed
        self.check_call(node, full, last, receiver, args)
        return self.result(node, full, last, receiver, args, returned)

    common_methods: set[str] = set()

    def _guess(self, node, func, last: str, receiver: Val, args: list[Val]) -> Val | None:
        """`service.find(x)` when the type of `service` is unknown: use the project methods called `find`."""
        if not isinstance(func, T.Member) or last in self.common_methods or receiver.fn or receiver.flows:
            return None
        if not any(v.flows for v in args):
            return None
        names = self.a.methods.get(last, ())
        if not 0 < len(names) <= 2:
            return None
        args = [value.map(lambda f: f.add_weak(f"the scanner can only guess which `{last}` is called here")) for value in args]
        result = None
        for uid in names:
            value = self.call_project(node, uid, args)
            result = value if result is None else merge_vals(result, value)
        return result

    def construct(self, node, cls: str, args: list[Val]) -> Val:
        uid = self.find_method(cls, "constructor") or self.find_method(cls, "__construct")
        if uid:
            self.call_project(node, uid, args)
        return Val(cls=cls)

    def call_project(self, node, uid: str, args: list[Val]) -> Val:
        fn, summary = self.a.functions[uid], self.a.summaries[uid]
        base = fn.number * SLOTS
        given = {i: value for i, value in enumerate(args) if i < len(fn.params)}
        seen = self.a.now.calls.setdefault(uid, {})
        self.a.now.used.add(uid)
        for index, value in given.items():
            seen.setdefault(base + index, []).append(value)

        def arriving(flow: Flow) -> tuple[Flow, ...]:
            """The flows of the argument that this parameter stands for."""
            value = given.get(flow.param - base)
            if value is None:
                return ()
            if flow.part and flow.part != "*":
                value = self.member(value, flow.part, node)
            name = fn.params[flow.param - base].name or flow.part or "its data"
            return self.stepped(value, node.line, f"Passed to `{fn.name or 'a function'}` as `{name}`").flows

        for sink in list(summary.sinks.values()):
            for flow in arriving(sink.flow):
                self.hit(sink.vuln, sink.file, sink.line, sink.sink, [extend(flow, sink.flow)])

        outside = self.entry_lines(fn)

        def fill(value: Val, depth=0) -> Val:
            flows = [f for f in value.flows if not (f.kind == "param" and base <= f.param < base + SLOTS)
                     and not (outside and f.steps and (f.steps[0].file, f.steps[0].line) in outside)]
            for own in value.flows:
                if own.kind == "param" and base <= own.param < base + SLOTS:
                    flows += [extend(f, own) for f in arriving(own)]
            if depth > 2:
                return replace(value, flows=merge_flows(flows), fields=None, items=None)
            return replace(value, flows=merge_flows(flows),
                           fields=None if value.fields is None else tuple((k, fill(v, depth + 1)) for k, v in value.fields),
                           items=None if value.items is None else tuple(fill(v, depth + 1) for v in value.items))
        return fill(summary.returns) if summary.returns is not None else UNKNOWN

    # === Dangerous places =============================================================================
    def sink(self, line: int, vuln: str, shown: str, value: Val, risky: bool = True) -> None:
        final = self.step(line, f"Reaches {shown}" if " " in shown else f"Reaches `{shown}`")
        self.hit(vuln, self.module.rel, line, shown, [finish(f, final) for f in value.flows])
        if value.const or not risky or vuln not in MESSAGES or any(f.kind not in ("param", "random", "stored") for f in value.flows):
            return
        if vuln == "sqli" and not (value.sql and value.built):
            return
        if value.flows and all(f.safe_reasons(vuln) for f in value.flows):
            return
        self.a.now.patterns.setdefault((self.module.rel, line, vuln), Hit(
            vuln, self.module.rel, line, shown, POTENTIAL,
            message=MESSAGES[vuln] + " The scanner could not prove that a user controls it.",
            owner=self.fn.uid if self.fn else "",
            params=frozenset(f.param for f in value.flows if f.kind == "param")))

    def hit(self, vuln, file, line, shown, flows) -> None:
        for flow in flows:
            if flow.kind == "param":
                owner = self.a.numbers.get(flow.param // SLOTS)
                if owner:
                    found = ParamSink(vuln, file, line, shown, flow)
                    self.a.summaries[owner].sinks.setdefault(found.key, found)
                continue
            if (flow.kind == "random") != (vuln == "random") or flow.kind == "page" and vuln not in PAGE_ONLY \
                    or flow.kind == "stored" and vuln != "xss":
                continue
            if vuln == "nosqli" and not flow.structured or vuln == "mass" and flow.part != "*":
                continue
            safe, weak = flow.safe_reasons(vuln), flow.weak_reasons(vuln)
            if vuln == "redirect" and {"slash", "noslash"} <= {v for v, _ in flow.safe}:
                safe = ["must start with a single /"]
            if safe:
                evidence, protections = LIKELY_FALSE, safe
            elif weak:
                evidence, protections = POTENTIAL, weak
            else:
                evidence, protections = (POTENTIAL if flow.kind in ("local", "stored") else LIKELY), []
            self.a.add(Hit(vuln, file, line, shown, evidence, flow, protections=protections))
