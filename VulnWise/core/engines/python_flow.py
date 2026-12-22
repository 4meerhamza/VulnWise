"""Follows untrusted data through Python code (taint analysis).

How it works, in short:
  1. Each function is read from top to bottom, remembering what every variable
     holds (`self.env`). Data from a source such as request.args carries a Flow.
  2. For every function a Summary is written: "parameter 0 reaches a SQL query"
     or "the return value contains parameter 1".
  3. When function A calls function B, B's summary is applied to A's values.
     That is how data is followed across functions and files.
  4. Steps 1-3 repeat until the summaries stop changing.
"""

from __future__ import annotations

import ast
import operator
import re
from dataclasses import dataclass, field, replace

from ..models import LIKELY, LIKELY_FALSE, POTENTIAL, Step
from . import python_tables as T
from .secrets import camel_to_snake
from .python_project import Function, Module, Project, dotted
from .values import (CONST, MAX_ITEMS, NO_DOTS, SQL_WORDS, UNKNOWN, Flow, Val, dict_val, element_of, extend, finish,
                     join_text, list_val, merge_env, merge_flows, merge_vals, strict_pattern)

MAX_ROUNDS = 8
ONLY_EXISTS = "this call only shows whether the file exists"
RANK = {LIKELY: 0, POTENTIAL: 1, LIKELY_FALSE: 2}


@dataclass(frozen=True)
class ParamSink:
    """Inside a function, this parameter reaches a dangerous call."""

    vuln: str
    file: str
    line: int
    sink: str
    flow: Flow

    @property
    def key(self):
        return self.vuln, self.file, self.line, self.flow.param, self.flow.safe, self.flow.weak


@dataclass
class Summary:
    returns: Val | None = None
    sinks: dict = field(default_factory=dict)

    @property
    def signature(self):
        value = self.returns
        returned = (frozenset(f.key for f in value.flows), value.const, value.kind) if value else None
        return returned, frozenset(self.sinks)


@dataclass
class Hit:
    """A possible finding, before scoring."""

    vuln: str
    file: str
    line: int
    sink: str
    evidence: str
    flow: Flow | None = None
    message: str = ""
    protections: list[str] = field(default_factory=list)
    owner: str = ""                       # function that contains it
    params: frozenset[int] = frozenset()  # parameters of `owner` it depends on


class FlowAnalyzer:
    def __init__(self, project: Project, should_stop=lambda: False):
        self.project = project
        self.should_stop = should_stop
        self.summaries: dict[str, Summary] = {name: Summary() for name in project.functions}
        self.class_values: dict[tuple[str, str], Val] = {}
        self.constructor_values: dict[tuple[str, str], tuple[Flow, ...]] = {}
        self.module_env: dict[str, dict[str, Val]] = {}
        self.calls: dict[str, dict[int, list[Val]]] = {}   # function -> {parameter: values it was given}
        self.hits: dict[tuple[str, int, str], Hit] = {}
        self.patterns: dict[tuple[str, int, str], Hit] = {}  # risky code without proof of untrusted data

    def run(self) -> list[Hit]:
        before = None
        for _ in range(MAX_ROUNDS):
            self.hits, self.patterns, self.calls = {}, {}, {}
            for module in self.project.modules:
                if self.should_stop():
                    return []
                Walker(self, module, None).run_module()
                for function in module.functions:
                    Walker(self, module, function).run_function()
            now = (
                {name: s.signature for name, s in self.summaries.items()},
                {key: frozenset(f.key for f in v.flows) for key, v in self.class_values.items()},
            )
            if now == before:
                break
            before = now
        for key, pattern in self.patterns.items():
            known = self.hits.get(key)
            if (known is None or known.evidence == LIKELY_FALSE) and not self._harmless_callers(pattern):
                self.hits[key] = pattern
        return [hit for hit in self.hits.values() if not self._repeated(hit)]

    def _repeated(self, hit: Hit) -> bool:
        """`if os.path.exists(p): open(p)` is one problem, not two. The same goes for a token that is
        reported where it is made and again where it is stored."""
        if hit.vuln == "random" and hit.flow:
            return any(other.vuln == "random" and other.flow and other.flow.origin == hit.flow.origin
                       and len(other.flow.steps) < len(hit.flow.steps) for other in self.hits.values())
        return ONLY_EXISTS in hit.protections and any(
            other.vuln == "path" and other.file == hit.file and other.flow and ONLY_EXISTS not in other.protections
            and other.flow.origin == hit.flow.origin for other in self.hits.values())

    def _harmless_callers(self, hit: Hit) -> bool:
        """A risky pattern is fine when every caller passes fixed text or a checked value."""
        calls = self.calls.get(hit.owner)
        if not calls or not hit.params:
            return False
        return all(value.const or value.flows and all(f.safe_reasons(hit.vuln) for f in value.flows)
                   for parameter in hit.params for value in calls.get(parameter, ()))

    def add(self, hit: Hit) -> None:
        key = (hit.file, hit.line, hit.vuln)
        old = self.hits.get(key)
        if old is None or self._better(hit, old):
            self.hits[key] = hit

    @staticmethod
    def _better(new: Hit, old: Hit) -> bool:
        if RANK[new.evidence] != RANK[old.evidence]:
            return RANK[new.evidence] < RANK[old.evidence]
        if (new.flow is None) != (old.flow is None):
            return new.flow is not None
        return bool(new.flow) and len(new.flow.steps) < len(old.flow.steps)


class Walker:
    """Reads one function (or the top level of one file)."""

    def __init__(self, analyzer: FlowAnalyzer, module: Module, function: Function | None):
        self.a = analyzer
        self.module = module
        self.function = function
        self.env: dict[str, Val] = {}
        self.returns: Val | None = None
        self.exits: list[list[dict]] = []      # what was known at each break/continue, per loop

    # === Starting points =======================================================
    def run_module(self) -> None:
        self.block(self.module.tree.body)
        self.a.module_env[self.module.name] = self.env

    def run_function(self) -> None:
        function = self.function
        for index, name in enumerate(function.params):
            if index == 0 and function.is_method:
                continue
            self.env[name] = self.parameter(index, name)
        for extra in (function.node.args.vararg, function.node.args.kwarg):
            if extra:
                self.env[extra.arg] = UNKNOWN
        self.block(function.node.body)
        summary = self.a.summaries[function.full]
        summary.returns = self.returns

    def parameter(self, index: int, name: str) -> Val:
        function, framework = self.function, self.module.framework
        node = function.node
        every = node.args.posonlyargs + node.args.args + node.args.kwonlyargs
        annotation = ast.unparse(every[index].annotation) if every[index].annotation else ""
        start = Step(self.module.source.rel, node.lineno, self.code(node.lineno), "")

        if function.route is not None and framework == "flask":
            match = re.search(r"<(?:(\w+)(?:\([^)]*\))?:)?" + re.escape(name) + ">", function.route)
            if match:
                kind = match.group(1) or "string"
                flow = Flow("web", f"{name} (from the address)",
                            (replace(start, label=f"Untrusted data enters: `{name}` from the page address"),))
                if kind in ("int", "float", "uuid"):
                    return Val((flow.add_safe(f"the route only accepts <{kind}:{name}>"),), const=True)
                if kind == "string":
                    flow = flow.add_weak("this kind of route value cannot contain /", "path")
                return Val((flow,))
        if function.route is not None and framework == "fastapi" and "Depends" not in ast.unparse(node.args):
            if annotation.split("|")[0].strip() in T.NUMBER_TYPES:
                return CONST
            if "Request" not in annotation and "Session" not in annotation and name != "request":
                return Val((Flow("web", f"{name} (request parameter)",
                                 (replace(start, label=f"Untrusted data enters: request parameter `{name}`"),)),))
        first = function.params[1 if function.is_method else 0: 2 if function.is_method else 1]
        if framework == "django" and first == ["request"] and name != "request":
            flow = Flow("web", f"{name} (from the address)",
                        (replace(start, label=f"Untrusted data enters: `{name}` from the page address"),))
            return Val((flow.add_weak("the URL pattern in urls.py may limit this value"),))
        return Val((Flow("param", name, param=index),))

    # === Small helpers =========================================================
    def code(self, line: int) -> str:
        lines = self.module.source.lines
        return lines[line - 1].strip()[:200] if 0 < line <= len(lines) else ""

    def step(self, node: ast.AST, label: str) -> Step:
        return Step(self.module.source.rel, node.lineno, self.code(node.lineno), label)

    def full_name(self, name: str) -> str:
        """Expand `sp.run` to `subprocess.run` using the imports of this file."""
        first, dot, rest = name.partition(".")
        if first in self.env and first not in self.module.aliases:
            return name
        return self.module.aliases.get(first, first) + dot + rest

    def project_name(self, node: ast.AST) -> str | None:
        """The project function or class that this expression refers to."""
        name = dotted(node)
        if not name:
            return None
        project, function = self.a.project, self.function
        first, _, rest = name.partition(".")
        if first == "self" and rest and "." not in rest and function and function.cls:
            return self._find_method(function.cls, rest)
        if rest and "." not in rest and first != "self":
            owner = self.lookup(first).cls               # also finds objects made at the top of a file
            if owner in project.classes:
                return self._find_method(owner, rest)
        if first == "self" and rest.count(".") == 1 and function:
            attribute, method = rest.split(".")
            owner = self.lookup(f"self.{attribute}").cls
            if owner in project.classes:
                return self._find_method(owner, method)
        if function and not rest and f"{function.full}.{name}" in project.functions:
            return f"{function.full}.{name}"
        local = f"{self.module.name}.{name}"
        if first not in self.module.aliases:
            return local if local in project.functions or local in project.classes else None
        return project.find(self.full_name(name))

    def _find_method(self, cls: str, method: str, depth: int = 0) -> str | None:
        project = self.a.project
        if f"{cls}.{method}" in project.functions:
            return f"{cls}.{method}"
        if depth < 5 and cls in project.classes:
            for base in project.classes[cls].bases:
                name = dotted(base)
                parent = project.find(self.full_name(name)) or project.find(f"{cls.rpartition('.')[0]}.{name}")
                found = self._find_method(parent, method, depth + 1) if parent else None
                if found:
                    return found
        return None

    def lookup(self, key: str) -> Val:
        if key in self.env:
            return self.env[key]
        first, _, rest = key.partition(".")
        if first == "self" and rest and self.function and self.function.cls:
            return self.a.class_values.get((self.function.cls, rest), UNKNOWN)
        module_values = self.a.module_env.get(self.module.name, {})
        if key in module_values:
            return module_values[key]
        if first in self.module.aliases:
            owner, _, name = self.full_name(key).rpartition(".")
            for module_name, values in self.a.module_env.items():
                if owner and name in values and (module_name == owner or module_name.endswith("." + owner)
                                                 or owner.endswith("." + module_name)):
                    return values[name]
        return UNKNOWN

    # === Statements ============================================================
    def block(self, statements: list[ast.stmt]) -> bool:
        """Run statements in order. Returns True when the code cannot continue after them."""
        for statement in statements:
            handler = getattr(self, "s_" + type(statement).__name__, None)
            if handler and handler(statement):
                return True
        return False

    def s_Expr(self, node):
        self.eval(node.value)
        if isinstance(node.value, ast.Call):
            name = dotted(node.value.func)
            return name in T.STOPS or self.full_name(name) in T.STOPS

    def s_Assign(self, node):
        value = self.eval(node.value)
        value = replace(value, known=self.fold(node.value))
        for target in node.targets:
            self.bind(target, value)

    def s_AnnAssign(self, node):
        if node.value is not None:
            self.bind(node.target, self.eval(node.value))

    def s_AugAssign(self, node):
        old, new = self.eval(node.target), self.eval(node.value)
        if old.items is not None or new.items is not None:
            both = old.items is not None and new.items is not None and len(old.items) + len(new.items) < MAX_ITEMS
            result = list_val(old.items + new.items) if both else Val(merge_flows(old.flows, new.flows))
        else:
            result = join_text([old, new]) if isinstance(node.op, (ast.Add, ast.Mod)) else old
        self.bind(node.target, replace(result, known=None))

    def s_Return(self, node):
        value = self.eval(node.value) if node.value else CONST
        name = self.function.name if self.function else ""
        value = value.step(self.step(node, f"Returned by `{name}`"))
        if self.function and self.function.route is not None and self.module.framework == "flask":
            self.check_page(node, value)
        if must_be_secret(name):
            self.sink(node, "random", f"the result of `{name}`", value, risky=False)
        self.returns = value if self.returns is None else merge_vals(self.returns, value)
        return True

    def s_Raise(self, node):
        if node.exc:
            self.eval(node.exc)
        return True

    def s_Break(self, node):
        if self.exits:
            self.exits[-1].append(self.env)
        return True

    s_Continue = s_Break

    def s_Assert(self, node):
        self.eval(node.test)
        self.env, _ = self.refine(node.test, self.env)

    def s_Delete(self, node):
        for target in node.targets:
            self.env.pop(dotted(target), None)

    def s_If(self, node):
        self.eval(node.test)
        known = self.fold(node.test)
        if known is not None:                  # one side of this `if` can never run
            return self.block(node.body if known[0] else node.orelse)
        yes, no = self.refine(node.test, self.env)
        self.env = yes
        yes_stops = self.block(node.body)
        yes = self.env
        self.env = no
        no_stops = self.block(node.orelse)
        no = self.env
        if yes_stops and no_stops:
            return True
        self.env = no if yes_stops else yes if no_stops else merge_env(yes, no)

    def s_While(self, node):
        self.eval(node.test)
        start = self.env
        yes, no = self.refine(node.test, start)
        for _ in range(2):          # twice, so data from one round reaches the next
            self.env = dict(yes)
            yes = merge_env(yes, *self._loop_body(node.body))
        self.env = merge_env(no, yes)
        self.block(node.orelse)

    def s_For(self, node):
        items = self.eval(node.iter)
        start = self.env
        for _ in range(2):
            self.env = dict(start)
            self.bind(node.target, element_of(items))
            start = merge_env(start, *self._loop_body(node.body))
        self.env = start
        self.block(node.orelse)

    def _loop_body(self, body) -> list[dict]:
        """Run the body once. Returns every state in which the loop can go on or end."""
        self.exits.append([])
        stops = self.block(body)
        exits = self.exits.pop()
        return exits if stops else exits + [self.env]

    s_AsyncFor = s_For

    def s_With(self, node):
        for item in node.items:
            value = self.eval(item.context_expr)
            if item.optional_vars is not None:
                self.bind(item.optional_vars, value)
        return self.block(node.body)

    s_AsyncWith = s_With

    def s_Try(self, node):
        start = dict(self.env)
        stops = self.block(node.body)
        if not stops:
            stops = self.block(node.orelse)
        after_body = self.env
        ends = [] if stops else [after_body]
        for handler in node.handlers:
            self.env = merge_env(start, after_body)
            if handler.name:
                self.env[handler.name] = UNKNOWN
            if not self.block(handler.body):
                ends.append(self.env)
        self.env = merge_env(*ends) if ends else after_body
        return self.block(node.finalbody) or not ends

    s_TryStar = s_Try

    def s_Match(self, node):
        subject = self.eval(node.subject)
        start, ends = self.env, [self.env]
        known = self.fold(node.subject)
        if known is not None:
            for case in node.cases:
                answer = pattern_matches(case.pattern, known[0]) if case.guard is None else None
                if answer is None:
                    break                      # cannot tell, so look at every case below
                if answer:
                    return self.block(case.body)
        for case in node.cases:
            self.env = dict(start)
            for part in ast.walk(case.pattern):
                if isinstance(part, (ast.MatchAs, ast.MatchStar)) and part.name:
                    self.env[part.name] = subject
            if case.guard:
                self.eval(case.guard)
                self.env, _ = self.refine(case.guard, self.env)
            if not self.block(case.body):
                ends.append(self.env)
        self.env = merge_env(*ends)

    def s_ClassDef(self, node):
        cls = f"{self.function.full if self.function else self.module.name}.{node.name}"
        outer, self.env = self.env, dict(self.env)
        for statement in node.body:
            if isinstance(statement, (ast.Assign, ast.AnnAssign)) and statement.value is not None:
                value = self.eval(statement.value)
                targets = statement.targets if isinstance(statement, ast.Assign) else [statement.target]
                for target in targets:
                    if isinstance(target, ast.Name):
                        self.a.class_values.setdefault((cls, target.id), value)
        self.env = outer

    # === Storing values ========================================================
    def bind(self, target: ast.AST, value: Val) -> None:
        if isinstance(target, ast.Name):
            self._secret_sink(target, target.id, value)
            self.env[target.id] = value.step(self.step(target, f"Stored in `{target.id}`"))
        elif isinstance(target, (ast.Tuple, ast.List)):
            same = value.items is not None and len(value.items) == len(target.elts)
            for index, element in enumerate(target.elts):
                self.bind(element, value.items[index] if same else element_of(value))
        elif isinstance(target, ast.Starred):
            self.bind(target.value, value)
        elif isinstance(target, ast.Attribute):
            key = dotted(target)
            self._secret_sink(target, target.attr, value)
            value = value.step(self.step(target, f"Stored in `{key or target.attr}`"))
            if key:
                self.env[key] = value
            if key.startswith("self.") and key.count(".") == 1 and self.function and self.function.cls:
                self._remember_on_class(target.attr, value)
        elif isinstance(target, ast.Subscript):
            self.eval(target.slice)
            key = dotted(target.value)
            name = target.slice.value if isinstance(target.slice, ast.Constant) else ""
            if "session" in key.lower():
                self.sink(target, "random", "a value in the session", value, risky=False)
            else:
                self._secret_sink(target, str(name), value)
            if not key:
                return
            old, new = self.lookup(key), value.step(self.step(target, f"Stored in `{key}`"))
            if old.fields is not None and isinstance(target.slice, ast.Constant) and len(old.fields) < MAX_ITEMS:
                self.env[key] = dict_val({**dict(old.fields), name: new})
            elif new.flows or old.fields is not None:
                self.env[key] = Val(merge_flows(old.flows, new.flows), kind=old.kind, cls=old.cls)

    def _secret_sink(self, node, name: str, value: Val) -> None:
        if value.flows and must_be_secret(name):
            self.sink(node, "random", f"`{name}`", value, risky=False)

    def _remember_on_class(self, attribute: str, value: Val) -> None:
        slot = (self.function.cls, attribute)
        outside = tuple(f for f in value.flows if f.kind != "param")
        old = self.a.class_values.get(slot)
        fresh = replace(value, flows=outside)
        self.a.class_values[slot] = merge_vals(old, fresh) if old else fresh
        if self.function.name == "__init__":
            passed = tuple(f for f in value.flows if f.kind == "param")
            if passed:
                self.a.constructor_values[slot] = passed

    # === Expressions ===========================================================
    def eval(self, node: ast.AST | None) -> Val:
        if node is None:
            return CONST
        handler = getattr(self, "e_" + type(node).__name__, None)
        if handler:
            return handler(node)
        for child in ast.iter_child_nodes(node):      # still look inside for dangerous calls
            if isinstance(child, ast.expr):
                self.eval(child)
        return UNKNOWN

    def e_Constant(self, node):
        if node.value in T.SHELL_NAMES:
            return Val(const=True, text=node.value, prefix=node.value, kind="shell")
        if isinstance(node.value, (str, bytes)):
            text = node.value if isinstance(node.value, str) else node.value.decode("latin-1")
            return Val(const=True, text=text, prefix=text, sql=bool(SQL_WORDS.search(text)))
        return Val(const=True, text=str(node.value) if isinstance(node.value, (int, float)) else None)

    def e_Name(self, node):
        return self.lookup(node.id)

    def e_JoinedStr(self, node):
        return join_text([self.eval(part) for part in node.values]) if node.values else CONST

    def e_FormattedValue(self, node):
        value = self.eval(node.value)
        spec = ast.unparse(node.format_spec) if node.format_spec else ""
        if re.search(r"[dfeg]'$", spec):
            return replace(value.map(lambda f: f.add_safe("formatted as a number")), const=True)
        return value

    def e_BinOp(self, node):
        left, right = self.eval(node.left), self.eval(node.right)
        if isinstance(node.op, ast.Add):
            if left.items is not None and right.items is not None:
                return list_val(left.items + right.items)
            return join_text([left, right])
        if isinstance(node.op, ast.Mod) and (left.text is not None or left.sql or left.built):
            pieces = list(right.items) if right.items is not None else [right]
            return join_text(self._fill(left, pieces))
        if isinstance(node.op, ast.Mult):
            words = left if left.text is not None else right
            return Val(words.flows, const=words.const)
        if isinstance(node.op, ast.Div):               # pathlib: folder / name
            return replace(join_text([left, right]), cls="pathlib.Path")
        return Val(merge_flows(left.flows, right.flows), const=left.const and right.const)

    @staticmethod
    def _fill(template: Val, pieces: list[Val]) -> list[Val]:
        """Split "https://%s/x" so the fixed start of the text is still known."""
        if template.text is None:
            return [template, *pieces]
        head = re.split(r"%[sdr(]|\{", template.text, maxsplit=1)[0]
        rest = template.text[len(head):]
        return [Val(const=True, text=head, prefix=head, sql=template.sql), *pieces,
                Val(const=True, text=rest, prefix=rest)]

    def e_BoolOp(self, node):
        values = []
        outer = self.env
        for part in node.values:
            values.append(self.eval(part))
            yes, no = self.refine(part, self.env)
            self.env = yes if isinstance(node.op, ast.And) else no
        self.env = {**outer, **{k: v for k, v in self.env.items() if k not in outer}}
        result = values[0]
        for value in values[1:]:
            result = merge_vals(result, value)
        return result

    def e_Compare(self, node):
        self.eval(node.left)
        for part in node.comparators:
            self.eval(part)
        return CONST

    def e_UnaryOp(self, node):
        value = self.eval(node.operand)
        return CONST if isinstance(node.op, ast.Not) else value

    def e_IfExp(self, node):
        self.eval(node.test)
        known = self.fold(node.test)
        if known is not None:
            return self.eval(node.body if known[0] else node.orelse)
        outer = self.env
        yes, no = self.refine(node.test, outer)
        self.env = yes
        first = self.eval(node.body)
        self.env = no
        second = self.eval(node.orelse)
        self.env = outer
        return merge_vals(first, second)

    def e_NamedExpr(self, node):
        value = self.eval(node.value)
        self.bind(node.target, value)
        return value

    def e_Await(self, node):
        return self.eval(node.value)

    e_Starred = e_YieldFrom = e_Await

    def e_Yield(self, node):
        value = self.eval(node.value)
        self.returns = value if self.returns is None else merge_vals(self.returns, value)
        return UNKNOWN

    def e_Lambda(self, node):
        self.eval(node.body)
        return UNKNOWN

    def e_List(self, node):
        return list_val(tuple(self.eval(e) for e in node.elts), "json")

    def e_Tuple(self, node):
        return list_val(tuple(self.eval(e) for e in node.elts))

    e_Set = e_Tuple

    def e_Dict(self, node):
        values = [self.eval(v) for v in node.values]
        for key in node.keys:
            if key is not None:
                self.eval(key)
        if all(isinstance(k, ast.Constant) for k in node.keys) and len(values) < MAX_ITEMS:
            return dict_val({k.value: v for k, v in zip(node.keys, values)})
        return Val(merge_flows(*(v.flows for v in values)), const=all(v.const for v in values), kind="json")

    def _comprehension(self, node, *results):
        outer, self.env = self.env, dict(self.env)
        for generator in node.generators:
            self.bind(generator.target, element_of(self.eval(generator.iter)))
            for condition in generator.ifs:
                self.eval(condition)
                self.env, _ = self.refine(condition, self.env)
        values = [self.eval(r) for r in results]
        self.env = outer
        return Val(merge_flows(*(v.flows for v in values)), const=all(v.const for v in values))

    def e_ListComp(self, node):
        return self._comprehension(node, node.elt)

    e_SetComp = e_GeneratorExp = e_ListComp

    def e_DictComp(self, node):
        return self._comprehension(node, node.key, node.value)

    def e_Attribute(self, node):
        source = self.source(node)
        if source:
            return source
        key = dotted(node)
        if key:
            if key in self.env:
                return self.env[key]
            if key.startswith("self.") or key.split(".")[0] in self.module.aliases:
                known = self.lookup(key)
                if known is not UNKNOWN:
                    return known
            if self.full_name(key) == "sys.argv":
                return self.new_source(node, "local", "sys.argv")
        value = self.eval(node.value)
        if value.kind == "urlparts" and node.attr not in ("hostname", "netloc", "scheme"):
            return replace(value, kind="")
        return Val(value.flows, kind=value.kind if value.kind in ("urlparts", "upload") else "", cls="")

    def e_Subscript(self, node):
        self.eval(node.slice)
        if self.source(node.value):
            return self.new_source_like(node, self.source(node.value))
        value = self.eval(node.value)
        if value.items is not None and isinstance(node.slice, ast.Constant) and isinstance(node.slice.value, int):
            if -len(value.items) <= node.slice.value < len(value.items):
                return value.items[node.slice.value]
        if value.fields is not None and isinstance(node.slice, ast.Constant):
            entry = dict(value.fields).get(node.slice.value)
            if entry is not None:
                return entry
        return replace(element_of(value), kind=value.kind if value.kind == "urlparts" else "")

    # === Sources ===============================================================
    def source(self, node: ast.AST) -> Val | None:
        """Is this expression request.args, request.form and so on?"""
        if not isinstance(node, ast.Attribute) or node.attr not in T.SOURCE_ATTRS:
            return None
        owner = dotted(node.value)
        if owner != "request" and not owner.endswith(".request"):
            return None
        if self.full_name(owner).startswith(("urllib", "requests")):
            return None
        value = self.new_source(node, "web", node.attr)
        if node.attr in T.STRUCTURED_SOURCES:
            value = value.map(lambda f: replace(f, structured=True))
        return replace(value, kind="upload") if node.attr in T.UPLOAD_SOURCES else value

    def new_source(self, node, kind: str, attribute: str = "") -> Val:
        label = ast.unparse(node)
        label = label if len(label) <= 70 else label[:67] + "..."
        text = "Untrusted data enters" if kind == "web" else "Data typed by the local user enters"
        flow = Flow(kind, label, (self.step(node, f"{text}: {label}"),))
        if label.endswith(("request.path", "request.full_path", "request.get_full_path()", "request.path_info")):
            flow = flow.add_safe("the address stays on this site", "redirect")
        elif label.endswith(("request.referrer", "HTTP_REFERER')", "user_agent")):
            flow = flow.add_weak("another website cannot easily choose this header", "redirect", "xss")
        if kind != "web":
            return Val((flow,))
        known = self.env.get("@" + label)          # the same input on another line: a check done before still counts
        if known is None:
            self.env["@" + label] = Val((flow,))
            return Val((flow,))
        return Val(tuple(replace(f, steps=flow.steps) for f in known.flows))

    def new_source_like(self, node, source: Val) -> Val:
        fresh = self.new_source(node, "web")
        structured = any(f.structured for f in source.flows)
        return replace(fresh.map(lambda f: replace(f, structured=structured)), kind=source.kind)

    # === Conditions ============================================================
    def refine(self, test: ast.expr, env: dict) -> tuple[dict, dict]:
        """What is known after `if test:` is true, and after it is false."""
        yes, no = dict(env), dict(env)
        if isinstance(test, ast.UnaryOp) and isinstance(test.op, ast.Not):
            inner_yes, inner_no = self.refine(test.operand, env)
            return inner_no, inner_yes
        if isinstance(test, ast.BoolOp):
            is_and = isinstance(test.op, ast.And)
            together, others = dict(env), []
            for part in test.values:
                part_yes, part_no = self.refine(part, together)
                together, other = (part_yes, part_no) if is_and else (part_no, part_yes)
                others.append(other)
            either = merge_env(*others)
            return (together, either) if is_and else (either, together)
        if isinstance(test, ast.Compare) and len(test.ops) == 1:
            self._refine_compare(test, yes, no)
        elif isinstance(test, ast.Call):
            self._refine_call(test, yes)
        return yes, no

    def _refine_compare(self, test, yes: dict, no: dict) -> None:
        how, left, right = test.ops[0], test.left, test.comparators[0]
        if isinstance(how, (ast.In, ast.NotIn)):
            good = yes if isinstance(how, ast.In) else no
            left_value, right_value = self.eval(left), self.eval(right)
            if left_value.flows and not right_value.flows and right_value.text is None:
                self._checked(good, left, left_value, "compared with a list of allowed values")
            elif right_value.flows and left_value.text is not None:
                key, text = variable(right), left_value.text
                contains, rejects = (yes, no) if isinstance(how, ast.In) else (no, yes)
                if not key:
                    return
                self._mark(contains, key, "weak", f"only checks that the text contains {text!r}")
                if text in ("'", '"'):
                    self._mark(rejects, key, "safe", "quotes are rejected", ("xpath",))
                elif text == "..":
                    self._mark(rejects, key, "safe", "the text .. is rejected", (NO_DOTS,))
                if re.search(r"\.\.|/|\\|'|\"|;|<", text):
                    self._mark(rejects, key, "weak", f"only rejects text that contains {text!r}")
        elif isinstance(how, (ast.Eq, ast.NotEq)):
            good = yes if isinstance(how, ast.Eq) else no
            for side, other in ((left, right), (right, left)):
                value = self.eval(side)
                if value.flows and self.eval(other).const:
                    self._checked(good, side, value, "compared with one fixed value")

    def _checked(self, env: dict, node: ast.AST, value: Val, reason: str) -> None:
        if value.kind == "urlparts":
            for flow in value.flows:
                self._mark_origin(env, flow.origin, f"host name {reason}", ("ssrf", "redirect"))
            return
        key = variable(node)
        if key:
            self._mark(env, key, "safe", reason)
        else:
            for flow in value.flows:
                self._mark_origin(env, flow.origin, "only a part of the value is checked", None)

    def _refine_call(self, test: ast.Call, yes: dict) -> None:
        name = self.full_name(dotted(test.func)) if dotted(test.func) else ""
        last = name.rpartition(".")[2]
        if last in T.CHECKERS and test.args:
            reason, vulns = T.CHECKERS[last]
            for flow in self.eval(test.args[0]).flows:
                self._mark_origin(yes, flow.origin, reason, vulns)
            return
        if name in ("re.match", "re.fullmatch", "re.search") and len(test.args) >= 2:
            pattern, key = self.eval(test.args[0]).text, variable(test.args[1])
            if key and pattern is not None and strict_pattern(pattern, name):
                self._mark(yes, key, "safe", f"must match the strict pattern {pattern}")
            elif key:
                self._mark(yes, key, "weak", "checked with a regular expression that may be too loose")
            return
        if isinstance(test.func, ast.Attribute):
            method, owner = test.func.attr, test.func.value
            value = self.eval(owner)
            key = variable(owner)
            if method in T.STRICT_TEXT_CHECKS and key:
                self._mark(yes, key, "safe", f"checked with {method}()")
                return
            if method in ("startswith", "is_relative_to") and value.flows:
                self._refine_start(yes, key, value, self.eval(test.args[0]) if test.args else UNKNOWN)
                return
            if method == "endswith" and key:
                self._mark(yes, key, "weak", "only the end of the text is checked")
                return
        shown = dotted(test.func)
        if isinstance(test.func, ast.Attribute) and self.eval(test.func.value).flows:
            return                              # request.form.get(name) is not a check of `name`
        for argument in test.args:
            key = variable(argument)
            if key and shown and self.eval(argument).flows and shown not in ("isinstance", "len", "bool"):
                self._mark(yes, key, "weak", f"checked by `{shown}`, which the scanner cannot judge")

    def _refine_start(self, env: dict, key: str | None, value: Val, start: Val) -> None:
        if value.kind == "realpath":
            for flow in value.flows:
                self._mark_origin(env, flow.origin, "the real path must stay inside a fixed folder", ("path",))
        if not key:
            return
        text = start.text or ""
        if re.match(r"https?://[^/]+/", text):
            self._mark(env, key, "safe", f"must start with {text}", ("ssrf", "redirect"))
        elif text.startswith("http"):
            self._mark(env, key, "weak", f"only has to start with {text}, so {text}.evil.example also passes",
                       ("ssrf", "redirect"))
        elif text == "/":
            self._mark(env, key, "weak", "only has to start with /, so //evil.example also passes", ("redirect",))
        elif value.kind != "realpath":
            self._mark(env, key, "weak", "only the start of the text is checked")

    @staticmethod
    def _mark(env: dict, key: str, how: str, reason: str, vulns=()) -> None:
        value = env.get(key)
        if value is not None and value.flows:
            env[key] = value.map(lambda f: f.add_safe(reason, *vulns) if how == "safe" else f.add_weak(reason, *vulns))

    @staticmethod
    def _mark_origin(env: dict, origin, reason: str, vulns) -> None:
        """Mark every variable that came from the same input. vulns=None means "weak"."""
        def change(flow: Flow) -> Flow:
            if flow.origin != origin:
                return flow
            return flow.add_weak(reason) if vulns is None else flow.add_safe(reason, *vulns)
        for key, value in env.items():
            if any(f.origin == origin for f in value.flows):
                env[key] = value.map(change)

    # === Calls =================================================================
    def e_Call(self, node: ast.Call) -> Val:
        name = dotted(node.func)
        full = self.full_name(name) if name else ""
        last = node.func.attr if isinstance(node.func, ast.Attribute) else full.rpartition(".")[2]
        receiver = self.eval(node.func.value) if isinstance(node.func, ast.Attribute) else UNKNOWN
        args = [self.eval(a) for a in node.args]
        kwargs = {k.arg: self.eval(k.value) for k in node.keywords}

        direct = self._source_call(node, kwargs)
        if direct is not None:
            return direct
        target = self.project_name(node.func)
        if target:
            return self.call_project(node, target, args, kwargs)
        if full.startswith("random.") and last not in ("SystemRandom", "seed", "shuffle") and full.count(".") == 1:
            return Val((Flow("random", full, (self.step(node, f"A predictable value is made with `{full}`"),)),))
        guessed = self._guess_method(node, last, receiver, args, kwargs)
        if guessed is not None:
            return guessed

        self.check_sinks(node, name, full, last, receiver, args, kwargs)
        return self.result_of(node, name, full, last, receiver, args, kwargs)

    def _source_call(self, node, kwargs) -> Val | None:
        function = node.func
        if isinstance(function, ast.Attribute):
            if function.attr in T.GETTERS and self.source(function.value):
                value = self.new_source_like(node, self.source(function.value))
                for keyword in node.keywords:
                    if keyword.arg == "type" and dotted(keyword.value) in T.NUMBER_TYPES:
                        return Val(value.map(lambda f: f.add_safe("converted to a number")).flows, const=True)
                return value
            if self.source(function):
                return self.new_source_like(node, self.source(function))
        elif isinstance(function, ast.Name) and function.id == "input" and "input" not in self.env:
            return self.new_source(node, "local")
        return None

    def _guess_method(self, node, last: str, receiver: Val, args, kwargs) -> Val | None:
        """`thing.work(x)` when the type of `thing` is unknown: use the project methods called `work`."""
        if not isinstance(node.func, ast.Attribute) or last in T.COMMON_METHODS or receiver.cls:
            return None
        if dotted(node.func).split(".")[0] in self.module.aliases or not any(
                v.flows for v in (*args, *kwargs.values())):
            return None
        names = self.a.project.methods.get(last, ())
        if not 0 < len(names) <= 3:
            return None
        result = None
        for name in names:
            value = self.call_project(node, name, args, kwargs)
            result = value if result is None else merge_vals(result, value)
        return result

    # --- calling our own functions ---------------------------------------------
    def call_project(self, node, target: str, args: list[Val], kwargs: dict) -> Val:
        project = self.a.project
        cls = ""
        if target in project.classes:
            cls = target
            target = self._find_method(target, "__init__") or ""
            if not target:
                return Val(cls=cls)
        function, summary = project.functions[target], self.a.summaries[target]
        given = self._match_arguments(node, function, args, kwargs, cls)

        seen = self.a.calls.setdefault(target, {})
        for index in range(len(function.params)):
            if index in given:
                seen.setdefault(index, []).append(given[index])

        def passed(value: Val, index: int) -> Val:
            return value.step(self.step(node, f"Passed to `{function.name}` as `{function.params[index]}`"))

        for sink in list(summary.sinks.values()):
            value = given.get(sink.flow.param)
            if value is None:
                continue
            for flow in passed(value, sink.flow.param).flows:
                if sink.vuln == "nosqli" and "$where" not in sink.sink and not (
                        flow.structured or flow.kind == "param"):
                    continue          # plain text cannot carry an operator such as {"$ne": ""}
                self.hit(sink.vuln, sink.file, sink.line, sink.sink, [extend(flow, sink.flow)])

        if cls:
            for (owner, attribute), flows in list(self.a.constructor_values.items()):
                if owner != function.cls:
                    continue
                arriving = [extend(f, own) for own in flows if own.param in given
                            for f in passed(given[own.param], own.param).flows if f.kind != "param"]
                if arriving:
                    slot = (owner, attribute)
                    old = self.a.class_values.get(slot, UNKNOWN)
                    self.a.class_values[slot] = replace(old, flows=merge_flows(old.flows, arriving), const=False)
            return Val(cls=cls)

        result = summary.returns
        if result is None:
            return UNKNOWN
        flows = [f for f in result.flows if f.kind != "param"]
        own = [f for f in result.flows if f.kind == "param"]
        for inner in own:
            if inner.param in given:
                flows += [extend(f, inner) for f in passed(given[inner.param], inner.param).flows]
        all_fixed = bool(own) and all(given.get(f.param, CONST).const for f in own) and all(
            f.kind == "param" for f in result.flows)
        return replace(result, flows=merge_flows(flows), const=result.const or all_fixed, items=None)

    @staticmethod
    def _match_arguments(node, function: Function, args, kwargs, cls) -> dict[int, Val]:
        called_on_class = isinstance(node.func, ast.Attribute) and dotted(node.func.value) == function.cls.split(".")[-1]
        offset = 1 if function.is_method and (cls or not called_on_class) else 0
        given: dict[int, Val] = {}
        for position, value in enumerate(args):
            if position < len(node.args) and isinstance(node.args[position], ast.Starred):
                for index in range(position + offset, len(function.params)):
                    given[index] = element_of(value)
                break
            if position + offset < len(function.params):
                given[position + offset] = value
        for name, value in kwargs.items():
            if name in function.params:
                given[function.params.index(name)] = value
            elif name is None:
                for index in range(offset, len(function.params)):
                    given.setdefault(index, element_of(value))
        return given

    # --- library functions -------------------------------------------------------
    def result_of(self, node, name, full, last, receiver: Val, args: list[Val], kwargs: dict) -> Val:
        everything = merge_flows(*(a.flows for a in args), *(k.flows for k in kwargs.values()))
        first = args[0] if args else UNKNOWN

        if full in T.NUMBER_TYPES or full in ("len", "ord", "hash", "round", "abs"):
            return Val(tuple(f.add_safe("converted to a number") for f in everything), const=True)
        if full in T.PROTECTIONS or last in ("secure_filename", "safe_join"):
            reason, vulns = T.PROTECTIONS.get(full, (f"cleaned with {last}", ("path",)))
            return Val(tuple(f.add_safe(reason, *vulns) for f in everything))
        if last == "escape" and full not in ("re.escape",) and everything:
            return Val(tuple(f.add_safe("escaped with escape()", "xss") for f in everything))
        if last in T.HASHES or full.startswith(("hashlib.", "hmac.")):
            return Val(tuple(f.add_safe("replaced by its hash") for f in merge_flows(everything, receiver.flows)))
        if full in T.RETURNS_NOTHING_USEFUL or last == "url_for":
            return CONST
        if last in T.JSON_RESPONSES:
            return Val(kind="json")
        if last in T.TEMPLATE_RESPONSES:
            return Val(kind="template")
        if last in T.SINKS_BY_LAST_NAME and last not in ("Markup", "mark_safe", "from_string"):
            return Val(kind="redirect" if "edirect" in last else "template")
        if last in ("Markup", "mark_safe"):
            return Val()                                     # already reported here
        if full in T.HTTP_SESSIONS or full in ("pathlib.Path", "pathlib.PurePath"):
            joined = join_text(args) if args else UNKNOWN
            return Val(joined.flows, const=joined.const, prefix=joined.prefix,
                       cls="pathlib.Path" if "pathlib" in full else full)
        if full in T.REAL_PATHS:
            return Val(first.flows, const=first.const, kind="realpath")
        if full in T.URL_PARSERS:
            return Val(first.flows, kind="urlparts")
        if full == "re.sub" and len(args) >= 3:
            pattern = args[0].text or ""
            if re.fullmatch(r"\[\^[\w\\\-. ]+\][+*]?", pattern):
                return args[2].map(lambda f: f.add_safe(f"every character outside {pattern} is removed"))
            return args[2].map(lambda f: f.add_weak("some characters are removed with a regular expression"))
        if full in ("os.path.join", "urllib.parse.urljoin"):
            joined = join_text(args)
            # A user value that starts with / or http:// replaces everything before it.
            return Val(merge_flows(*(a.flows for a in args)), const=joined.const)
        if full in ("io.StringIO", "io.BytesIO"):
            return Val(everything, const=all(a.const for a in args), cls="io")
        if full in T.PASS_THROUGH:
            kind = "json" if full == "dict" else ""
            joined = join_text(args) if len(args) == 1 and full in ("str", "bytes", "repr") else None
            if full in ("str", "os.fspath") and first.kind == "realpath":
                return replace(joined or first, kind="realpath")
            return joined or Val(everything, const=all(a.const for a in args) and bool(args), kind=kind)
        if full == "sqlalchemy.text" or full == "sqlalchemy.sql.text":
            return UNKNOWN

        if isinstance(node.func, ast.Attribute):
            return self._method_result(node, last, full, receiver, args, kwargs, everything)
        if name and everything and full not in T.SINKS and not name[0].isupper():
            shown = name
            return Val(tuple(f.add_weak(f"goes through `{shown}`, which is not part of this project")
                             for f in everything))
        return UNKNOWN

    def _method_result(self, node, last, full, receiver: Val, args, kwargs, everything) -> Val:
        if last == "format" and (receiver.text is not None or receiver.built or receiver.sql):
            return join_text(self._fill(receiver, args + list(kwargs.values())))
        if last == "join" and args:
            element = element_of(args[0])
            return join_text([Val(const=True, text=receiver.text or "", sql=receiver.sql), element, element])
        key = dotted(node.func.value)
        if last == "get" and receiver.fields is not None and node.args and isinstance(node.args[0], ast.Constant):
            entry = dict(receiver.fields).get(node.args[0].value)
            return entry if entry is not None else merge_vals(args[1] if len(args) > 1 else CONST, element_of(receiver))
        if receiver.items is not None and key in self.env and last in ("append", "pop", "insert", "sort", "reverse",
                                                                       "remove", "clear"):
            return self._change_list(node, last, key, receiver, args)
        if last in ("append", "add", "extend", "insert", "update", "setdefault", "appendleft", "set", "put", "push") \
                or last == "write" and receiver.cls == "io":
            if key and key in self.env:
                old = self.env[key]
                self.env[key] = Val(merge_flows(old.flows, everything), kind=old.kind, cls=old.cls,
                                    const=old.const and all(a.const for a in args))
            return UNKNOWN
        if last in T.NUMBER_METHODS:
            return CONST
        if last == "resolve" and receiver.cls == "pathlib.Path":
            return replace(receiver, kind="realpath")
        if receiver.flows or receiver.const:
            if last == "get" and not receiver.flows:       # looking something up in a fixed table
                return merge_vals(element_of(receiver), args[1] if len(args) > 1 else CONST)
            flows = merge_flows(receiver.flows, everything if last == "replace" else ())
            if last in ("replace", "translate", "strip", "lstrip", "rstrip") and args:
                removed = args[0].text
                shown = f"only the text {removed} is replaced" if removed else "some characters are replaced"
                flows = tuple(f.add_weak(shown) for f in flows)
                if last == "replace" and removed in ("'", '"'):
                    flows = tuple(f.add_safe("quotes are escaped", "xpath") for f in flows)
            if last in ("hexdigest", "digest"):
                flows = tuple(f.add_safe("replaced by its hash") for f in flows)
            const = receiver.const and all(a.const for a in args)
            return Val(flows, const=const, sql=receiver.sql, built=receiver.built,
                       kind=receiver.kind if receiver.kind in ("urlparts", "upload") else "", cls=receiver.cls)
        first = dotted(node.func).split(".")[0]
        is_module_function = first in self.module.imports and dotted(node.func).count(".") == 1
        if everything and is_module_function and full not in T.SINKS and full not in T.DESERIALIZERS:
            return Val(tuple(f.add_weak(f"goes through `{full}`, which is not part of this project")
                             for f in everything))
        return UNKNOWN

    def _change_list(self, node, last, key, old: Val, args) -> Val:
        items, result = list(old.items), CONST
        position = node.args[0] if node.args else ast.Constant(-1)
        if last == "append" and len(args) == 1 and len(items) < MAX_ITEMS:
            items.append(args[0].step(self.step(node, f"Added to `{key}`")))
        elif last == "pop" and isinstance(position, ast.Constant) and isinstance(position.value, int) \
                and -len(items) <= position.value < len(items):
            result = items.pop(position.value)
        elif last == "insert" and len(args) == 2 and isinstance(position, ast.Constant) and len(items) < MAX_ITEMS:
            items.insert(position.value, args[1].step(self.step(node, f"Added to `{key}`")))
        else:
            flows = merge_flows(old.flows, *(a.flows for a in args))
            self.env[key] = Val(flows, const=old.const and all(a.const for a in args), kind=old.kind)
            return element_of(old)
        self.env[key] = list_val(tuple(items), old.kind)
        return result

    # === Constants =============================================================
    def fold(self, node: ast.AST) -> tuple | None:
        """The value of an expression made of local constants, as (value,). None when it is not known.

        Only constants from the same function count. A setting such as DEBUG = False at the top of a
        file may be changed later, so code that depends on it is still checked.
        """
        if isinstance(node, ast.Constant):
            return (node.value,)
        if isinstance(node, ast.Name) and self.function:
            return self.env[node.id].known if node.id in self.env else None
        if isinstance(node, ast.UnaryOp):
            value = self.fold(node.operand)
            if value and isinstance(node.op, ast.Not):
                return (not value[0],)
            return (-value[0],) if value and isinstance(node.op, ast.USub) and isinstance(value[0], int) else None
        if isinstance(node, ast.BinOp):
            left, right, change = self.fold(node.left), self.fold(node.right), FOLD.get(type(node.op))
        elif isinstance(node, ast.Compare) and len(node.ops) == 1:
            left, right, change = self.fold(node.left), self.fold(node.comparators[0]), FOLD.get(type(node.ops[0]))
        elif isinstance(node, ast.Subscript) and isinstance(node.slice, ast.Constant):
            left, right, change = self.fold(node.value), (node.slice.value,), operator.getitem
        else:
            return None
        if left is None or right is None or change is None:
            return None
        # The scanned code may be hostile: "a" * 10**9 must not fill our memory.
        if any(isinstance(v, int) and abs(v) > 10**6 or isinstance(v, (str, bytes)) and len(v) > 1000
               for v in (left[0], right[0])):
            return None
        if change is operator.mul and not all(isinstance(v, (int, float)) for v in (left[0], right[0])):
            return None
        if change is operator.mod and isinstance(left[0], (str, bytes)):
            return None
        try:
            return (change(left[0], right[0]),)
        except (TypeError, ValueError, ArithmeticError, LookupError):
            return None

    # === Sinks =================================================================
    def check_sinks(self, node, name, full, last, receiver: Val, args, kwargs) -> None:
        def picked(positions, keywords) -> list[Val]:
            return [args[i] for i in positions if i < len(args)] + [kwargs[k] for k in keywords if k in kwargs]

        shown = name or last
        entry = T.SINKS.get(full)
        if entry is None and last in T.SINKS_BY_LAST_NAME and not receiver.flows:
            entry = T.SINKS_BY_LAST_NAME[last]
            if last == "Response" and self._not_html(node):
                entry = None
            if last == "from_string" and "env" not in name.lower() and "jinja" not in full:
                entry = None
        if entry:
            vuln, positions, keywords = entry
            for value in picked(positions, keywords):
                if vuln == "xss" and (value.kind in ("json", "template", "redirect") or self._not_html(node)):
                    continue
                if vuln == "path" and value.kind == "upload":
                    continue
                if vuln == "xss" and value.items and isinstance(node.args[0], ast.Tuple):
                    value = value.items[0]             # (body, headers): only the body is shown as HTML
                self.sink(node, vuln, shown, value)

        if full in ("os.path.exists", "os.path.isfile", "os.path.isdir", "os.path.getsize"):
            for value in args[:1]:
                self.sink(node, "path", shown, value.map(lambda f: f.add_weak(ONLY_EXISTS)), risky=False)
        elif full in T.SUBPROCESS_CALLS:
            self._check_subprocess(node, shown, args, kwargs)
        elif full.startswith(T.EXEC_PREFIXES):
            for value in args[:3]:
                self.sink(node, "cmdi", shown, value, risky=False)
        elif full in T.DESERIALIZERS or full in ("yaml.load", "yaml.load_all"):
            self._check_deserialize(node, full, shown, args, kwargs)
        elif full.startswith("lxml.etree.") and last in ("parse", "fromstring", "XML") and args:
            if len(args) == 1 and "parser" not in kwargs:
                self.sink(node, "xxe", shown, args[0].map(lambda f: f.add_weak(
                    "lxml 5 and newer block external entities by default, older versions do not")))

        if not isinstance(node.func, ast.Attribute):
            return
        if last in T.SQL_METHODS and args and full not in T.SINKS:
            owner = dotted(node.func.value).lower()
            if "executor" not in owner and "pool" not in owner:
                self.sink(node, "sqli", shown, args[0])
        elif last == "exec_command" and args:
            self.sink(node, "cmdi", shown, args[0])
        elif last == "save" and args:
            self.sink(node, "path", shown, args[0], risky=False)
        elif last in T.PATH_METHODS and receiver.cls == "pathlib.Path":
            self.sink(node, "path", shown, receiver, risky=False)
        elif last in ("exists", "is_file", "is_dir", "stat") and receiver.cls == "pathlib.Path":
            self.sink(node, "path", shown, receiver.map(lambda f: f.add_weak(ONLY_EXISTS)), risky=False)
        elif last == "xpath" and args:
            self.sink(node, "xpath", shown, args[0])
        elif last in ("search", "search_s", "search_ext_s", "search_st") and "ldap" in "".join(
                sorted(self.module.imports)) and args:
            for value in (*args[:3], *(kwargs[k] for k in ("search_filter", "filterstr") if k in kwargs)):
                self.sink(node, "ldapi", shown, value, risky=False)
        elif last == "set_cookie" and args:
            name_text = args[0].text or ""
            for value in picked((1,), ("value",)):
                if must_be_secret(name_text) or "session" in name_text.lower():
                    self.sink(node, "random", f"the cookie `{name_text}`", value, risky=False)
        elif last in T.HTTP_VERBS and receiver.cls in T.HTTP_SESSIONS:
            for value in picked((1,) if last == "request" else (0,), ("url",)):
                self.sink(node, "ssrf", shown, value)
        elif last in T.NOSQL_METHODS and node.args:
            self._check_nosql(node, shown, args[0])

    def _check_subprocess(self, node, shown, args, kwargs) -> None:
        command = args[0] if args else kwargs.get("args")
        if command is None:
            return
        shell = next((k.value for k in node.keywords if k.arg == "shell"), None)
        uses_shell = isinstance(shell, ast.Constant) and shell.value is True
        if uses_shell:
            self.sink(node, "cmdi", f"{shown} with shell=True", command)
        elif command.items:
            program = command.items[0]
            if program.kind == "shell" and len(command.items) > 2:
                for item in command.items[2:]:
                    self.sink(node, "cmdi", f"{shown} running a shell", item, risky=False)
            else:
                self.sink(node, "cmdi", shown, program, risky=False)
        elif command.built or command.text is not None:
            self.sink(node, "cmdi", shown, command, risky=False)

    def _check_deserialize(self, node, full, shown, args, kwargs) -> None:
        if full in ("yaml.load", "yaml.load_all"):
            loader = next((dotted(k.value) for k in node.keywords if k.arg == "Loader"),
                          dotted(node.args[1]) if len(node.args) > 1 else "")
            if loader.rpartition(".")[2] in T.SAFE_YAML_LOADERS:
                return
        if args:
            value = args[0]
            if value.kind == "upload":
                value = replace(value, kind="")
            self.sink(node, "deser", shown, value)

    def _check_nosql(self, node, shown, value: Val) -> None:
        query = node.args[0]
        if isinstance(query, ast.Dict):
            for key, part in zip(query.keys, query.values):
                if isinstance(key, ast.Constant) and key.value == "$where":
                    self.sink(node, "nosqli", f"{shown} with $where", self.eval(part), risky=False)
                else:
                    found = self.eval(part)
                    self.sink(node, "nosqli", shown,
                              replace(found, flows=tuple(f for f in found.flows if f.structured or f.kind == "param")),
                              risky=False)
        elif any(f.structured or f.kind == "param" for f in value.flows):
            self.sink(node, "nosqli", shown, value, risky=False)

    @staticmethod
    def _not_html(node: ast.Call) -> bool:
        for keyword in node.keywords:
            if keyword.arg in ("mimetype", "content_type", "media_type") and isinstance(keyword.value, ast.Constant):
                return not re.search(r"html|xml|svg", str(keyword.value.value), re.I)
        return False

    def check_page(self, node: ast.Return, value: Val) -> None:
        """In Flask, text returned from a page function is sent to the browser as HTML."""
        body = value
        if value.items and isinstance(node.value, ast.Tuple):
            body = value.items[0]
            if re.search(r"content-type'?:\s*'(?!text/html)", ast.unparse(node.value), re.I):
                return
        if body.kind in ("json", "template", "redirect", "upload"):
            return
        flows = tuple(f for f in body.flows if not f.structured)
        if flows:
            self.sink(node, "xss", "the page sent to the browser", replace(body, flows=flows), risky=False)

    def sink(self, node, vuln: str, shown: str, value: Val, risky: bool = True) -> None:
        """`value` is given to a dangerous function. Decide what that means."""
        final = self.step(node, f"Reaches {shown}" if " " in shown else f"Reaches `{shown}`")
        here = self.module.source.rel
        self.hit(vuln, here, node.lineno, shown, [finish(f, final) for f in value.flows])
        if value.const or any(f.kind not in ("param", "random") for f in value.flows):
            return
        # No proof that the data is untrusted, but the pattern itself is risky.
        messages = {
            "sqli": "SQL text is put together from parts that are not fixed.",
            "cmdi": "A shell command is put together from a value that is not fixed.",
            "codei": "Text that is not fixed is run as code.",
            "deser": "Data is loaded with a function that can run code.",
            "ssti": "A template is made from text that is not fixed.",
        }
        if not risky or vuln not in messages or full_sink_is_quiet(shown):
            return
        if vuln == "sqli" and not (value.sql and value.built):
            return
        if value.flows and all(f.safe_reasons(vuln) for f in value.flows):
            return
        self.a.patterns.setdefault((here, node.lineno, vuln), Hit(
                       vuln, here, node.lineno, shown, POTENTIAL,
                       message=messages[vuln] + " The scanner could not prove that a user controls it.",
                       owner=self.function.full if self.function else "",
                       params=frozenset(f.param for f in value.flows if f.kind == "param")))

    def hit(self, vuln, file, line, shown, flows) -> None:
        for flow in flows:
            if flow.kind != "param" and (flow.kind == "random") != (vuln == "random"):
                continue                       # random values are only a problem as secrets
            if flow.kind == "param":
                if self.function:
                    found = ParamSink(vuln, file, line, shown, flow)
                    self.a.summaries[self.function.full].sinks.setdefault(found.key, found)
                continue
            safe, weak = flow.safe_reasons(vuln), flow.weak_reasons(vuln)
            if safe:
                evidence, protections = LIKELY_FALSE, safe
            elif weak:
                evidence, protections = POTENTIAL, weak
            else:
                evidence, protections = (POTENTIAL if flow.kind == "local" else LIKELY), []
            self.a.add(Hit(vuln, file, line, shown, evidence, flow, protections=protections))


# === Helpers that do not need the walker =======================================
FOLD = {
    ast.Add: operator.add, ast.Sub: operator.sub, ast.Mult: operator.mul, ast.FloorDiv: operator.floordiv,
    ast.Mod: operator.mod, ast.Eq: operator.eq, ast.NotEq: operator.ne, ast.Lt: operator.lt, ast.LtE: operator.le,
    ast.Gt: operator.gt, ast.GtE: operator.ge, ast.In: lambda a, b: a in b, ast.NotIn: lambda a, b: a not in b,
}
SECRET_WORDS = re.compile(
    r"(?:^|_)(?:token|password|passwd|passcode|secret|otp|session_?id|nonce|salt|api_?key|secret_?key|pin_?code|"
    r"verification_?code|reset_?code|auth_?code|activation_?code|csrf)(?:$|_)", re.I)


def must_be_secret(name: str) -> bool:
    return bool(name) and bool(SECRET_WORDS.search(camel_to_snake(name)))


def pattern_matches(pattern: ast.pattern, value) -> bool | None:
    """Does `case pattern:` match a known value? None when this cannot be told."""
    if isinstance(pattern, ast.MatchValue) and isinstance(pattern.value, ast.Constant):
        return pattern.value.value == value
    if isinstance(pattern, ast.MatchOr):
        answers = [pattern_matches(p, value) for p in pattern.patterns]
        return True if True in answers else None if None in answers else False
    if isinstance(pattern, ast.MatchAs) and pattern.pattern is None and pattern.name is None:
        return True
    return None


def full_sink_is_quiet(shown: str) -> bool:
    """Loading code by name is normal in Python unless a user controls the name."""
    return shown.rpartition(".")[2] in ("compile", "__import__", "import_module")


def variable(node: ast.AST) -> str | None:
    """The variable being tested, looking through harmless calls such as x.lower()."""
    while (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
           and node.func.attr in ("lower", "upper", "strip", "casefold") and not node.args):
        node = node.func.value
    return dotted(node) or None
