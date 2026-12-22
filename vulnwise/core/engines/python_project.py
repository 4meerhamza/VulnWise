"""Reads all Python files of a project and answers "what does this name mean?".

This is what lets the analyzer follow data from one file into another.
"""

from __future__ import annotations

import ast
import warnings
from dataclasses import dataclass, field

from ..collector import SourceFile

ROUTE_METHODS = {"route", "get", "post", "put", "delete", "patch", "api_route", "websocket"}


@dataclass
class Function:
    name: str
    full: str                     # e.g. "app.db.find_user" or "app.db.Store.find"
    node: ast.FunctionDef | ast.AsyncFunctionDef
    module: "Module"
    cls: str = ""                 # full class name when it is a method
    params: list[str] = field(default_factory=list)
    is_method: bool = False
    route: str | None = None      # the address, when it is a web page
    methods: set[str] = field(default_factory=set)
    decorators: list[str] = field(default_factory=list)


@dataclass
class Module:
    source: SourceFile
    tree: ast.Module
    name: str
    aliases: dict[str, str] = field(default_factory=dict)
    functions: list[Function] = field(default_factory=list)
    imports: set[str] = field(default_factory=set)

    @property
    def framework(self) -> str:
        for name in ("flask", "fastapi", "django", "starlette", "quart", "rest_framework"):
            if name in self.imports:
                return {"quart": "flask", "starlette": "fastapi", "rest_framework": "django"}.get(name, name)
        return ""


class Project:
    def __init__(self, files: list[SourceFile]):
        self.modules: list[Module] = []
        self.functions: dict[str, Function] = {}
        self.classes: dict[str, ast.ClassDef] = {}
        self.broken: list[str] = []
        self.methods: dict[str, list[str]] = {}      # method name -> full names
        self._short: dict[str, set[str]] = {}
        for source in files:
            try:
                with warnings.catch_warnings():
                    warnings.simplefilter("ignore")
                    tree = ast.parse(source.text)
            except (SyntaxError, ValueError, RecursionError, MemoryError):
                self.broken.append(source.rel)
                continue
            self._add_module(source, tree)

    # -- building the index ---------------------------------------------------
    def _add_module(self, source: SourceFile, tree: ast.Module) -> None:
        name = source.rel[:-3].replace("/", ".")
        if name.endswith(".__init__"):
            name = name[: -len(".__init__")]
        module = Module(source, tree, name)
        self.modules.append(module)
        package = name if source.rel.endswith("__init__.py") else name.rpartition(".")[0]

        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for item in node.names:
                    module.imports.add(item.name.split(".")[0])
                    if item.asname:
                        module.aliases[item.asname] = item.name
                    else:
                        top = item.name.split(".")[0]
                        module.aliases[top] = top
            elif isinstance(node, ast.ImportFrom):
                base = node.module or ""
                if node.level:
                    parts = package.split(".") if package else []
                    parts = parts[: len(parts) - (node.level - 1)] if node.level > 1 else parts
                    base = ".".join(parts + ([base] if base else []))
                else:
                    module.imports.add(base.split(".")[0])
                for item in node.names:
                    module.aliases[item.asname or item.name] = f"{base}.{item.name}" if base else item.name
        self._add_functions(module, tree.body, name, "")

    def _add_functions(self, module: Module, body: list, prefix: str, cls: str) -> None:
        for node in body:
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                full = f"{prefix}.{node.name}" if prefix else node.name
                args = node.args
                params = [a.arg for a in args.posonlyargs + args.args]
                static = any(isinstance(d, ast.Name) and d.id == "staticmethod" for d in node.decorator_list)
                function = Function(node.name, full, node, module, cls, params, bool(cls) and not static)
                function.params += [a.arg for a in args.kwonlyargs]
                _read_decorators(function)
                module.functions.append(function)
                self.functions[full] = function
                if function.is_method:
                    self.methods.setdefault(node.name, []).append(full)
                self._remember(full)
                self._add_functions(module, _nested(node.body), full, "")
            elif isinstance(node, ast.ClassDef):
                full = f"{prefix}.{node.name}" if prefix else node.name
                self.classes[full] = node
                self._remember(full)
                self._add_functions(module, node.body, full, full)
            elif isinstance(node, (ast.If, ast.Try, ast.With)):
                self._add_functions(module, _nested([node]), prefix, cls)

    def _remember(self, full: str) -> None:
        """Index "pkg.db.find" as "db.find" too, because the scanned folder may itself be a package."""
        parts = full.split(".")
        for start in range(1, len(parts)):
            self._short.setdefault(".".join(parts[start:]), set()).add(full)

    # -- looking names up -------------------------------------------------------
    def find(self, name: str) -> str | None:
        """The full name of a project function or class, or None if it is not ours."""
        if not name:
            return None
        if name in self.functions or name in self.classes:
            return name
        parts = name.split(".")
        for start in range(len(parts) - 1):
            tail = ".".join(parts[start:])
            if tail in self.functions or tail in self.classes:
                return tail
            matches = self._short.get(tail, ())
            if len(matches) == 1 and "." in tail:
                return next(iter(matches))
        return None


def _nested(body: list) -> list:
    found = []
    for node in body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            found.append(node)
        else:
            for name in ("body", "orelse", "finalbody"):
                found += _nested(getattr(node, name, []) or [])
            for handler in getattr(node, "handlers", []) or []:
                found += _nested(handler.body)
    return found


def _read_decorators(function: Function) -> None:
    for decorator in function.node.decorator_list:
        target = decorator.func if isinstance(decorator, ast.Call) else decorator
        function.decorators.append(ast.unparse(target))
        if not (isinstance(decorator, ast.Call) and isinstance(target, ast.Attribute)
                and target.attr in ROUTE_METHODS):
            continue
        address = decorator.args[0] if decorator.args else next(
            (k.value for k in decorator.keywords if k.arg in ("rule", "path")), None)
        if not (isinstance(address, ast.Constant) and isinstance(address.value, str)):
            continue
        if not address.value.startswith("/") and address.value:
            continue
        function.route = address.value
        if target.attr in ("route", "api_route"):
            for keyword in decorator.keywords:
                if keyword.arg == "methods" and isinstance(keyword.value, (ast.List, ast.Tuple, ast.Set)):
                    function.methods |= {str(e.value).upper() for e in keyword.value.elts
                                         if isinstance(e, ast.Constant)}
            function.methods = function.methods or {"GET"}
        else:
            function.methods.add(target.attr.upper())


def dotted(node: ast.AST) -> str:
    """Turns the code `a.b.c` into the text "a.b.c" (empty when it is something else)."""
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
        return ".".join(reversed(parts))
    return ""
