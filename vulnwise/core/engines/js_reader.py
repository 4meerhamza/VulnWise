"""Turns JavaScript, TypeScript, JSX and TSX into the simple tree of `tree.py`."""

from __future__ import annotations

import re
from functools import lru_cache

import tree_sitter
import tree_sitter_javascript
import tree_sitter_typescript

from ..collector import SourceFile
from .tree import (SURPRISES, Arr, ArrPat, Assign, Block, Call, Careful, Choice, ClassDef, Compare, Const, Fn, FnDef, Group, If, Index,
                   Join, Jsx, Jump, Let, Logic, Loop, Member, Module, Name, Not, Obj, ObjPat, Param, Return, Switch,
                   Tagged, Throw, Try)

ESCAPES = {"n": "\n", "t": "\t", "r": "\r", "b": "\b", "f": "\f", "v": "\v", "0": "\0", "\n": ""}


@lru_cache(None)
def _parser(kind: str) -> tree_sitter.Parser:
    language = {"ts": tree_sitter_typescript.language_typescript, "tsx": tree_sitter_typescript.language_tsx,
                "js": tree_sitter_javascript.language}[kind]
    return tree_sitter.Parser(tree_sitter.Language(language()))


def read(source: SourceFile) -> Module:
    suffix = source.rel.rpartition(".")[2].lower()
    kind = "ts" if suffix in ("ts", "mts", "cts") else "js" if suffix in ("js", "mjs", "cjs", "jsx") else "tsx"
    data = source.text.encode("utf-8", "replace")
    root = _parser(kind).parse(data).root_node
    if root.has_error and kind != "tsx":
        other = _parser("tsx").parse(data).root_node          # Flow types or unusual syntax
        if not other.has_error:
            root = other
    return Reader(source).module(root)


class Reader(Careful):
    def __init__(self, source: SourceFile):
        self.m = Module(source)
        self.cls = ""

    # --- helpers ----------------------------------------------------------------------
    @staticmethod
    def text(node) -> str:
        return node.text.decode("utf-8", "replace") if node is not None else ""

    @staticmethod
    def line(node) -> int:
        return node.start_point[0] + 1

    def kids(self, node) -> list:
        return [c for c in node.named_children if c.type != "comment"]

    def module(self, root) -> Module:
        self.m.broken = root.has_error and self._really_broken(root)
        self.m.marks |= self.directives(root)
        self.m.body = self.block(root)
        return self.m

    def _really_broken(self, node) -> bool:
        """A plain & in the text of a page ("Terms & Conditions") confuses the parser, but nothing is lost."""
        if node.type == "ERROR":
            return not self.text(node).lstrip().startswith("&")
        return node.is_missing or any(self._really_broken(c) for c in node.children if c.has_error or c.is_missing)

    def directives(self, node) -> set:
        found = set()
        for child in self.kids(node):
            inner = child.named_children[0] if child.type == "expression_statement" and child.named_children else None
            if inner is None or inner.type != "string":
                break
            found.add(self.string(inner))
        return found & {"use client", "use server"}

    # --- statements ---------------------------------------------------------------------
    def block(self, node) -> list:
        out = []
        for child in self.kids(node):
            out += self.statement(child)
        return out

    def body(self, node) -> list:
        if node is None:
            return []
        return self.block(node) if node.type == "statement_block" else self.statement(node)

    def statement(self, node) -> list:
        handler = getattr(self, "s_" + node.type, None)
        if handler:
            try:
                result = handler(node)
            except SURPRISES:
                return self.block(node) if self.surprised() else []
            return result if isinstance(result, list) else [result] if result is not None else []
        if node.type.endswith(("_statement", "_declaration")) or node.type == "ERROR":
            return self.block(node)
        return [self.expr(node)]

    def s_expression_statement(self, node):
        return [self.expr(c) for c in self.kids(node)]

    def s_lexical_declaration(self, node):
        out = []
        for item in self.kids(node):
            if item.type != "variable_declarator":
                continue
            target, value = item.child_by_field_name("name"), item.child_by_field_name("value")
            if value is None:
                continue
            read = self.expr(value, self.text(target) if target.type == "identifier" else "")
            self.required(target, read, node)
            out.append(Let(self.pattern(target), read, self.line(item)))
        return out

    s_variable_declaration = s_lexical_declaration

    def required(self, target, value, node) -> None:
        """const { exec } = require("child_process")"""
        extra = []
        while isinstance(value, Member):
            extra.insert(0, value.name)
            value = value.obj
        if not (isinstance(value, Call) and isinstance(value.func, Name) and value.func.id in ("require", "import")
                and value.args and isinstance(value.args[0], Const) and isinstance(value.args[0].value, str)):
            return
        module = value.args[0].value
        if target.type == "identifier":
            self.m.imports[self.text(target)] = (module, ".".join(extra) or "*")
        elif target.type == "object_pattern":
            pattern = self.pattern(target)
            for key, place, _ in pattern.items:
                if isinstance(place, Name) and key:
                    self.m.imports[place.id] = (module, ".".join(extra + [key]))

    def s_function_declaration(self, node):
        fn = self.function(node, self.text(node.child_by_field_name("name")))
        return FnDef(fn, fn.line)

    s_generator_function_declaration = s_function_declaration

    def s_class_declaration(self, node):
        return self.klass(node)

    s_abstract_class_declaration = s_class_declaration

    def klass(self, node, name=""):
        name = self.text(node.child_by_field_name("name")) or name or f"class_{self.line(node)}"
        base = ""
        for child in node.children:
            if child.type == "class_heritage":
                found = re.search(r"(?:extends\s+)([\w$.]+)", self.text(child))
                base = found.group(1) if found else ""
        outer, self.cls = self.cls, name
        methods, fields, marks = [], [], []
        for item in self.kids(node.child_by_field_name("body")):
            if item.type == "decorator":
                marks.append(self.decorator(item))
                continue
            title = self.text(item.child_by_field_name("name") or item.child_by_field_name("property")).strip("'\"")
            if item.type == "method_definition":
                fn = self.function(item, title)
                fn.owner = name
                fn.marks |= {"method"} | {"@" + mark for mark, _ in marks}
                methods.append(fn)
                if title == "constructor":
                    for param in fn.params:
                        if "field" in [mark for mark, _ in param.marks]:
                            fields.append((param.name, param.type, None, param.line))
            elif item.type in ("public_field_definition", "field_definition"):
                value = item.child_by_field_name("value")
                read = self.expr(value, title) if value is not None else None
                if isinstance(read, Fn):
                    read.owner = name
                    read.marks.add("method")
                    methods.append(read)
                    read = None
                fields.append((title, self.type_of(item), read, self.line(item)))
            marks = []
        self.cls = outer
        result = ClassDef(name, base, methods, fields, self.line(node), node.end_point[0] + 1)
        self.m.classes.append(result)
        return result

    def decorator(self, node) -> tuple[str, str]:
        found = re.match(r"@([\w$.]+)\s*(?:\(\s*(?:(['\"`])(.*?)\2)?)?", self.text(node), re.S)
        return (found.group(1), found.group(3) or "") if found else ("", "")

    def s_statement_block(self, node):
        return Block(self.block(node), self.line(node))

    def s_if_statement(self, node):
        other = node.child_by_field_name("alternative")
        no = []
        if other is not None:
            for child in self.kids(other) if other.type == "else_clause" else [other]:
                no += self.body(child)
        return If(self.expr(node.child_by_field_name("condition")), self.body(node.child_by_field_name("consequence")),
                  no, self.line(node))

    def s_for_in_statement(self, node):
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        by_key = any(c.type == "in" for c in node.children)
        target = self.pattern(left)
        return Loop(None if by_key else target, self.expr(right), None, self.body(node.child_by_field_name("body")),
                    self.line(node), target if by_key else None)

    def s_for_statement(self, node):
        first, test = node.child_by_field_name("initializer"), node.child_by_field_name("condition")
        step = node.child_by_field_name("increment")
        body = self.body(node.child_by_field_name("body")) + ([self.expr(step)] if step is not None else [])
        start = self.statement(first) if first is not None and first.type != "empty_statement" else []
        read = [s for s in self.statement(test)] if test is not None and test.type != "empty_statement" else []
        return start + [Loop(None, None, read[0] if read else None, body, self.line(node))]

    def s_while_statement(self, node):
        return Loop(None, None, self.expr(node.child_by_field_name("condition")),
                    self.body(node.child_by_field_name("body")), self.line(node))

    s_do_statement = s_while_statement

    def s_try_statement(self, node):
        handler, final = node.child_by_field_name("handler"), node.child_by_field_name("finalizer")
        name = handler.child_by_field_name("parameter") if handler is not None else None
        return Try(self.body(node.child_by_field_name("body")), self.pattern(name) if name is not None else None,
                   self.body(handler.child_by_field_name("body")) if handler is not None else [],
                   self.body(final.child_by_field_name("body")) if final is not None else [], self.line(node),
                   handler is not None)

    def s_return_statement(self, node):
        inner = self.kids(node)
        return Return(self.expr(inner[0]) if inner else None, self.line(node))

    def s_throw_statement(self, node):
        inner = self.kids(node)
        return Throw(self.expr(inner[0]) if inner else None, self.line(node))

    def s_break_statement(self, node):
        return Jump(self.line(node))

    s_continue_statement = s_break_statement

    def s_switch_statement(self, node):
        cases = []
        for case in self.kids(node.child_by_field_name("body")):
            value = case.child_by_field_name("value")
            body = []
            for child in case.children_by_field_name("body"):
                if child.is_named and child.type != "comment":
                    body += self.statement(child)
            cases.append((self.expr(value) if value is not None else None, body))
        return Switch(self.expr(node.child_by_field_name("value")), cases, self.line(node))

    def s_labeled_statement(self, node):
        return self.body(node.child_by_field_name("body"))

    def s_empty_statement(self, node):
        return []

    s_interface_declaration = s_type_alias_declaration = s_ambient_declaration = s_debugger_statement = s_empty_statement
    s_comment = s_hash_bang_line = s_function_signature = s_enum_declaration = s_empty_statement

    # --- imports and exports ----------------------------------------------------------------
    def s_import_statement(self, node):
        source = node.child_by_field_name("source")
        if source is None:
            return []
        module = self.string(source)
        for clause in self.kids(node):
            if clause.type != "import_clause":
                continue
            for item in self.kids(clause):
                if item.type == "identifier":
                    self.m.imports[self.text(item)] = (module, "default")
                elif item.type == "namespace_import":
                    self.m.imports[self.text(self.kids(item)[0])] = (module, "*")
                elif item.type == "named_imports":
                    for one in self.kids(item):
                        name, alias = one.child_by_field_name("name"), one.child_by_field_name("alias")
                        if name is not None:
                            self.m.imports[self.text(alias or name)] = (module, self.text(name))
        return []

    def s_export_statement(self, node):
        source, declared = node.child_by_field_name("source"), node.child_by_field_name("declaration")
        value = node.child_by_field_name("value")
        is_default = any(c.type == "default" for c in node.children)
        if source is not None:
            module = self.string(source)
            clause = next((c for c in node.children if c.type == "export_clause"), None)
            if clause is None:
                self.m.stars.append(module)
            for item in self.kids(clause) if clause is not None else []:
                name = self.text(item.child_by_field_name("name"))
                shown = self.text(item.child_by_field_name("alias")) or name
                local = f"{shown} from {module}"
                self.m.imports[local] = (module, name)
                self.m.exports[shown] = local
            return []
        if declared is not None:
            out = self.statement(declared)
            for item in out:
                names = []
                if isinstance(item, FnDef):
                    item.fn.name = item.fn.name or "default"
                    item.fn.marks.add("exported")
                    names = [item.fn.name]
                elif isinstance(item, ClassDef):
                    names = [item.name]
                elif isinstance(item, Let):
                    names = [n.id for n in _names(item.target)]
                    if isinstance(item.value, Fn):
                        item.value.marks.add("exported")
                    elif isinstance(item.value, Call):          # export const POST = withAuth(async (req) => ...)
                        for argument in item.value.args:
                            if isinstance(argument, Fn):
                                argument.marks.add("exported")
                                argument.name = argument.name or names[0]
                for name in names:
                    self.m.exports["default" if is_default else name] = name
                    if is_default and isinstance(item, FnDef):
                        item.fn.marks.add("default")
            return out
        if value is not None:
            read = self.expr(value, "default")
            if isinstance(read, Fn):
                read.marks |= {"exported", "default"}
            if isinstance(read, Name):
                self.m.exports["default"] = read.id
                return []
            self.m.exports["default"] = "default"
            return [Let(Name("default", self.line(node)), read, self.line(node))]
        for clause in node.children:
            if clause.type == "export_clause":
                for item in self.kids(clause):
                    name = self.text(item.child_by_field_name("name"))
                    self.m.exports[self.text(item.child_by_field_name("alias")) or name] = name
        return []

    # --- functions --------------------------------------------------------------------------
    def function(self, node, name="") -> Fn:
        params = []
        single = node.child_by_field_name("parameter")
        holder = node.child_by_field_name("parameters")
        if single is not None:
            params.append(Param(self.pattern(single), self.text(single), self.line(single)))
        for item in self.kids(holder) if holder is not None else []:
            params.append(self.parameter(item))
        params = [p for p in params if p.name != "this"]
        body = node.child_by_field_name("body")
        marks = self.directives(body) if body is not None and body.type == "statement_block" else set()
        inside = self.body(body) if body is not None and body.type == "statement_block" else (
            [Return(self.expr(body), self.line(body))] if body is not None else [])
        fn = Fn(name, params, inside, self.line(node), node.end_point[0] + 1, marks)
        self.m.functions.append(fn)
        fn.number = len(self.m.functions)
        fn.uid = f"{self.m.rel}#{fn.number}"
        return fn

    def parameter(self, node) -> Param:
        target, default, marks = node, None, []
        if node.type in ("required_parameter", "optional_parameter"):
            target, default = node.child_by_field_name("pattern"), node.child_by_field_name("value")
            for child in node.children:
                if child.type == "decorator":
                    marks.append(self.decorator(child))
                elif child.type in ("accessibility_modifier", "readonly"):
                    marks.append(("field", ""))
        elif node.type == "assignment_pattern":
            target, default = node.child_by_field_name("left"), node.child_by_field_name("right")
        name = self.text(target) if target is not None and target.type == "identifier" else ""
        return Param(self.pattern(target), name, self.line(node), self.expr(default) if default is not None else None,
                     self.type_of(node), marks)

    def type_of(self, node) -> str:
        kind = node.child_by_field_name("type")
        return self.text(kind).lstrip(": ").strip()[:200] if kind is not None else ""

    # --- targets of an assignment --------------------------------------------------------------
    def pattern(self, node):
        if node is None:
            return Name("_", 0)
        kind, line = node.type, self.line(node)
        if kind in ("identifier", "shorthand_property_identifier_pattern"):
            return Name(self.text(node), line)
        if kind == "object_pattern":
            items, rest = [], None
            for item in self.kids(node):
                if item.type == "shorthand_property_identifier_pattern":
                    items.append((self.text(item), Name(self.text(item), line), None))
                elif item.type == "object_assignment_pattern":
                    left = item.child_by_field_name("left")
                    items.append((self.text(left), self.pattern(left), self.expr(item.child_by_field_name("right"))))
                elif item.type == "pair_pattern":
                    value = item.child_by_field_name("value")
                    default = None
                    if value.type == "assignment_pattern":
                        default = self.expr(value.child_by_field_name("right"))
                        value = value.child_by_field_name("left")
                    items.append((self.text(item.child_by_field_name("key")).strip("'\""), self.pattern(value), default))
                elif item.type == "rest_pattern":
                    rest = self.pattern(self.kids(item)[0])
            return ObjPat(items, rest, line)
        if kind == "array_pattern":
            items = []
            for child in node.children:                      # keep empty places: const [, second] = list
                if child.type == ",":
                    items.append(None)
                elif child.is_named and child.type != "comment":
                    if items and items[-1] is None:
                        items.pop()
                    items.append(self.pattern(child))
                    items.append(None)
            return ArrPat([i for n, i in enumerate(items) if i is not None or n % 2 == 0], line)
        if kind == "assignment_pattern":
            return self.pattern(node.child_by_field_name("left"))
        if kind == "rest_pattern":
            return self.pattern(self.kids(node)[0])
        if kind in ("member_expression", "subscript_expression", "non_null_expression", "this"):
            return self.expr(node)
        inner = self.kids(node)
        return self.pattern(inner[0]) if inner else Name("_", line)

    # --- expressions ------------------------------------------------------------------------------
    def expr(self, node, name=""):
        if node is None:
            return Const(None, 0)
        handler = getattr(self, "e_" + node.type, None)
        if handler:
            try:
                return handler(node, name) if node.type in NAMED else handler(node)
            except SURPRISES:
                if not self.surprised():
                    return Const(None, self.line(node))
        return Group([self.expr(c) for c in self.kids(node)], self.line(node))

    def e_identifier(self, node):
        text = self.text(node)
        return Const(None, self.line(node)) if text == "undefined" else Name(text, self.line(node))

    def e_this(self, node):
        return Name("this", self.line(node))

    e_shorthand_property_identifier = e_property_identifier = e_identifier

    def e_super(self, node):
        return Name("super", self.line(node))

    def string(self, node) -> str:
        return re.sub(r"\\(u\{?[0-9a-fA-F]+\}?|x[0-9a-fA-F]{2}|.)", self._escape, self.text(node)[1:-1], flags=re.S)

    @staticmethod
    def _escape(match) -> str:
        code = match.group(1)
        if code[0] in "ux" and len(code) > 1:
            try:
                return chr(int(code[1:].strip("{}"), 16))
            except (ValueError, OverflowError):
                return ""
        return ESCAPES.get(code, code)

    def e_string(self, node):
        return Const(self.string(node), self.line(node))

    def e_number(self, node):
        text = self.text(node).replace("_", "").rstrip("n")
        try:
            return Const(int(text, 0), self.line(node))
        except ValueError:
            try:
                return Const(float(text), self.line(node))
            except ValueError:
                return Const(0, self.line(node))

    def e_true(self, node):
        return Const(True, self.line(node))

    def e_false(self, node):
        return Const(False, self.line(node))

    def e_null(self, node):
        return Const(None, self.line(node))

    e_undefined = e_null

    def e_regex(self, node):
        return Const(self.text(node.child_by_field_name("pattern")), self.line(node), "regex")

    def _template(self, node) -> list:
        parts, last = [], node.start_byte + 1
        source = node.text

        def fixed(start, end):
            piece = source[start - node.start_byte:end - node.start_byte].decode("utf-8", "replace")
            if piece:
                parts.append(Const(piece.replace("\\`", "`").replace("\\$", "$").replace("\\n", "\n"), self.line(node)))
        for child in node.named_children:
            if child.type == "template_substitution":
                fixed(last, child.start_byte)
                inner = self.kids(child)
                parts.append(self.expr(inner[0]) if inner else Const("", self.line(child)))
                last = child.end_byte
        fixed(last, node.end_byte - 1)
        return parts

    def e_template_string(self, node):
        parts = self._template(node)
        if not parts:
            return Const("", self.line(node))
        return parts[0] if len(parts) == 1 and isinstance(parts[0], Const) else Join(parts, self.line(node))

    def e_binary_expression(self, node):
        line = self.line(node)
        operands, item = [], node
        while item.type == "binary_expression" and self.text(item.child_by_field_name("operator")) == "+":
            operands.append(item.child_by_field_name("right"))           # a + b + c + ... without deep recursion
            item = item.child_by_field_name("left")
        if operands:
            return Join([self.expr(item)] + [self.expr(o) for o in reversed(operands)], line)
        op = self.text(node.child_by_field_name("operator"))
        left, right = self.expr(node.child_by_field_name("left")), self.expr(node.child_by_field_name("right"))
        if op in ("&&", "||", "??"):
            return Logic("and" if op == "&&" else "or", left, right, line)
        if op in ("===", "==", "!==", "!=", "<", ">", "<=", ">=", "in", "instanceof"):
            return Compare(op.replace("===", "==").replace("!==", "!="), left, right, line)
        return Group([left, right], line, number=True)

    def e_unary_expression(self, node):
        op, value = self.text(node.child_by_field_name("operator")), self.expr(node.child_by_field_name("argument"))
        if op == "!":
            return Not(value, self.line(node))
        if op == "typeof":
            return Call(Name("typeof", self.line(node)), [value], self.line(node))
        return Group([value], self.line(node), number=True)

    def e_update_expression(self, node):
        return Group([self.expr(node.child_by_field_name("argument"))], self.line(node), number=True)

    def e_ternary_expression(self, node):
        return Choice(self.expr(node.child_by_field_name("condition")), self.expr(node.child_by_field_name("consequence")),
                      self.expr(node.child_by_field_name("alternative")), self.line(node))

    def e_parenthesized_expression(self, node, name=""):
        inner = self.kids(node)
        return self.expr(inner[0], name) if inner else Const(None, self.line(node))

    e_await_expression = e_as_expression = e_satisfies_expression = e_non_null_expression = e_parenthesized_expression

    def e_type_assertion(self, node):
        inner = self.kids(node)
        return self.expr(inner[-1])

    def e_sequence_expression(self, node):
        inner = [self.expr(c) for c in self.kids(node)]
        return Logic("and", inner[0], inner[-1], self.line(node)) if len(inner) == 2 else Group(inner, self.line(node))

    def e_yield_expression(self, node):
        inner = self.kids(node)
        return self.expr(inner[0]) if inner else Const(None, self.line(node))

    def e_member_expression(self, node):
        inner = node.child_by_field_name("object")
        prop = node.child_by_field_name("property")
        return Member(self.expr(inner), self.text(prop), self.line(prop))

    def e_subscript_expression(self, node):
        owner, key = self.expr(node.child_by_field_name("object")), self.expr(node.child_by_field_name("index"))
        if isinstance(key, Const) and isinstance(key.value, str):
            return Member(owner, key.value, self.line(node))
        return Index(owner, key, self.line(node))

    def e_call_expression(self, node):
        func, args = self.expr(node.child_by_field_name("function")), node.child_by_field_name("arguments")
        line = func.line if isinstance(func, Member) else self.line(node)
        if args is not None and args.type == "template_string":
            return Tagged(func, self._template(args), line)
        return Call(func, [self.expr(a) for a in self.kids(args)] if args is not None else [], line, False,
                    node.end_point[0] + 1)

    def e_import(self, node):
        return Name("import", self.line(node))

    def e_new_expression(self, node):
        args = node.child_by_field_name("arguments")
        return Call(self.expr(node.child_by_field_name("constructor")),
                    [self.expr(a) for a in self.kids(args)] if args is not None else [], self.line(node), True,
                    node.end_point[0] + 1)

    def e_spread_element(self, node):
        inner = self.kids(node)
        return self.expr(inner[0]) if inner else Const(None, self.line(node))

    def e_object(self, node):
        items = []
        for item in self.kids(node):
            if item.type == "pair":
                key = item.child_by_field_name("key")
                title = self.string(key) if key.type == "string" else self.text(key)
                value = self.expr(item.child_by_field_name("value"), title)
                items.append(("[...]" if key.type == "computed_property_name" else title, value))
            elif item.type == "shorthand_property_identifier":
                items.append((self.text(item), Name(self.text(item), self.line(item))))
            elif item.type == "spread_element":
                items.append((None, self.expr(item)))
            elif item.type == "method_definition":
                title = self.text(item.child_by_field_name("name"))
                items.append((title, self.function(item, title)))
        return Obj(items, self.line(node))

    def e_array(self, node):
        return Arr([self.expr(c) for c in self.kids(node)], self.line(node))

    def e_arrow_function(self, node, name=""):
        return self.function(node, name)

    e_function_expression = e_generator_function = e_function = e_arrow_function

    def e_class(self, node, name=""):
        made = self.klass(node, name)
        return Name(made.name, made.line)

    def e_assignment_expression(self, node):
        left, right = node.child_by_field_name("left"), node.child_by_field_name("right")
        name = self.text(left).rpartition(".")[2] if left.type in ("identifier", "member_expression") else ""
        value = self.expr(right, name)
        target = self.pattern(left)
        if isinstance(value, Fn) and isinstance(target, Member):        # this.find = (id) => ..., User.prototype.find = ...
            value.marks.add("assigned")
        self._module_exports(self.text(left).replace(" ", ""), value)
        return Assign(target, value, "=", self.line(node))

    def _module_exports(self, left: str, value) -> None:
        found = re.fullmatch(r"(?:module\.)?exports(?:\.([\w$]+))?", left)
        if not found:
            return
        name = found.group(1)
        if name:
            self.m.exports[name] = value.id if isinstance(value, Name) else name
            if isinstance(value, Fn):
                value.marks.add("exported")
        elif isinstance(value, Obj):
            for key, item in value.items:
                if key:
                    self.m.exports[key] = item.id if isinstance(item, Name) else key
                    if isinstance(item, Fn):
                        item.marks.add("exported")
        else:
            self.m.exports["default"] = value.id if isinstance(value, Name) else "default"

    def e_augmented_assignment_expression(self, node):
        return Assign(self.pattern(node.child_by_field_name("left")), self.expr(node.child_by_field_name("right")),
                      self.text(node.child_by_field_name("operator")), self.line(node))

    # --- JSX -------------------------------------------------------------------------------------------
    def e_jsx_element(self, node):
        opening = node.child_by_field_name("open_tag") or node
        attrs, children = [], []
        for item in opening.children_by_field_name("attribute"):
            if item.type == "jsx_attribute":
                parts = self.kids(item)
                value = self.expr(parts[1]) if len(parts) > 1 else Const(True, self.line(item))
                attrs.append((self.text(parts[0]), value, self.line(item)))
            else:
                attrs.append(("...", self.expr(item), self.line(item)))
        for child in self.kids(node):
            if child.type in ("jsx_element", "jsx_self_closing_element", "jsx_expression", "jsx_fragment"):
                children.append(self.expr(child))
        return Jsx(self.text(opening.child_by_field_name("name")), attrs, children, self.line(node))

    e_jsx_self_closing_element = e_jsx_fragment = e_jsx_element

    def e_jsx_expression(self, node):
        inner = self.kids(node)
        return self.expr(inner[0]) if inner else Const(None, self.line(node))


NAMED = {"arrow_function", "function_expression", "generator_function", "function", "class", "parenthesized_expression",
         "await_expression", "as_expression", "satisfies_expression", "non_null_expression"}


def _names(target):
    if isinstance(target, Name):
        yield target
    elif isinstance(target, ObjPat):
        for _, place, _ in target.items:
            yield from _names(place)
    elif isinstance(target, ArrPat):
        for place in target.items:
            if place is not None:
                yield from _names(place)
