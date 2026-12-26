"""Turns PHP into the simple tree of `tree.py`."""

from __future__ import annotations

import re
from functools import lru_cache

import tree_sitter
import tree_sitter_php

from ..collector import SourceFile
from .tree import (SURPRISES, Arr, ArrPat, Assign, Block, Call, Careful, Choice, ClassDef, Compare, Const, Fn, FnDef, Group, If, Index, Join,
                   Jump, Logic, Loop, Member, Module, Name, Not, Obj, ObjPat, Param, Return, Switch, Throw, Try)


@lru_cache(None)
def _parser() -> tree_sitter.Parser:
    return tree_sitter.Parser(tree_sitter.Language(tree_sitter_php.language_php()))


def read(source: SourceFile) -> Module:
    root = _parser().parse(source.text.encode("utf-8", "replace")).root_node
    return Reader(source).module(root)


class Reader(Careful):
    def __init__(self, source: SourceFile):
        self.m = Module(source)

    @staticmethod
    def text(node) -> str:
        return node.text.decode("utf-8", "replace") if node is not None else ""

    @staticmethod
    def line(node) -> int:
        return node.start_point[0] + 1

    @staticmethod
    def kids(node) -> list:
        return [c for c in node.named_children if c.type != "comment"] if node is not None else []

    def module(self, root) -> Module:
        self.m.broken = root.has_error
        self.m.body = self.block(root)
        return self.m

    # --- statements ----------------------------------------------------------------------
    def block(self, node) -> list:
        out, echo = [], False
        for child in self.kids(node):
            if child.type == "text_interpolation":
                echo = b"<?=" in child.text
                continue
            made = self.statement(child)
            if echo and made and child.type == "expression_statement":       # <?= $name ?>
                made = [Call(Name("echo", self.line(child)), made, self.line(child))]
            echo = False
            out += made
        return out

    def body(self, node) -> list:
        if node is None:
            return []
        return self.block(node) if node.type in ("compound_statement", "colon_block") else self.statement(node)

    def statement(self, node) -> list:
        handler = getattr(self, "s_" + node.type, None)
        if handler:
            try:
                result = handler(node)
            except SURPRISES:
                return self.block(node) if self.surprised() else []
            return result if isinstance(result, list) else [result] if result is not None else []
        if node.type.endswith(("_statement", "_declaration", "_definition")) or node.type in ("ERROR", "declaration_list"):
            return self.block(node)
        return [self.expr(node)]

    def s_expression_statement(self, node):
        inner = self.kids(node)
        if inner and inner[0].type == "throw_expression":
            return Throw(self.expr(inner[0]), self.line(node))
        return [self.expr(c) for c in inner]

    def s_php_tag(self, node):
        return []

    s_text_interpolation = s_text = s_namespace_name = s_name = s_php_end_tag = s_comment = s_php_tag

    def s_namespace_use_declaration(self, node):
        for clause in re.findall(r"(?<![\w\\])([\w\\]+)(?:\s{1,20}as\s{1,20}(\w+))?\s{0,20}[,;}]", self.text(node)):
            full, alias = clause
            self.m.imports[alias or full.rpartition("\\")[2]] = (full, "*")
        return []

    def s_echo_statement(self, node):
        inner = [self.expr(c) for c in self.kids(node)]
        return Call(Name("echo", self.line(node)), inner, self.line(node), end=node.end_point[0] + 1)

    def s_function_definition(self, node):
        fn = self.function(node, self.text(node.child_by_field_name("name")))
        return FnDef(fn, fn.line)

    def s_class_declaration(self, node):
        name = self.text(node.child_by_field_name("name")) or f"class_{self.line(node)}"
        base = next((self.text(self.kids(c)[0]).rpartition("\\")[2] for c in node.children if c.type == "base_clause"), "")
        methods, fields = [], []
        for item in self.kids(node.child_by_field_name("body")):
            if item.type == "method_declaration":
                fn = self.function(item, self.text(item.child_by_field_name("name")))
                fn.owner = name
                fn.marks.add("method")
                methods.append(fn)
                for param in fn.params:
                    if "field" in [mark for mark, _ in param.marks]:
                        fields.append((param.name.lstrip("$"), param.type, None, param.line))
            elif item.type == "property_declaration":
                kind = self.text(item.child_by_field_name("type"))
                for one in self.kids(item):
                    if one.type == "property_element":
                        title = self.text(one.child_by_field_name("name")).lstrip("$")
                        value = one.child_by_field_name("default_value")
                        fields.append((title, kind, self.expr(value) if value is not None else None, self.line(one)))
        result = ClassDef(name, base, methods, fields, self.line(node), node.end_point[0] + 1)
        self.m.classes.append(result)
        return result

    s_trait_declaration = s_class_declaration

    def s_interface_declaration(self, node):
        return []

    def s_compound_statement(self, node):
        return Block(self.block(node), self.line(node))

    def s_if_statement(self, node):
        no: list = []
        for other in reversed(node.children_by_field_name("alternative")):
            if other.type == "else_clause":
                no = self.body(other.child_by_field_name("body"))
            else:
                no = [If(self.expr(other.child_by_field_name("condition")), self.body(other.child_by_field_name("body")), no,
                         self.line(other))]
        return If(self.expr(node.child_by_field_name("condition")), self.body(node.child_by_field_name("body")), no, self.line(node))

    def s_foreach_statement(self, node):
        inner = [c for c in self.kids(node) if c != node.child_by_field_name("body")]
        target = key = None
        if len(inner) > 1:
            if inner[1].type == "pair":
                key, target = (self.pattern(c) for c in self.kids(inner[1]))
            else:
                target = self.pattern(inner[1])
        return Loop(target, self.expr(inner[0]), None, self.body(node.child_by_field_name("body")), self.line(node), key)

    def s_for_statement(self, node):
        first = [self.expr(c) for c in node.children_by_field_name("initialize") if c.is_named]
        test = [self.expr(c) for c in node.children_by_field_name("condition") if c.is_named]
        step = [self.expr(c) for c in node.children_by_field_name("update") if c.is_named]
        body = [part for c in node.children_by_field_name("body") if c.is_named for part in self.body(c)]
        return first + [Loop(None, None, test[-1] if test else None, body + step, self.line(node))]

    def s_while_statement(self, node):
        return Loop(None, None, self.expr(node.child_by_field_name("condition")), self.body(node.child_by_field_name("body")),
                    self.line(node))

    s_do_statement = s_while_statement

    def s_try_statement(self, node):
        handler, final, caught = [], [], False
        for child in self.kids(node):
            if child.type == "catch_clause":
                caught = True
                handler += self.body(child.child_by_field_name("body"))
            elif child.type == "finally_clause":
                final = self.body(child.child_by_field_name("body"))
        return Try(self.body(node.child_by_field_name("body")), None, handler, final, self.line(node), caught)

    def s_return_statement(self, node):
        inner = self.kids(node)
        return Return(self.expr(inner[0]) if inner else None, self.line(node))

    def s_exit_statement(self, node):
        inner = [c for c in self.kids(node)]
        out = [Call(Name("echo", self.line(node)), [self.expr(inner[0])], self.line(node))] if inner else []
        return out + [Throw(None, self.line(node))]

    def s_break_statement(self, node):
        return Jump(self.line(node))

    s_continue_statement = s_break_statement

    def s_switch_statement(self, node):
        cases = []
        for case in self.kids(node.child_by_field_name("body")):
            value = case.child_by_field_name("value")
            cases.append((self.expr(value) if value is not None else None,
                          [s for c in self.kids(case) if c != value for s in self.statement(c)]))
        return Switch(self.expr(node.child_by_field_name("condition")), cases, self.line(node))

    def s_unset_statement(self, node):
        return []

    s_global_declaration = s_function_static_declaration = s_const_declaration = s_unset_statement

    # --- functions ----------------------------------------------------------------------------
    def function(self, node, name="") -> Fn:
        params = []
        for item in self.kids(node.child_by_field_name("parameters")):
            title = self.text(item.child_by_field_name("name"))
            default = item.child_by_field_name("default_value")
            kind = self.text(item.child_by_field_name("type")).lstrip("?")
            marks = [("field", "")] if item.type == "property_promotion_parameter" else []
            params.append(Param(Name(title, self.line(item)), title, self.line(item),
                                self.expr(default) if default is not None else None, kind, marks))
        body = node.child_by_field_name("body")
        if body is not None and body.type != "compound_statement":
            inside = [Return(self.expr(body), self.line(body))]
        else:
            inside = self.body(body)
        fn = Fn(name, params, inside, self.line(node), node.end_point[0] + 1)
        self.m.functions.append(fn)
        fn.uid = f"{self.m.rel}#{len(self.m.functions)}"
        return fn

    # --- targets of an assignment ------------------------------------------------------------------
    def pattern(self, node):
        if node.type in ("list_literal", "array_creation_expression"):
            named = []
            for item in self.kids(node):
                parts = self.kids(item) if item.type == "array_element_initializer" else [item]
                named.append((self._key(parts[0]) if len(parts) == 2 else None, self.pattern(parts[-1])))
            if any(key for key, _ in named):
                return ObjPat([(key or "", place, None) for key, place in named], None, self.line(node))
            return ArrPat([place for _, place in named], self.line(node))
        if node.type == "by_ref":
            return self.pattern(self.kids(node)[0])
        return self.expr(node)

    def _key(self, node) -> str:
        value = self.expr(node)
        return str(value.value) if isinstance(value, Const) else ""

    # --- expressions --------------------------------------------------------------------------------
    def expr(self, node):
        if node is None:
            return Const(None, 0)
        handler = getattr(self, "e_" + node.type, None)
        if handler:
            try:
                return handler(node)
            except SURPRISES:
                if not self.surprised():
                    return Const(None, self.line(node))
        return Group([self.expr(c) for c in self.kids(node)], self.line(node))

    def e_variable_name(self, node):
        text = self.text(node)
        return Name("this" if text == "$this" else text, self.line(node))

    def e_name(self, node):
        text = self.text(node)
        return Name(text, self.line(node))

    def e_qualified_name(self, node):
        return Name(self.text(node).rpartition("\\")[2], self.line(node))

    def e_relative_scope(self, node):
        return Name("this" if self.text(node) in ("self", "static") else "parent", self.line(node))

    def e_string(self, node):
        return Const(re.sub(r"\\(['\\])", r"\1", self.text(node)[1:-1]), self.line(node))

    def _parts(self, node):
        parts = []
        for child in node.named_children:
            if child.type in ("string_content", "string_value"):
                parts.append(Const(self.text(child), self.line(child)))
            elif child.type == "escape_sequence":
                text = self.text(child)
                parts.append(Const({"\\n": "\n", "\\t": "\t", "\\r": "\r"}.get(text, text[1:]), self.line(child)))
            elif child.type not in ("heredoc_start", "heredoc_end"):
                parts.append(self.expr(child))
        return parts

    def e_encapsed_string(self, node):
        parts = self._parts(node)
        if all(isinstance(p, Const) for p in parts):
            return Const("".join(str(p.value) for p in parts), self.line(node))
        return Join(parts, self.line(node))

    def e_heredoc(self, node):
        body = node.child_by_field_name("value") or node
        parts = self._parts(body)
        if all(isinstance(p, Const) for p in parts):
            return Const("".join(str(p.value) for p in parts), self.line(node))
        return Join(parts, self.line(node))

    def e_nowdoc(self, node):
        return Const(self.text(node), self.line(node))

    def e_shell_command_expression(self, node):
        return Call(Name("shell_exec", self.line(node)), [Join(self._parts(node), self.line(node))], self.line(node))

    def e_integer(self, node):
        try:
            return Const(int(self.text(node).replace("_", ""), 0), self.line(node))
        except ValueError:
            return Const(0, self.line(node))

    def e_float(self, node):
        return Const(0.5, self.line(node))

    def e_boolean(self, node):
        return Const(self.text(node).lower() == "true", self.line(node))

    def e_null(self, node):
        return Const(None, self.line(node))

    def e_parenthesized_expression(self, node):
        inner = self.kids(node)
        return self.expr(inner[0]) if inner else Const(None, self.line(node))

    e_error_suppression_expression = e_clone_expression = e_by_ref = e_dynamic_variable_name = e_parenthesized_expression
    e_variadic_unpacking = e_parenthesized_expression

    def e_argument(self, node):
        return self.expr(self.kids(node)[-1]) if self.kids(node) else Const(None, self.line(node))

    def e_binary_expression(self, node):
        line, op = self.line(node), self.text(node.child_by_field_name("operator")).lower()
        operands, item = [], node
        while item.type == "binary_expression" and self.text(item.child_by_field_name("operator")) == ".":
            operands.append(item.child_by_field_name("right"))
            item = item.child_by_field_name("left")
        if operands:
            return Join([self.expr(item)] + [self.expr(o) for o in reversed(operands)], line)
        left, right = self.expr(node.child_by_field_name("left")), self.expr(node.child_by_field_name("right"))
        if op in ("&&", "and", "||", "or", "??"):
            return Logic("and" if op in ("&&", "and") else "or", left, right, line)
        if op in ("==", "===", "!=", "!==", "<>", "<", ">", "<=", ">=", "<=>", "instanceof"):
            return Compare({"===": "==", "!==": "!=", "<>": "!="}.get(op, op), left, right, line)
        return Group([left, right], line, number=True)

    def e_unary_op_expression(self, node):
        value = self.expr(self.kids(node)[-1])
        return Not(value, self.line(node)) if self.text(node).startswith("!") else Group([value], self.line(node), number=True)

    def e_update_expression(self, node):
        return Group([self.expr(c) for c in self.kids(node)], self.line(node), number=True)

    def e_cast_expression(self, node):
        kind = self.text(node.child_by_field_name("type")).lower()
        value = self.expr(node.child_by_field_name("value"))
        return Call(Name(f"({kind})", self.line(node)), [value], self.line(node))

    def e_conditional_expression(self, node):
        test, yes = self.expr(node.child_by_field_name("condition")), node.child_by_field_name("body")
        other = self.expr(node.child_by_field_name("alternative"))
        if yes is None:
            return Logic("or", test, other, self.line(node))
        return Choice(test, self.expr(yes), other, self.line(node))

    def e_match_expression(self, node):
        subject = self.expr(node.child_by_field_name("condition"))
        result = Const(None, self.line(node))
        for arm in reversed(self.kids(node.child_by_field_name("body"))):
            value = self.expr(arm.child_by_field_name("return_expression"))
            result = Choice(Compare("==", subject, Const("...", self.line(arm)), self.line(arm)), value, result, self.line(arm)) \
                if arm.type == "match_conditional_expression" else value
        return result

    def e_assignment_expression(self, node):
        return Assign(self.pattern(node.child_by_field_name("left")), self.expr(node.child_by_field_name("right")), "=", self.line(node))

    e_reference_assignment_expression = e_assignment_expression

    def e_augmented_assignment_expression(self, node):
        return Assign(self.pattern(node.child_by_field_name("left")), self.expr(node.child_by_field_name("right")),
                      self.text(node.child_by_field_name("operator")), self.line(node))

    def e_member_access_expression(self, node):
        name = node.child_by_field_name("name")
        return Member(self.expr(node.child_by_field_name("object")), self.text(name), self.line(name))

    e_nullsafe_member_access_expression = e_member_access_expression

    def e_scoped_property_access_expression(self, node):
        name = node.child_by_field_name("name")
        return Member(self.expr(node.child_by_field_name("scope")), self.text(name).lstrip("$"), self.line(name), True)

    def e_class_constant_access_expression(self, node):
        parts = self.kids(node)
        return Member(self.expr(parts[0]), self.text(parts[-1]), self.line(node), True)

    def e_subscript_expression(self, node):
        parts = self.kids(node)
        owner = self.expr(parts[0])
        if len(parts) < 2:
            return Index(owner, Const(None, self.line(node)), self.line(node))
        key = self.expr(parts[1])
        if isinstance(key, Name) and not key.id.startswith("$"):             # "$row[name]" inside text
            key = Const(key.id, key.line)
        if isinstance(key, Const) and isinstance(key.value, str):
            return Member(owner, key.value, self.line(node))
        return Index(owner, key, self.line(node))

    def _args(self, node) -> list:
        return [self.expr(a) for a in self.kids(node.child_by_field_name("arguments"))]

    def e_function_call_expression(self, node):
        return Call(self.expr(node.child_by_field_name("function")), self._args(node), self.line(node), False, node.end_point[0] + 1)

    def e_member_call_expression(self, node):
        name = node.child_by_field_name("name")
        return Call(Member(self.expr(node.child_by_field_name("object")), self.text(name), self.line(name)), self._args(node),
                    self.line(name), False, node.end_point[0] + 1)

    e_nullsafe_member_call_expression = e_member_call_expression

    def e_scoped_call_expression(self, node):
        name = node.child_by_field_name("name")
        return Call(Member(self.expr(node.child_by_field_name("scope")), self.text(name), self.line(name), True), self._args(node),
                    self.line(name), False, node.end_point[0] + 1)

    def e_object_creation_expression(self, node):
        args = next((c for c in node.children if c.type == "arguments"), None)
        kind = next((c for c in self.kids(node) if c.type != "arguments"), None)
        return Call(self.expr(kind) if kind is not None else Name("class", self.line(node)),
                    [self.expr(a) for a in self.kids(args)] if args is not None else [], self.line(node), True, node.end_point[0] + 1)

    def e_array_creation_expression(self, node):
        items, keyed = [], False
        for item in self.kids(node):
            parts = self.kids(item) if item.type == "array_element_initializer" else [item]
            if len(parts) == 2:
                keyed = True
                items.append((self._key(parts[0]) or "[...]", self.expr(parts[1])))
            elif parts:
                spread = parts[0].type == "variadic_unpacking"
                items.append((None if spread else "", self.expr(parts[0])))
        if keyed:
            return Obj(items, self.line(node))
        return Arr([value for _, value in items], self.line(node))

    def e_anonymous_function(self, node):
        return self.function(node)

    e_anonymous_function_creation_expression = e_arrow_function = e_anonymous_function

    def e_include_expression(self, node):
        inner = self.kids(node)
        return Call(Name("include", self.line(node)), [self.expr(inner[0])] if inner else [], self.line(node))

    e_include_once_expression = e_require_expression = e_require_once_expression = e_include_expression

    def e_print_intrinsic(self, node):
        inner = self.kids(node)
        return Call(Name("echo", self.line(node)), [self.expr(inner[0])] if inner else [], self.line(node))

    def e_exit_statement(self, node):
        inner = self.kids(node)
        return Call(Name("echo", self.line(node)), [self.expr(i) for i in inner[:1]], self.line(node)) if inner else Name("exit", self.line(node))

    def e_throw_expression(self, node):
        return Group([self.expr(c) for c in self.kids(node)], self.line(node))
