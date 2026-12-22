"""Data flow for JavaScript and TypeScript: Node.js, Express, Next.js, React and plain browser code."""

from __future__ import annotations

import posixpath
import re
from dataclasses import replace

from . import js_tables as J
from . import tree as T
from .flow import FlowEngine, Walker
from .python_flow import must_be_secret
from .tree import dotted
from .values import CONST, UNKNOWN, Flow, Val, element_of, join_text, merge_flows, strict_pattern

ENDINGS = ("", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".mts", ".vue", ".svelte", "/index.ts", "/index.tsx", "/index.js",
           "/index.jsx", "/index.mjs")
SAFE_SITE = "the address stays on this site"
LETTERS_ONLY = re.compile(r"^\[\^[\w\-\\ .]+\]\+?$")           # value.replace(/[^a-z0-9]/g, "")


class JsWalker(Walker):
    harmless_calls = {"trim", "toLowerCase", "toUpperCase", "toString", "normalize"}
    common_methods = J.COMMON_METHODS

    # === Imports ===============================================================================
    def name_hook(self, node):
        return self.imported(node.id) or self.global_value(node)

    def lookup(self, name: str) -> Val | None:
        value = super().lookup(name)
        return value if value is not None else self.imported(name)

    def imported(self, name: str) -> Val | None:
        entry = self.module.imports.get(name)
        if entry is None:
            return None
        spec, item = entry
        target = self.a.resolve(self.module, spec)
        if target is None:
            spec = spec.removeprefix("node:")
            return Val(fn="ext:" + (spec if item in ("*", "default") else f"{spec}.{item}"))
        if item == "*":
            return Val(fields=tuple((key, self.a.exported(target, key)) for key in target.exports), kind="module")
        return self.a.exported(target, item)

    def class_key(self, name: str) -> str:
        if f"{self.module.rel}:{name}" in self.a.classes:
            return f"{self.module.rel}:{name}"
        value = self.imported(name) if name in self.module.imports else None
        return value.fn[6:] if value is not None and value.fn.startswith("class:") else ""

    # === Where untrusted data enters =================================================================
    def param_value(self, index: int, param: T.Param) -> Val:
        fn, rel = self.fn, self.module.rel
        shown, line = param.name or "data", param.line
        for mark, key in param.marks:
            if mark in J.NEST_MARKS:
                label = f"{mark}({key!r})" if key else mark
                return self.new_source(line, f"@{label}", structured=J.NEST_MARKS[mark], part="" if key else "*")
            if mark in ("Req", "Request"):
                return Val(cls="req")
        exported = "exported" in fn.marks
        if "use server" in fn.marks or exported and "use server" in self.module.marks:
            if index == 0 and re.match(r"prev|_|state", param.name) and len(fn.params) > 1:
                return UNKNOWN
            intro = f"Untrusted data enters the server action `{fn.name}`" if fn.name else "Untrusted data enters a server action"
            return self.new_source(line, shown, intro, structured="FormData" not in param.type, part="*")
        if exported and fn.name in J.HTTP_METHODS and J.ROUTE_FILE.search(rel):
            return Val(cls="req") if index == 0 else self.page_props(line)
        if exported and J.PAGE_FILE.search(rel) and index == 0 and (
                "default" in fn.marks or fn.name == "generateMetadata"):
            return self.page_props(line)
        if fn.name in J.SERVER_PROPS and index == 0:
            return Val(cls="req")
        if param.name in J.REQUEST_NAMES or J.REQUEST_TYPES.match(param.type):
            return Val(cls="req")
        if param.name in J.CONTEXT_NAMES and any(J.CONTEXT_LIBRARIES.match(s) for s, _ in self.module.imports.values()):
            return Val(cls="req")
        if param.name == "event" and index == 0 and (exported and fn.name in ("handler", "default")
                                                     or "APIGateway" in param.type):
            return Val(cls="req")
        return self.plain_param(index, param)

    def entry_lines(self, fn):
        module = self.a.home[fn.uid]
        if "use server" in fn.marks or "exported" in fn.marks and "use server" in module.marks:
            return {(module.rel, p.line) for p in fn.params}
        return set()

    def page_props(self, line: int) -> Val:
        slug = self.new_source(line, "params", part="*")
        if "[..." not in self.module.rel:
            slug = slug.map(lambda f: f.add_weak("this kind of route value cannot contain /", "path")
                            .add_safe("this kind of route value cannot contain /", "redirect"))
        return Val(fields=(("params", slug), ("searchParams", self.new_source(line, "searchParams", part="*"))))

    def global_value(self, node: T.Name) -> Val:
        if node.id in ("req", "request") and self.fn is not None:
            return Val(cls="req")
        if node.id in ("location", "document", "window", "process", "Math", "globalThis"):
            return Val(fn=f"ext:{node.id}")
        return UNKNOWN

    def page_source(self, line: int, label: str, **options) -> Val:
        return self.new_source(line, label, kind="page", **options)

    def member_hook(self, value: Val, name: str, node):
        line = getattr(node, "line", 0)
        if value.cls == "req":
            shown = dotted(node) if isinstance(node, T.Member) else ""
            label = shown or f"request.{name}"
            if name in ("req", "request"):
                return value
            if name in J.REQUEST_DATA:
                source = self.new_source(line, label, structured=name in J.STRUCTURED, part="*")
                if self.fn is not None and "schema" in self.fn.marks:
                    source = source.map(lambda f: replace(f, structured=False).add_weak("this route checks its input with a schema"))
                if name in ("body", "query") and self.a.validates:
                    source = source.map(lambda f: f.add_weak(
                        "this project has a validation step, so check that it covers this value", "nosqli", "mass"))
                if name in ("params", "query") and self.fn is not None and self.fn.name in J.SERVER_PROPS and "[..." not in self.module.rel:
                    source = source.map(lambda f: f.add_weak("this kind of route value cannot contain /", "path"))
                return source
            if name in J.REQUEST_ADDRESS:
                source = self.new_source(line, label)
                return replace(source.map(lambda f: f.add_safe(SAFE_SITE, "redirect", "ssrf")), kind="siteurl")
            return UNKNOWN
        if value.kind in ("siteurl", "url"):
            if name in ("searchParams", "search", "hash", "query"):
                flows = tuple(replace(f, safe=frozenset(s for s in f.safe if s[1] != SAFE_SITE), part="*")
                              for f in value.flows)
                return Val(tuple(self.relabel(f, f"{f.label}.{name}") for f in flows))
            if value.kind == "url" and name in ("hostname", "host", "origin"):
                return Val(value.flows, kind="urlparts")
            if value.kind == "url" and name == "protocol":
                return Val(value.flows, kind="urlscheme")
            if name in ("origin", "host", "hostname", "protocol", "port"):
                return UNKNOWN
            return Val(value.flows, kind=value.kind if name != "pathname" else "")
        if value.fn.startswith("ext:"):
            full = f"{value.fn[4:]}.{name}".removeprefix("window.").removeprefix("globalThis.")
            if full in J.PAGE_SOURCES:
                source = self.page_source(line, full, part="*" if full.endswith(("search", "hash")) else "")
                if full.endswith(("href", "URL", "documentURI", "pathname")):
                    return replace(source.map(lambda f: f.add_safe(SAFE_SITE, "redirect")), kind="siteurl")
                return source
            return Val(fn=f"ext:{full}")
        if value.cls == "event" and name == "data":
            return self.page_source(line, "a message from another window (event.data)", structured=True, part="*")
        if value.cls == "router" and name == "query":
            return self.page_source(line, "router.query", part="*")
        if name in ("length", "size", "lastModified") and value.flows:
            return CONST
        return None

    def call_hook(self, node, full, last, receiver):
        line = node.line
        # request.json(), request.query("id"), req.get("host")
        if receiver.cls == "req" and last in J.REQUEST_CALLS:
            first = node.args[0].value if node.args and isinstance(node.args[0], T.Const) else None
            label = f"{dotted(node.func) or 'request.' + last}({first!r})" if isinstance(first, str) else \
                f"{dotted(node.func) or 'request.' + last}()"
            whole = last in ("json", "formData", "parseBody", "valid", "query") and not (last == "query" and first)
            source = self.new_source(line, label, structured=last in J.STRUCTURED and last != "query",
                                     part="*" if whole else "")
            if isinstance(first, str) and first.lower() in ("referer", "referrer", "user-agent", "x-forwarded-for", "origin"):
                source = source.map(lambda f: f.add_weak(f"another website cannot easily choose the {first} header", "redirect", "xss"))
            return source.map(lambda f: f.add_weak("the value is checked by a schema")) if last == "valid" else source
        # searchParams.get("q"), formData.get("title"), cookies().get("id")
        if last in ("get", "getAll") and receiver.flows and node.args and any(f.part == "*" for f in receiver.flows):
            key = self.eval(node.args[0])
            text = f'"{key.text}"' if key.text is not None else "..."
            flows = tuple(replace(self.relabel(f, f"{f.label}.{last}({text})"), part="", structured=False)
                          if f.kind != "param" else f for f in receiver.flows)
            return Val(flows)
        if full in ("next/headers.cookies", "next/headers.headers"):
            return self.new_source(line, f"{last}()", part="*")
        if full in J.PAGE_HOOKS:
            return self.page_source(line, f"{last}()", part="*")
        if full in J.PAGE_PAIR_HOOKS:
            return Val(items=(self.page_source(line, f"{last}()", part="*"), UNKNOWN))
        if full in ("next/router.useRouter", "next/navigation.useRouter"):
            return Val(cls="router")
        if full == "Math.random":
            return Val((Flow("random", "Math.random()", (self.step(line, "A predictable value is made with `Math.random()`"),)),))
        if full == "import" or full == "require":
            for argument in node.args:
                self.eval(argument)
            if node.args and isinstance(node.args[0], T.Const) and isinstance(node.args[0].value, str):
                target = self.a.resolve(self.module, node.args[0].value)
                if target is None:
                    return Val(fn="ext:" + node.args[0].value.removeprefix("node:"))
                return Val(fields=tuple((key, self.a.exported(target, key)) for key in target.exports), kind="module")
        return self.schema_call(node, full, last, receiver)

    # --- zod and other schema libraries ------------------------------------------------------------
    def schema_call(self, node, full, last, receiver):
        found = J.SCHEMA_LIBRARY.match(full)
        if found and receiver.kind != "schema":
            name = found.group(1)
            args = [self.eval(a) for a in node.args]
            if name in ("object", "strictObject", "looseObject") and args and args[0].fields is not None:
                return Val(kind="schema", cls="object", fields=args[0].fields)
            if name in J.SCHEMA_SAFE:
                return Val(kind="schema", cls="safe")
            if name in ("array", "optional", "nullable", "lazy") and args:
                return replace(args[0], kind="schema") if args[0].kind == "schema" else Val(kind="schema", cls="text")
            if name in ("parse", "safeParse") and len(args) > 1 and args[0].kind == "schema":     # valibot
                return self.apply_schema(args[0], args[1], full, last)
            if name in J.SCHEMA_ANY:
                return Val(kind="schema", cls="any")
            return Val(kind="schema", cls="text") if name in J.SCHEMA_TEXT else None
        if full in ("zod.z.coerce", "zod.coerce"):
            return None
        if receiver.kind == "schema":
            args = [self.eval(a) for a in node.args]
            if last in ("parse", "safeParse", "parseAsync", "safeParseAsync", "validate", "validateSync", "validateAsync", "cast"):
                value = self.apply_schema(receiver, args[0] if args else UNKNOWN, full, last)
                return value
            if last in J.SCHEMA_SAFE:
                return replace(receiver, cls="safe")
            if last in ("extend", "merge", "augment") and args and args[0].fields is not None and receiver.fields is not None:
                return replace(receiver, fields=tuple({**dict(receiver.fields), **dict(args[0].fields)}.items()))
            if last == "regex" and args and args[0].kind == "regex" and strict_pattern(args[0].prefix, "test"):
                return replace(receiver, cls="safe")
            if last == "passthrough":
                return Val(kind="schema", cls="any")
            if last in ("or", "and", "transform", "pipe"):
                return Val(kind="schema", cls="text")
            return receiver
        if last == "input" and node.args:                       # tRPC: .input(schema).mutation(({ input }) => ...)
            schema = self.eval(node.args[0])
            if schema.kind != "schema" and re.search(r"(?i)procedure|trpc|router|action", full):
                schema = Val(kind="schema", cls="unknown")
            if schema.kind == "schema":
                return Val(kind="procedure", fields=(("input", schema),))
        if receiver.kind == "procedure" and last not in J.VALIDATED_CALLS:
            for argument in node.args:
                self.eval(argument)
            return receiver
        if last in ("parse", "safeParse", "parseAsync", "safeParseAsync") and re.search(
                r"(?i)schema|validat|dto", full) and node.args:
            return self.apply_schema(Val(kind="schema", cls="unknown"), self.eval(node.args[0]), full, last)
        return None

    def apply_schema(self, schema: Val, value: Val, full: str, how: str) -> Val:
        def change(flow: Flow) -> Flow:
            if flow.kind == "random":
                return flow
            flow = replace(flow, part="" if flow.kind != "param" else flow.part)
            if schema.cls != "any":
                flow = replace(flow, structured=False).add_safe("checked by a schema", "nosqli")
            if schema.cls == "safe":
                flow = flow.add_safe("the schema only accepts a number, an ID or a fixed choice")
            elif schema.cls == "unknown":
                flow = flow.add_weak(f"checked by `{full}`, which the scanner cannot see")
            return flow
        if schema.fields is not None:
            fields = tuple((key, self.apply_schema(item, self.member(value, key, None), full, "") if item.kind == "schema"
                            else self.member(value, key, None)) for key, item in schema.fields)
            result = Val(merge_flows(*(v.flows for _, v in fields)), fields=fields, kind="object")
        else:
            result = Val(tuple(change(f) for f in value.flows))
        if how.startswith("safeParse"):
            return Val(result.flows, fields=(("data", result), ("success", CONST), ("error", UNKNOWN)))
        return result

    # === Functions given to other functions ==============================================================
    def callback(self, node, full, last, receiver, index, fn):
        if index and any(isinstance(a, T.Obj) and any(key == "schema" for key, _ in a.items) for a in node.args[:index]):
            fn.marks.add("schema")                  # Fastify checks the request with this schema first
        if last in J.LIST_CALLS and index == 0 and isinstance(node.func, T.Member):
            return {0: element_of(receiver), 1: CONST}
        if last == "reduce":
            return {0: UNKNOWN, 1: element_of(receiver)}
        if last == "then" and index == 0:
            return {0: receiver}
        if last == "addEventListener" and node.args and isinstance(node.args[0], T.Const) and node.args[0].value == "message":
            text = "\n".join(self.module.source.lines[fn.line - 1:fn.end])
            return {0: UNKNOWN if ".origin" in text else Val(cls="event")}
        if last in J.VALIDATED_CALLS and isinstance(node.func, T.Member) and fn.params:
            first = fn.params[0].target
            keys = [key for key, _, _ in first.items] if isinstance(first, T.ObjPat) else []
            used = [k for k in keys if k in J.VALIDATED_KEYS]
            if used and (receiver.kind == "procedure" or last != "query" and "input" in "".join(used).lower()
                         or "input" in used):
                fields = []
                for key in used:
                    source = self.new_source(fn.line, key, part="*")
                    schema = dict(receiver.fields or ()).get("input") if receiver.kind == "procedure" else None
                    fields.append((key, self.apply_schema(schema, source, key, "") if schema is not None else source))
                return {0: Val(fields=tuple(fields))}
        return None

    # === Dangerous functions ==================================================================================
    def shown(self, node, last: str) -> str:
        return dotted(node.func) or (last if isinstance(node.func, T.Member) else self.full(node.func)) or "this call"

    def check_call(self, node, full, last, receiver, args) -> None:
        line, name = node.line, self.shown(node, last)
        first = args[0] if args else UNKNOWN
        owner = self.full(node.func.obj) if isinstance(node.func, T.Member) else ""

        # --- SQL ---
        text = first
        if first.fields is not None:
            entries = dict(first.fields)
            text = entries.get("text") or entries.get("sql") or (UNKNOWN if "query" not in entries else entries["query"])
        is_db = bool(J.DATABASE.search(owner.removesuffix("()").rpartition(".")[2] or owner))
        if last in J.SQL_ALWAYS and args and (last != "unsafe" or is_db):
            self.sink(line, "sqli", name, text)
        elif last == "raw" and args and re.search(r"(?i)(?:sql|prisma|knex|db|drizzle\S*)$", owner):
            self.sink(line, "sqli", name, text)
        elif last in J.SQL_METHODS and args and isinstance(node.func, T.Member) and text.kind != "sqlsafe":
            if is_db and (last in ("query", "execute", "$queryRaw", "$executeRaw") or text.sql or any(
                    f.kind == "web" for f in text.flows)) and not (last == "get" and not text.sql):
                self.sink(line, "sqli", name, text)
            elif text.sql and text.built:
                self.sink(line, "sqli", name, text)
        elif last in J.SQL_CHAIN and first.built and first.flows and not first.kind:
            self.sink(line, "sqli", name, first, risky=False)
        elif last == "rpc" and len(args) > 1 and args[1].fields is not None:
            for key, value in args[1].fields:
                if key in ("sql", "query", "query_text", "sql_query"):
                    self.sink(line, "sqli", name, value, risky=False)
        if last in ("or", "filter", "not") and args and re.search(r"\.from\(\)", full) and first.built:
            self.sink(line, "filter", name, first, risky=False)

        # --- system commands and code ---
        from_process = J.PROCESS_MODULES.match(full) or full in J.EXEC
        if last in J.EXEC and from_process or full in ("execa.execaCommand", "execa.command", "shelljs.exec"):
            self.sink(line, "cmdi", name, first)
        elif last in J.SPAWN and (J.PROCESS_MODULES.match(full) or full in J.SPAWN):
            options = next((dict(a.fields) for a in args[1:] if a.fields is not None), {})
            shell = "shell" in options and options["shell"].const
            listed = args[1] if len(args) > 1 else UNKNOWN
            if shell:
                self.sink(line, "cmdi", name, join_text([first, Val(text=" ", const=True), replace(listed, items=None, fields=None)]))
            elif re.search(r"(?:^|/)(?:sh|bash|zsh|cmd|powershell)(?:\.exe)?$", first.text or "") and listed.items:
                self.sink(line, "cmdi", name, listed.items[-1])
            else:
                self.sink(line, "cmdi", name, first, risky=False)
        if full in J.CODE or node.new and full == "Function":
            self.sink(line, "codei", f"new {name}" if node.new else name, args[-1] if args else UNKNOWN)
        elif full in ("setTimeout", "setInterval") and first.built:
            self.sink(line, "codei", name, first, risky=False)

        # --- files ---
        if last in J.FILE_METHODS and (J.FILE_MODULES.match(full) or full.startswith("fs.")):
            self.sink(line, "path", name, first)
        elif last in ("sendFile", "download") and J.RESPONSE.match(owner):
            rooted = any("root" in dict(a.fields) for a in args[1:] if a.fields is not None) or owner == "reply" and len(args) > 1
            if not rooted:
                self.sink(line, "path", name, first)
        elif last == "mv" and re.search(r"(?i)file|upload|image|avatar|photo|picture|document|attachment", owner):
            self.sink(line, "path", name, first)              # express-fileupload: req.files.photo.mv("public/" + name)
        elif full in ("Bun.file", "Deno.readFile", "Deno.readTextFile", "Deno.writeTextFile", "Deno.remove"):
            self.sink(line, "path", name, first)

        # --- requests made by the server ---
        if J.REQUESTERS.match(full) and "client" not in self.module.marks:
            target = first
            if first.fields is not None:
                target = dict(first.fields).get("url", UNKNOWN)
            self.sink(line, "ssrf", name, target)

        # --- the answer to the browser ---
        if last in ("send", "write", "end") and J.RESPONSE.match(owner) and self.sends_html(node, first):
            self.sink(line, "xss", name, first)
        elif last == "html" and J.RESPONSE.match(owner):
            self.sink(line, "xss", name, first)
        elif node.new and full in ("Response", "NextResponse", "next/server.NextResponse") and len(args) > 1 \
                and "text/html" in deep_text(args[1]):
            self.sink(line, "xss", f"new {name}", first)
        if J.REDIRECTS.match(full) or last == "redirect" and (J.RESPONSE.match(owner) or owner == "Astro"):
            target = args[1] if len(args) > 1 and (first.text or "").isdigit() else first
            self.sink(line, "redirect", name, target)
        elif last in ("setHeader", "set", "header", "writeHead") and len(args) > 1:
            if (first.text or "").lower() == "location":
                self.sink(line, "redirect", name, args[1])
        elif last in ("push", "replace") and receiver.cls == "router":
            if first.fields is not None:
                first = dict(first.fields).get("pathname", UNKNOWN)
            self.sink(line, "redirect", name, first)
        elif full in ("location.assign", "location.replace", "window.location.assign", "window.location.replace"):
            self.sink(line, "redirect", name, first)

        # --- HTML in the browser ---
        if last in J.HTML_CALLS and len(args) > J.HTML_CALLS[last]:
            self.sink(line, "xss", name, args[J.HTML_CALLS[last]], risky=first.built or len(args) > 1 and args[1].built)
        elif full in ("document.write", "document.writeln"):
            self.sink(line, "xss", name, first, risky=False)
        elif last in J.JQUERY_HTML and re.match(r"^(?:\$|jQuery|jquery)\(\)", full):
            self.sink(line, "xss", name, first, risky=False)

        # --- databases without SQL ---
        if last in J.MONGO_QUERY and args and "prisma" not in full.lower() and any(J.MONGO_LIBRARY.match(s) for s in self.a.libraries):
            self.mongo(line, name, first)
        elif last in J.PRISMA_LOOSE and first.fields is not None and "prisma" in full.lower():
            where = dict(first.fields).get("where")
            for key, value in (where.fields or ()) if where is not None else ():
                if J.SECRET_FIELD.search(key):
                    self.sink(line, "nosqli", name, value, risky=False)
        if last in J.MASS_WRITE and isinstance(node.func, T.Member):
            self.mass_assignment(line, name, full, last, args)

        # --- the rest ---
        if J.TEMPLATES.match(full):
            self.sink(line, "ssti", name, first, risky=False)
        elif J.DESERIALIZE.match(full):
            self.sink(line, "deser", name, first)
        elif last in ("merge", "defaultsDeep", "mergeWith", "set", "setWith") and re.match(r"^(?:lodash|_)\b", full):
            for value in args[1:]:
                if any(f.structured for f in value.flows):
                    self.sink(line, "proto", name, replace(value, flows=tuple(f for f in value.flows if f.structured)), risky=False)

    def sends_html(self, node, value: Val) -> bool:
        if value.fields is not None or value.items is not None or all(f.part == "*" for f in value.flows) and value.flows:
            return False                                  # objects are sent as JSON
        if not value.flows:
            return False
        if self.fn is not None:
            text = "\n".join(self.module.source.lines[self.fn.line - 1:node.line])
            if re.search(r"(?i)(?:type|header|headers|content-type)\W.{0,40}(?:json|text/plain|octet-stream|image/|text/csv|"
                         r"application/|audio/|event-stream)", text):
                return False
        return True

    def mongo(self, line: int, name: str, query: Val) -> None:
        if query.fields is None:
            self.sink(line, "nosqli", name, query, risky=False)
            return
        for key, value in query.fields:
            if key == "$where":
                self.sink(line, "codei", f"{name} with $where", value, risky=False)
            elif value.fields is not None:
                for operator, inner in value.fields:
                    if operator in ("$regex", "$eq"):
                        continue
                    self.sink(line, "nosqli", name, inner, risky=False)
            else:
                self.sink(line, "nosqli", name, value, risky=False)

    def mass_assignment(self, line: int, name: str, full: str, last: str, args: list[Val]) -> None:
        places = []
        for index, value in enumerate(args[:2]):
            entries = dict(value.fields) if value.fields is not None else {}
            if "prisma" in full.lower() or "data" in entries:
                places += [entries[k] for k in ("data", "create", "update") if k in entries]
            elif index == 0 and last in ("findByIdAndUpdate", "findOneAndUpdate", "updateOne", "updateMany", "set"):
                continue
            else:
                places.append(value)
        if not re.search(r"(?i)prisma|\.from\(\)|\.insert\(\)|\.update\(\)|model|db\b|repo|user|account|profile|order|collection", full):
            return
        for value in places:
            whole = tuple(f for f in value.flows if f.part in ("*", "") and (f.kind == "param" or f.part == "*"))
            if whole and (value.fields is None or any(f.part == "*" for f in whole)):
                self.sink(line, "mass", name, Val(whole), risky=False)

    def check_assign(self, target, value: Val, line: int) -> None:
        name = target.name if isinstance(target, T.Member) else target.id if isinstance(target, T.Name) else ""
        if must_be_secret(name):
            self.sink(line, "random", f"`{name}`", value, risky=False)
        if not isinstance(target, T.Member):
            return
        if name in J.HTML_PROPERTIES:
            self.sink(line, "xss", dotted(target) or name, value, risky=value.built)
        elif name in ("href", "location") and self.full(target).removeprefix("window.").removeprefix("document.") in (
                "location.href", "location") or dotted(target) in ("window.location", "document.location"):
            self.sink(line, "redirect", dotted(target), value)

    def bind(self, target, value, line, quiet=False):
        super().bind(target, value, line, quiet)
        # exports.search = ..., module.exports = { search }
        if isinstance(target, T.Member):
            key = dotted(target)
            if key == "module.exports" and value.fields is not None:
                for name, item in value.fields:
                    self.env.setdefault(name, item)
            elif key == "module.exports":
                self.env["default"] = value
            elif key.startswith(("exports.", "module.exports.")):
                self.env.setdefault(target.name, value)

    def e_Name(self, node):
        if node.id == "location" and node.id not in self.env:
            return Val(fn="ext:location")
        return super().e_Name(node)

    def e_Tagged(self, node):
        parts = [self.eval(p) for p in node.parts]
        full = self.full(node.tag)
        if full.endswith("String.raw") or not full:
            return join_text(parts)
        if J.SQL_SAFE_TAGS.search(full):
            for part in parts:                                # sql`... ${sql.raw(x)}` was already reported at sql.raw
                if part.kind == "schema":
                    break
            return Val(const=True, kind="sqlsafe")
        return UNKNOWN

    def e_Jsx(self, node):
        attrs = {}
        for name, value, line in node.attrs:
            attrs[name] = self.eval(value)
            if name == "dangerouslySetInnerHTML":
                html = dict(attrs[name].fields).get("__html", UNKNOWN) if attrs[name].fields is not None else attrs[name]
                code_like = node.tag.lower() in ("style", "script")
                self.sink(line, "xss", "dangerouslySetInnerHTML", html, risky=not code_like and html.kind != "clean")
            elif name in ("href", "src", "action") and node.tag in ("a", "iframe", "form") and any(
                    f.kind in ("page", "web") for f in attrs[name].flows) and not attrs[name].built:
                value = attrs[name].map(lambda f: f.add_weak("only a javascript: address is dangerous here"))
                self.sink(line, "xss", f"the {name} of <{node.tag}>", value, risky=False)
        for child in node.children:
            self.eval(child)
        if node.tag[:1].isupper():
            uid = (self.lookup(node.tag) or UNKNOWN).fn
            if uid in self.a.functions:
                call = T.Call(T.Name(node.tag, node.line), [], node.line)
                self.call_project(call, uid, [Val(merge_flows(*(v.flows for v in attrs.values())), fields=tuple(attrs.items()))])
        return UNKNOWN

    # === What other functions give back =========================================================================
    def result(self, node, full, last, receiver, args, returned):
        first = args[0] if args else UNKNOWN
        if full in J.NUMBERS:
            return Val(first.map(lambda f: f.add_safe("converted to a number")).flows, const=True)
        if full == "String" or last == "toString" and not isinstance(node.func, T.Name) and receiver.flows:
            value = first if full == "String" else receiver
            return value.map(lambda f: replace(f, structured=False, part="" if f.kind != "param" else f.part)
                             .add_safe("converted to text", "nosqli"))
        if full in ("Boolean", "isNaN", "Number.isNaN", "typeof"):
            return CONST
        if J.HTML_CLEANERS.search(full):
            clean = first.map(lambda f: f.add_safe(f"cleaned by `{self.shown(node, last)}`", "xss"))
            return replace(clean, const=not clean.flows, kind="clean", items=None, fields=None)
        if full in ("encodeURIComponent",):
            return first.map(lambda f: f.add_safe("encoded with encodeURIComponent", "xss", "ssrf", "redirect", "path", "filter"))
        if J.SHELL_ESCAPE.search(full):
            return Val(merge_flows(*(a.map(lambda f: f.add_safe("escaped for the shell", "cmdi")).flows for a in args)))
        if J.SQL_ESCAPE.search(full) and args and full not in ("escape", "RegExp.escape"):
            return first.map(lambda f: f.add_safe("escaped for SQL", "sqli"))
        if full in ("path.basename", "path.extname", "path.parse"):
            return first.map(lambda f: f.add_safe(f"`{full}` removes the folders", "path"))
        if full in ("path.resolve", "path.join", "path.normalize"):
            joined = join_text(args)
            return Val(joined.flows, const=joined.const, kind="realpath")
        if full in ("fs.realpathSync", "fs.realpath", "fs/promises.realpath"):
            return replace(first, kind="realpath")
        if full == "URL":
            return self.make_url(args)
        if full == "JSON.parse":
            return Val(tuple(replace(f, structured=True) if f.kind != "param" else f for f in first.flows), const=first.const)
        if full == "Promise.all" or full == "Promise.allSettled":
            return first
        if full in J.WRAPPERS and first.fn:
            return Val(fn=first.fn)
        if full in ("useMemo", "react.useMemo") and first.fn in self.a.summaries:
            self.a.now.used.add(first.fn)
            return self.a.summaries[first.fn].returns or UNKNOWN
        if full in ("useState", "react.useState", "useRef", "react.useRef"):
            return Val(items=(first, UNKNOWN)) if last == "useState" else Val(fields=(("current", first),))
        if full in ("axios.create", "got.extend", "ky.create"):
            return Val(cls="instance")
        if full in J.PASS_FUNCTIONS or full.replace("lodash", "_") in J.PASS_FUNCTIONS:
            return Val(merge_flows(*(a.flows for a in args)), const=bool(args) and all(a.const for a in args),
                       text=first.text if full in ("decodeURIComponent",) else None)
        if full.startswith("Math.") and full.count(".") == 1:
            return Val(tuple(f for a in args for f in a.flows if f.kind == "random"), const=True)
        if full in ("Object.keys", "crypto.randomUUID", "crypto.randomBytes", "Date.now", "Date", "performance.now"):
            return CONST
        if isinstance(node.func, T.Member):
            value = self.method_result(node, last, full, receiver, args, returned)
            if value is not None:
                return value
        if last in ("push", "unshift", "set", "append", "add") and args and isinstance(node.func, T.Member):
            for value in args:
                if value.flows:
                    self._grow(node.func.obj, replace(value, flows=tuple(
                        replace(f, part="" if f.kind != "param" else f.part) for f in value.flows)))
            return receiver
        functions = [a.fn for a in args if a.fn and not a.fn.startswith("ext:")]
        if len(functions) == 1 and not isinstance(node.func, T.Member):
            return Val(fn=functions[0])                       # withAuth(async (req) => ...)
        if re.search(r"(?i)sanitiz|clean|escape|purif|encode|validate|filter|strip|normali[sz]e|decode", last):
            flows = merge_flows(*(a.flows for a in args))
            return Val(flows).map(lambda f: f.add_weak(f"passes through `{self.shown(node, last)}`, which the scanner cannot see"))
        return UNKNOWN

    def make_url(self, args: list[Val]) -> Val:
        first, base = args[0] if args else UNKNOWN, args[1] if len(args) > 1 else None
        if not first.flows:
            if first.kind == "siteurl" or base is None:
                return replace(first, kind="siteurl") if first.kind == "siteurl" else UNKNOWN
            return UNKNOWN                                   # new URL("/login", request.url) stays on this site
        if first.kind == "siteurl":
            return Val(first.flows, kind="siteurl")
        return Val(first.flows, kind="url", prefix=first.prefix)

    def method_result(self, node, last, full, receiver, args, returned):
        if last in ("map", "flatMap", "then") and returned is not None:
            return Val(returned.flows, const=returned.const, built=returned.built, sql=returned.sql) if last != "then" else returned
        if last in ("filter", "sort", "find", "findLast", "catch", "finally") and (receiver.flows or receiver.items):
            return receiver if last in ("filter", "sort", "catch", "finally") else element_of(receiver)
        if last in ("replace", "replaceAll") and args and receiver != UNKNOWN:
            pattern = args[0]
            if pattern.kind == "regex" and LETTERS_ONLY.match(pattern.prefix) and len(args) > 1 and args[1].const:
                return receiver.map(lambda f: f.add_safe("all other characters are removed"))
            value = receiver.map(lambda f: f.add_weak("some characters are replaced, which may not be enough"))
            return join_text([replace(value, text=None), *[a for a in args[1:2] if a.flows]]) if value.flows else replace(
                receiver, text=None, flows=merge_flows(*(a.flows for a in args[1:2])))
        if last == "join" and (receiver.items is not None or receiver != UNKNOWN):
            parts = list(receiver.items) if receiver.items is not None else [receiver]
            value = join_text([replace(p, items=None, fields=None) for p in parts]) if parts else CONST
            return replace(value, built=value.built or receiver.built, sql=value.sql or receiver.sql, text=None)
        if last == "concat" and args:
            return join_text([replace(v, items=None, fields=None) for v in (receiver, *args)])
        if last == "split" and receiver.flows:
            return Val(receiver.flows)
        if last in J.SAME_TEXT and (receiver.flows or receiver.const):
            if last in ("text", "json", "formData", "get") and not receiver.flows:
                return UNKNOWN
            return replace(receiver, text=None if last not in ("toString", "valueOf", "trim") else receiver.text,
                           items=None if last not in ("clone", "reverse", "values") else receiver.items, fn="",
                           kind=receiver.kind if receiver.kind in ("siteurl", "url") else "")
        if receiver.kind == "url" and last in ("toString", "toJSON"):
            return receiver
        return None

    # === Conditions ===================================================================================================
    def stops(self, node):
        return isinstance(node, T.Call) and self.full(node.func) in J.STOP_CALLS

    def guard_call(self, node, yes, no):
        func, args = node.func, node.args
        if not args:
            return
        full = self.full(func)
        if isinstance(func, T.Member):
            name, owner = func.name, self.eval(func.obj)
            value = self.eval(args[0])
            if name in ("includes", "has", "hasOwnProperty", "hasOwn", "indexOf", "some", "find"):
                subject, node_of = value, args[0]
                if name == "hasOwn" and len(args) > 1:
                    subject, node_of = self.eval(args[1]), args[1]
                if name in ("some", "find") and isinstance(args[0], T.Fn):          # ALLOWED.some(a => a === x)
                    for item in T.walk(args[0].body):
                        if isinstance(item, T.Compare) and item.op == "==":
                            for side in (item.left, item.right):
                                inner = self.eval(side)
                                if inner.flows and not owner.flows:
                                    self.checked(yes, side, inner, "compared with a list of allowed values")
                    return
                if subject.flows and not owner.flows:
                    self.checked(yes, node_of, subject, "compared with a list of allowed values")
                elif owner.flows and value.text is not None:
                    self.guard_contains(func.obj, owner, value.text, yes, no)
                return
            if name == "test" and owner.kind == "regex":
                self.guard_regex(owner, args[0], yes)
                return
            if name in ("match", "search") and value.kind == "regex" and owner.flows:
                self.guard_regex(value, func.obj, yes)
                return
            if name == "startsWith" and owner.flows:
                if value.text in ("//", "/\\"):
                    self.mark(no, func.obj, "safe", "does not start with //", ("noslash",))
                else:
                    self.guard_start(func.obj, owner, value, yes)
                return
            if name == "endsWith" and owner.flows:
                if owner.kind == "urlparts" and (value.text or "").startswith("."):
                    self.checked(yes, func.obj, owner, "must end with a fixed domain")
                else:
                    self.mark(yes, func.obj, "weak", "only the end of the text is checked")
                return
            if owner.flows or name in ("get", "json", "query", "send"):
                return
        last = full.rpartition(".")[2]
        if last in J.ID_CHECKS:
            self.mark(yes, args[0], "safe", f"checked with {last}()")
            return
        if last in ("isArray",):
            return
        if last in ("isValidObjectId", "isValid") and re.search(r"(?i)objectid|mongoose", full):
            self.mark(yes, args[0], "safe", f"checked with {last}()", ("nosqli",))
            return
        shown = dotted(func)
        for argument in args:
            value = self.eval(argument)
            if value.flows and shown and shown not in ("Boolean", "typeof", "Array.isArray"):
                key = self.variable(argument)
                reason = f"checked by `{shown}`, which the scanner cannot judge"
                if key and value.kind not in ("urlparts", "urlscheme"):
                    self.mark(yes, argument, "weak", reason)
                else:
                    for flow in value.flows:
                        self.mark_origin(yes, flow.origin, reason, None)


def deep_text(value: Val, depth=0) -> str:
    if depth > 3:
        return ""
    return " ".join([value.text or "", *(deep_text(v, depth + 1) for _, v in value.fields or ()),
                     *(deep_text(v, depth + 1) for v in value.items or ())])


class JsEngine(FlowEngine):
    walker = JsWalker

    def __init__(self, modules, should_stop=lambda: False):
        super().__init__(modules, should_stop)
        self.libraries = {spec for m in modules for spec, _ in m.imports.values()}
        self.validates = any(J.VALIDATION_STEP.search(m.source.text) for m in modules)
        self._resolved: dict[tuple[str, str], T.Module | None] = {}

    def depends_on(self, module):
        found = [self.resolve(module, spec) for spec in dict.fromkeys([s for s, _ in module.imports.values()] + module.stars)]
        return [target for target in found if target is not None]

    def resolve(self, module: T.Module, spec: str) -> T.Module | None:
        """Find the project file that `import ... from spec` means."""
        folder = posixpath.dirname(module.rel)
        key = (folder, spec)
        if key not in self._resolved:
            self._resolved[key] = self._find(folder, spec)
        return self._resolved[key]

    def _find(self, folder: str, spec: str) -> T.Module | None:
        if spec.startswith("."):
            return self._file(posixpath.normpath(posixpath.join(folder, spec)))
        short = re.sub(r"^(?:@/|~/|#/|\$lib/|@@/|/)", "", spec)
        if short == spec and "/" not in spec:
            return None
        while True:                                # "@/lib/db" is relative to a folder above this file
            for middle in ("", "src/", "app/", "lib/" if spec.startswith("$lib/") else "", "src/lib/" if spec.startswith("$lib/") else ""):
                found = self._file(posixpath.normpath(posixpath.join(folder, middle + short)))
                if found:
                    return found
            if not folder:
                return None
            folder = posixpath.dirname(folder)

    def _file(self, path: str) -> T.Module | None:
        for ending in ENDINGS:
            if path + ending in self.by_rel:
                return self.by_rel[path + ending]
        return self.by_rel.get(re.sub(r"\.js$", ".ts", path)) or self.by_rel.get(re.sub(r"\.jsx?$", ".tsx", path))

    def exported(self, module: T.Module, name: str, depth: int = 0) -> Val:
        if depth > 6:
            return UNKNOWN
        local = module.exports.get(name)
        if local is None:
            for spec in module.stars:
                target = self.resolve(module, spec)
                if target is not None and target is not module:
                    value = self.exported(target, name, depth + 1)
                    if value != UNKNOWN:
                        return value
            if name == "default" and "module.exports" not in module.exports:
                return Val(fields=tuple((k, self.exported(module, k, depth + 1)) for k in module.exports), kind="module") \
                    if module.exports else UNKNOWN
            return UNKNOWN
        if local in module.imports:
            spec, item = module.imports[local]
            target = self.resolve(module, spec)
            if target is None:
                spec = spec.removeprefix("node:")
                return Val(fn="ext:" + (spec if item in ("*", "default") else f"{spec}.{item}"))
            return self.exported(target, item, depth + 1) if target is not module else UNKNOWN
        self.now.used.add(("env", module.rel))
        value = self.module_env.get(module.rel, {}).get(local)
        if value is not None:
            return value
        if f"{module.rel}:{local}" in self.classes:
            return Val(fn=f"class:{module.rel}:{local}")
        for fn in module.functions:
            if fn.name == local and "method" not in fn.marks:
                return Val(fn=fn.uid)
        return UNKNOWN
