"""Data flow and single-line checks for PHP: plain PHP, Laravel, Symfony, WordPress."""

from __future__ import annotations

import re
from dataclasses import replace

from ..models import LIKELY, POTENTIAL
from ..safe import between
from . import secrets as S
from . import tree as T
from .flow import FlowEngine, Walker
from .python_checks import FILE_TYPE_SIGNS, SENSITIVE_COOKIE, Found
from .python_flow import must_be_secret
from .tree import dotted
from .values import CONST, UNKNOWN, Flow, Val, element_of, join_text, merge_flows

INPUTS = {"$_GET", "$_POST", "$_REQUEST", "$_COOKIE"}
SERVER_KEYS = re.compile(r"^(?:HTTP_|QUERY_STRING|REQUEST_URI|PHP_SELF|PATH_INFO|ORIG_PATH_INFO|argv)")
REQUEST_METHODS = {"input", "get", "query", "post", "all", "cookie", "header", "route", "json", "string", "only", "except", "getContent",
                   "getVar", "getPost", "getGet", "getPostGet", "getCookie", "getParam", "getParsedBody", "getQueryParams", "validated",
                   "validate", "safe", "collect", "getPathInfo", "getQueryString"}
REQUEST_TYPE = re.compile(r"Request(?:Interface)?$")
DATABASE = re.compile(r"(?i)(?:^|\.|\$|_)(?:conn(?:ection|ect)?|con|db|dbh|pdo|mysqli?|link|wpdb|database|sql|dbcon\w*|koneksi|DB|entityManager|em)$")

SQL_FUNCTIONS = {"mysqli_query": 1, "mysqli_multi_query": 1, "mysqli_real_query": 1, "mysqli_prepare": 1, "mysql_query": 0,
                 "mysql_db_query": 1, "pg_query": -1, "pg_send_query": 1, "sqlite_query": -1, "sqlsrv_query": 1, "oci_parse": 1, "odbc_exec": 1}
SQL_METHODS = {"query", "exec", "multi_query", "real_query", "prepare", "raw", "select", "statement", "unprepared", "insert", "update",
               "delete", "get_results", "get_row", "get_var", "get_col", "querySingle", "createQuery", "executeQuery", "executeStatement",
               "rawQuery", "createNativeQuery"}
SQL_ALWAYS = {"whereRaw", "orWhereRaw", "orderByRaw", "selectRaw", "havingRaw", "groupByRaw", "fromRaw", "unprepared"}
COMMANDS = {"system", "exec", "shell_exec", "passthru", "popen", "proc_open", "pcntl_exec"}
CODE = {"eval", "assert", "create_function", "call_user_func", "call_user_func_array"}
FILES = {"file_get_contents": 0, "readfile": 0, "fopen": 0, "file": 0, "unlink": 0, "file_put_contents": 0, "copy": 0, "rename": 0,
         "highlight_file": 0, "show_source": 0, "parse_ini_file": 0, "rmdir": 0, "opendir": 0, "scandir": 0, "mkdir": 0, "simplexml_load_file": 0}
NUMBERS = {"intval", "floatval", "count", "strlen", "abs", "round", "floor", "ceil", "absint", "(int)", "(integer)", "(float)", "(double)",
           "(bool)", "(boolean)", "sizeof", "crc32", "time", "strtotime", "mktime", "boolval", "ord", "number_format", "hexdec", "bindec"}
HTML_SAFE = {"htmlspecialchars", "htmlentities", "strip_tags", "e", "esc_html", "esc_attr", "esc_url", "esc_js", "esc_textarea", "wp_kses",
             "wp_kses_post", "sanitize_text_field", "sanitize_email", "sanitize_key", "h", "esc", "xss_clean", "esc_html__", "json_encode",
             "wp_json_encode", "urlencode", "rawurlencode", "purify", "clean", "base64_encode"}
SQL_SAFE = {"mysqli_real_escape_string", "mysql_real_escape_string", "real_escape_string", "pg_escape_string", "pg_escape_literal", "quote",
            "esc_sql", "escape", "escape_string", "sanitize_key", "sanitize_sql_orderby"}
SAME = {"trim", "ltrim", "rtrim", "strtolower", "strtoupper", "ucfirst", "ucwords", "lcfirst", "substr", "mb_substr", "stripslashes", "nl2br", "implode",
        "join", "explode", "str_pad", "strrev", "urldecode", "rawurldecode", "base64_decode", "html_entity_decode", "htmlspecialchars_decode",
        "utf8_encode", "utf8_decode", "mb_strtolower", "mb_strtoupper", "mb_convert_encoding", "iconv", "array_merge", "array_values",
        "array_filter", "array_map", "wordwrap", "chunk_split", "strval", "(string)", "(array)", "(object)", "wp_unslash", "array_pop", "array_shift", "current",
        "reset", "end", "str_repeat", "strstr", "strtr", "array_unique", "array_reverse", "collect", "str_split", "serialize", "array_slice"}
ONE_WAY = {"md5", "sha1", "hash", "password_hash", "bin2hex", "random_bytes", "uniqid", "crypt", "hash_hmac", "date", "filesize", "filemtime", "is_file",
           "file_exists", "bcrypt", "password_verify", "random_int"}
FETCH = re.compile(r"^(?:mysqli?|pg|sqlite|odbc|oci|sqlsrv)_fetch_\w+$|^fetch(?:_\w+|All|Assoc|Array|Object|Column|Row|Associative|AllAssociative)?$")
NEUTRAL_COLUMN = re.compile(r"(?i)(?:^|_)(?:id|count|total|price|amount|qty|quantity|date|time|at|num|number|status|age|year|month|day|size|rating|stock)$")
TYPE_CHECKS = {"is_numeric", "is_int", "is_integer", "ctype_digit", "ctype_alnum", "ctype_alpha", "ctype_xdigit", "is_float", "is_bool"}


class PhpWalker(Walker):
    harmless_calls = {"trim", "strtolower"}
    common_methods = {"get", "set", "add", "all", "first", "find", "where", "save", "create", "update", "delete", "query", "execute", "prepare", "render",
                      "view", "json", "with", "make", "run", "call", "input", "fetch", "exec", "select", "insert"}

    # === Names ==============================================================================
    def name_hook(self, node):
        name = node.id
        if name in INPUTS:
            return self.new_source(node.line, name, structured=name != "$_COOKIE", part="*")
        if name == "$_SERVER":
            return Val(cls="server")
        if name == "$_FILES":
            return Val(cls="files")
        if name in ("$argv",):
            return self.new_source(node.line, name, kind="local")
        if name == "$request" and self.fn is None:
            return Val(cls="req")
        if not name.startswith("$"):
            uid = self.a.function_names.get(name.lower())
            if uid:
                return Val(fn=uid)
            key = self.class_key(name)
            if key:
                return Val(fn=f"class:{key}")
        return UNKNOWN

    def class_key(self, name: str) -> str:
        return self.a.class_names.get(name.rpartition("\\")[2].lower(), "")

    def param_value(self, index, param):
        if REQUEST_TYPE.search(param.type) or param.name == "$request" and not param.type:
            return Val(cls="req")
        value = self.plain_param(index, param)
        kind = param.type.lower().lstrip("?")
        if kind in ("int", "float", "bool"):
            return value.map(lambda f: f.add_safe(f"must be a {kind}"))
        key = self.class_key(param.type) if param.type else ""
        return Val(cls=key) if key else value

    @staticmethod
    def part_label(label, name):
        return f"{label}['{name}']" if label.startswith("$_") else f"{label}->{name}"

    def member_hook(self, value, name, node):
        line = getattr(node, "line", 0)
        if value.cls == "server":
            if not SERVER_KEYS.match(name):
                return UNKNOWN
            source = self.new_source(line, f"$_SERVER['{name}']")
            if name.startswith("HTTP_"):
                return source.map(lambda f: f.add_weak("another website cannot easily choose this header", "redirect", "xss"))
            if name in ("PHP_SELF", "REQUEST_URI", "PATH_INFO"):
                return source.map(lambda f: f.add_safe("the address stays on this site", "redirect"))
            return source
        if value.cls == "files":
            return Val(cls="file")
        if value.cls == "file":
            return self.new_source(line, f"$_FILES[...]['{name}']") if name in ("name", "type", "full_path") else UNKNOWN
        if value.cls == "req":
            if name in ("query", "request", "cookies", "headers", "attributes"):
                return value
            if name in ("user", "session", "files", "server"):
                return UNKNOWN
            return self.new_source(line, f"$request->{name}", structured=True)
        return None

    # === Calls =================================================================================
    def call_hook(self, node, full, last, receiver):
        line = node.line
        first = node.args[0].value if node.args and isinstance(node.args[0], T.Const) and isinstance(node.args[0].value, str) else None
        is_input = receiver.cls == "req" or re.fullmatch(r"(?:this\.input|this\.request|request\(\)|Request|Input)", dotted_call(node.func))
        if is_input and last in REQUEST_METHODS:
            shown = f"{shown_name(node.func)}({first!r})" if first else f"{shown_name(node.func)}()"
            source = self.new_source(line, shown, structured=True, part="" if first else "*")
            if last in ("validated", "validate", "safe"):
                source = source.map(lambda f: replace(f, part="", structured=False).add_weak("the value is checked by the validation rules"))
            return source
        if is_input and last in ("integer", "boolean", "float", "date"):
            return CONST
        if full == "request" and node.args:
            return self.new_source(line, f"request({first!r})", structured=True)
        if full == "request":
            return Val(cls="req")
        if full == "filter_input" and len(node.args) > 1:
            name = node.args[1].value if isinstance(node.args[1], T.Const) else "..."
            return self.filtered(self.new_source(line, f"filter_input(..., '{name}')"), self.filter_name(node.args, 2))
        if full == "file_get_contents" and first == "php://input":
            return self.new_source(line, "php://input", structured=True, part="*")
        if full in ("rand", "mt_rand", "uniqid", "lcg_value", "microtime", "str_shuffle", "array_rand"):
            for argument in node.args:
                self.eval(argument)
            if full in ("microtime", "array_rand", "str_shuffle") and full != "str_shuffle":
                return CONST
            return Val((Flow("random", f"{full}()", (self.step(line, f"A predictable value is made with `{full}()`"),)),), const=True)
        return None

    @staticmethod
    def filter_name(args, index) -> str:
        return dotted(args[index]) if len(args) > index else ""

    @staticmethod
    def filtered(value: Val, name: str) -> Val:
        if re.search(r"VALIDATE_(?:INT|FLOAT|BOOL|IP|EMAIL)|SANITIZE_NUMBER", name):
            return value.map(lambda f: f.add_safe(f"filtered with {name}"))
        if re.search(r"SANITIZE_(?:SPECIAL|FULL_SPECIAL|STRING|STRIPPED|ENCODED)", name):
            return value.map(lambda f: f.add_safe(f"filtered with {name}", "xss"))
        if name:
            return value.map(lambda f: f.add_weak(f"filtered with {name}, which may not be enough"))
        return value

    def callback(self, node, full, last, receiver, index, fn):
        if full == "array_map" and index == 0 and len(node.args) > 1:
            return {0: element_of(self.eval(node.args[1]))}
        if last in ("map", "each", "filter"):
            return {0: element_of(receiver)}
        return None

    def check_call(self, node, full, last, receiver, args):
        line, name = node.line, shown_name(node.func) if full not in ("echo", "include") else self.keyword(node, full)
        first = args[0] if args else UNKNOWN
        is_method = isinstance(node.func, T.Member)
        lower = full.lower()
        if not is_method:
            if lower in SQL_FUNCTIONS and args:
                index = SQL_FUNCTIONS[lower]
                self.sink(line, "sqli", name, args[index] if len(args) > index else first)
            elif lower in COMMANDS:
                self.sink(line, "cmdi", name, first)
            elif lower in CODE:
                self.sink(line, "codei", name, args[-1] if lower == "create_function" and args else first, risky=lower == "eval")
            elif lower == "include":
                self.sink(line, "fileinc", name, first, risky=False)
            elif lower in FILES and args:
                self.sink(line, "ssrf" if lower == "file_get_contents" and self.is_address(first) else "path", name, first)
            elif lower in ("curl_init", "get_headers", "fsockopen", "wp_remote_get", "wp_remote_post", "getimagesize"):
                self.sink(line, "ssrf", name, first)
            elif lower == "curl_setopt" and len(args) > 2 and dotted(node.args[1]) == "CURLOPT_URL":
                self.sink(line, "ssrf", name, args[2])
            elif lower == "unserialize" and not (len(node.args) > 1 and "allowed_classes" in self.code(line)):
                self.sink(line, "deser", name, first, risky=False)
            elif lower in ("echo", "printf", "print_r", "vprintf", "die", "exit"):
                for value in args if lower != "print_r" or len(args) == 1 else []:
                    self.sink(line, "xss", name, value, risky=False)
            elif lower == "header" and args and re.match(r"(?i)\s*location\s*:\s*", first.text or first.prefix):
                rest = re.sub(r"(?i)^\s*location\s*:\s*", "", first.prefix)
                self.sink(line, "redirect", name, join_text([Val(text=rest, const=True), replace(first, prefix="", text=None)]) if rest else first)
            elif lower in ("redirect", "wp_redirect"):
                self.sink(line, "redirect", name, first)
            elif isinstance(node.func, T.Name) and node.func.id.startswith("$"):
                self.sink(line, "codei", f"{node.func.id}()", self.eval(node.func), risky=False)
            return
        owner = dotted_call(node.func.obj)
        text = first
        if last in SQL_ALWAYS and args:
            self.sink(line, "sqli", name, text)
        elif last in SQL_METHODS and args and first.kind != "prepared" and (
                DATABASE.search(owner) or text.sql or receiver.cls == "database"):
            if last not in ("insert", "update", "delete", "select") or text.sql or owner == "DB" and text.flows:
                self.sink(line, "sqli", name, text)
        elif last in ("to", "away") and re.match(r"(?:redirect\(\)|Redirect)$", owner):
            self.sink(line, "redirect", name, first)
        elif owner == "Http" and last in ("get", "post", "put", "delete", "head"):
            self.sink(line, "ssrf", name, first)
        elif last == "request" and len(args) > 1 and re.search(r"(?i)client|guzzle|http", owner):
            self.sink(line, "ssrf", name, args[1])
        elif last in ("download", "file") and re.match(r"response\(\)|Response$", owner):
            self.sink(line, "path", name, first)
        elif last in ("get", "put", "delete", "download") and re.match(r"Storage|File$", owner):
            self.sink(line, "path", name, first)
        if last in ("create", "update", "fill", "insert", "forceFill", "forceCreate") and args:
            whole = tuple(f for f in first.flows if f.part == "*")
            if whole:
                value = Val(whole)
                if last in ("create", "update", "fill"):
                    value = value.map(lambda f: f.add_weak("the $fillable list of the model may limit the fields"))
                self.sink(line, "mass", name, value, risky=False)

    def keyword(self, node, full: str) -> str:
        found = re.search(r"\b(echo|print|die|exit|include_once|include|require_once|require)\b", self.code(node.line))
        return found.group(1) if found else full

    @staticmethod
    def is_address(value: Val) -> bool:
        return value.prefix.startswith("http") or not value.prefix and bool(value.flows) and not value.built and any(
            re.search(r"(?i)url|uri|link|site|host", f.label) for f in value.flows)

    def check_assign(self, target, value, line):
        name = target.name if isinstance(target, T.Member) else target.id.lstrip("$") if isinstance(target, T.Name) else ""
        if must_be_secret(name):
            self.sink(line, "random", f"`${name}`", value, risky=False)

    def result(self, node, full, last, receiver, args, returned):
        first, lower = args[0] if args else UNKNOWN, full.lower()
        is_method = isinstance(node.func, T.Member)
        if node.new and lower in ("pdo", "mysqli", "sqlite3"):
            return Val(cls="database")
        if FETCH.match(last):
            return Val((Flow("stored", "a value from the database", (self.step(node.line, "A value is read from the database"),), part="*"),))
        if not is_method:
            if lower in NUMBERS:
                return Val(first.map(lambda f: f.add_safe("converted to a number")).flows, const=True)
            if lower in HTML_SAFE:
                safe = ["xss"] + (["ssrf", "redirect"] if "urlencode" in lower else []) + (["sqli", "path", "cmdi"] if lower == "sanitize_key" else [])
                return replace(first.map(lambda f: f.add_safe(f"escaped with `{full}`", *safe)), const=first.const and not first.flows, items=None, fields=None)
            if lower in SQL_SAFE:
                return (args[-1] if lower.startswith(("mysqli_", "pg_")) and args else first).map(lambda f: f.add_safe(f"escaped with `{full}`", "sqli"))
            if lower == "escapeshellarg":
                return first.map(lambda f: f.add_safe("escaped with `escapeshellarg`", "cmdi"))
            if lower == "escapeshellcmd":
                return first.map(lambda f: f.add_weak("`escapeshellcmd` still allows extra options", "cmdi"))
            if lower in ("basename", "pathinfo"):
                return first.map(lambda f: f.add_safe(f"`{full}` removes the folders", "path", "fileinc"))
            if lower == "realpath":
                return replace(first, kind="realpath", text=None)
            if lower == "addslashes":
                return first.map(lambda f: f.add_weak("addslashes is not a safe way to escape SQL", "sqli"))
            if lower == "filter_var":
                return self.filtered(first, self.filter_name(node.args, 1))
            if lower == "parse_url":
                part = dotted(node.args[1]) if len(node.args) > 1 else ""
                return Val(first.flows, kind="urlparts" if part in ("PHP_URL_HOST", "") else "urlscheme" if part == "PHP_URL_SCHEME" else "")
            if lower == "json_decode":
                return Val(tuple(replace(f, structured=True) if f.kind != "param" else f for f in first.flows))
            if lower in ("sprintf", "vsprintf"):
                return self.formatted(args)
            if lower in ("str_replace", "preg_replace", "str_ireplace") and len(args) > 2:
                pattern = args[0].text or ""
                if lower == "preg_replace" and re.fullmatch(r"(.)\[\^[\w\-\\ .]+\]\+?\1[a-z]*", pattern):
                    return args[2].map(lambda f: f.add_safe("all other characters are removed"))
                return replace(args[2].map(lambda f: f.add_weak("some characters are replaced, which may not be enough")), text=None)
            if lower == "compact" or lower == "extract":
                return UNKNOWN
            if lower in SAME:
                flows = merge_flows(*(a.flows for a in args))
                sql = any(a.sql for a in args)
                return Val(flows, const=bool(args) and all(a.const for a in args), sql=sql, built=any(a.built for a in args), items=first.items if lower == "array_values" else None)
            if lower in ONE_WAY:
                return Val(tuple(f for a in args for f in a.flows if f.kind == "random"), const=True)
            if re.search(r"(?i)sanitiz|clean|escape|purif|encode|validate|filter|secure", lower):
                return Val(merge_flows(*(a.flows for a in args))).map(lambda f: f.add_weak(f"passes through `{full}`, which the scanner cannot see"))
            return UNKNOWN
        if last in SQL_SAFE:
            return first.map(lambda f: f.add_safe(f"escaped with `{last}`", "sqli"))
        if last == "prepare" and dotted_call(node.func.obj).endswith("wpdb"):
            return Val(kind="prepared", const=True)
        if last in ("getRealPath", "getPathname", "store", "storeAs", "getSize", "extension", "guessExtension", "hashName", "getMimeType"):
            return UNKNOWN                                   # the server chooses these parts of an uploaded file
        if receiver.flows and last not in ("execute", "query"):
            return Val(receiver.flows)
        return UNKNOWN

    @staticmethod
    def formatted(args: list[Val]) -> Val:
        """sprintf("... %s", $x) puts text together. With %d the value becomes a number."""
        template = args[0].text if args else None
        if template is None:
            return Val(merge_flows(*(a.flows for a in args)), built=True)
        parts, rest = [], list(args[1:])
        for piece in re.split(r"(%(?:\d{1,9}\$)?[-+0 ]{0,9}\d{0,9}(?:\.\d{1,9})?[a-zA-Z%])", template):
            if piece.startswith("%") and len(piece) > 1 and piece != "%%":
                value = rest.pop(0) if rest else UNKNOWN
                if piece[-1] in "dufFeEgGxXob":
                    value = replace(value.map(lambda f: f.add_safe("%d only allows a number")), const=True)
                parts.append(value)
            elif piece:
                parts.append(Val(const=True, text=piece.replace("%%", "%")))
        return join_text([replace(p, items=None, fields=None) for p in parts])

    def member(self, value, name, node):
        if any(f.kind == "stored" for f in value.flows) and NEUTRAL_COLUMN.search(name):
            return UNKNOWN
        return super().member(value, name, node)

    # === Conditions =================================================================================
    def stops(self, node):
        name = node.id if isinstance(node, T.Name) else dotted(node.func) if isinstance(node, T.Call) else ""
        return name.lower() in ("exit", "die", "abort", "wp_die", "dd", "wp_send_json_error")

    def refine_compare(self, test, yes, no):
        if test.op == "instanceof":
            key = self.variable(test.left)
            if key:
                yes[key] = UNKNOWN                            # data from a request is never an object of a class
            return
        for side, other in ((test.left, test.right), (test.right, test.left)):
            if isinstance(side, T.Call) and dotted(side.func) in ("strpos", "stripos", "substr", "strncmp") and side.args:
                owner, value = side.args[0], self.eval(side.args[0])
                needle = self.eval(side.args[1]) if len(side.args) > 1 else UNKNOWN
                if not value.flows:
                    return
                fixed = other.value if isinstance(other, T.Const) else None
                if fixed is False:
                    found, absent = (no, yes) if test.op == "==" else (yes, no)
                    if needle.text is not None:
                        self.guard_contains(owner, value, needle.text, found, absent)
                elif fixed == 0 and test.op in ("==", "!="):
                    self.guard_start(owner, value, needle, yes if test.op == "==" else no)
                elif dotted(side.func) == "substr" and test.op in ("==", "!="):
                    self.guard_start(owner, value, self.eval(other), yes if test.op == "==" else no)
                return
            if isinstance(side, T.Call) and dotted(side.func) == "preg_match" and isinstance(other, T.Const):
                good = yes if (test.op == "==") == bool(other.value) else no
                self.guard_call(side, good, {})
                return
        super().refine_compare(test, yes, no)

    def guard_call(self, node, yes, no):
        name, args = dotted(node.func), node.args
        if not args:
            return
        first = self.eval(args[0])
        if name in ("in_array", "array_search", "array_key_exists") and len(args) > 1:
            if first.flows and not self.eval(args[1]).flows:
                self.checked(yes, args[0], first, "compared with a list of allowed values")
        elif name == "isset":
            for argument in args:
                if isinstance(argument, T.Index):
                    key = self.eval(argument.key)
                    if key.flows and not self.eval(argument.obj).flows:
                        self.checked(yes, argument.key, key, "compared with a list of allowed values")
        elif name in TYPE_CHECKS:
            self.mark(yes, args[0], "safe", f"checked with {name}()")
        elif name == "preg_match" and len(args) > 1:
            pattern = first.text or ""
            body = re.sub(r"^(.)(.*)\1[a-zA-Z]*$", r"\2", pattern, flags=re.S)
            self.guard_regex(Val(prefix=body, kind="regex"), args[1], yes)
        elif name == "filter_var" and len(args) > 1:
            kind = dotted(args[1])
            if re.search(r"VALIDATE_(?:INT|FLOAT|BOOL|IP|EMAIL)", kind):
                self.mark(yes, args[0], "safe", f"checked with {kind}")
            else:
                self.mark(yes, args[0], "weak", f"checked with {kind}, which may not be enough")
        elif name == "str_contains" and len(args) > 1 and first.flows:
            self.guard_contains(args[0], first, self.eval(args[1]).text or "", yes, no)
        elif name == "str_starts_with" and len(args) > 1 and first.flows:
            self.guard_start(args[0], first, self.eval(args[1]), yes)
        elif name and name not in ("empty", "is_array", "is_null", "is_string", "count", "strlen", "file_exists", "is_file", "is_dir"):
            for argument in args:
                if self.eval(argument).flows:
                    self.mark(yes, argument, "weak", f"checked by `{name}`, which the scanner cannot judge")


def dotted_call(node) -> str:
    """`request()->input` as request().input"""
    if isinstance(node, T.Member):
        owner = dotted_call(node.obj)
        return f"{owner}.{node.name}" if owner else node.name
    if isinstance(node, T.Call):
        return f"{dotted_call(node.func)}()"
    return node.id if isinstance(node, T.Name) else ""


def shown_name(node) -> str:
    if isinstance(node, T.Member):
        owner = shown_name(node.obj)
        owner = "$this" if owner == "this" and not node.static else owner
        return f"{owner}{'::' if node.static else '->'}{node.name}"
    if isinstance(node, T.Call):
        return f"{shown_name(node.func)}()"
    return node.id if isinstance(node, T.Name) else "..."


class PhpEngine(FlowEngine):
    walker = PhpWalker

    def __init__(self, modules, should_stop=lambda: False):
        super().__init__(modules, should_stop)
        self.function_names = {}
        for module in modules:
            for fn in module.functions:
                if fn.name and "method" not in fn.marks:
                    self.function_names.setdefault(fn.name.lower(), fn.uid)
        self.class_names = {cls.name.lower(): key for key, (cls, _) in self.classes.items()}


# === Checks that look at one place ================================================================
BLADE_FINE = re.compile(r"csrf|method_field|->links\(|json|\be\(|clean\(|purif|nl2br\(e\(|__\(|trans\(|config\(|\$slot|vite|mix\(|asset\(|render\(")


def check_php(engine: PhpEngine) -> list[Found]:
    found: list[Found] = []
    for module in engine.modules:
        found += _check_module(engine, module)
    return found


def _check_module(engine: PhpEngine, module: T.Module) -> list[Found]:
    found: list[Found] = []
    lines = module.source.lines

    def add(line, vuln, evidence, message, severity=None, secret=""):
        found.append(Found(vuln, module.rel, line, evidence, message, severity, secret))

    if module.rel.endswith(".blade.php"):
        for number, line in enumerate(module.source.short_lines, 1):
            for value in (inside.strip() for _, inside in between(line, "{!!", "!!}")):
                if value and not BLADE_FINE.search(value) and not value.startswith(("'", '"')):
                    add(number, "xss", POTENTIAL, f"`{value}` is printed with {{!! !!}}, so Blade does not escape it. This is a "
                                                  "problem if a user can influence it.")
    scopes = [(1, len(lines), "\n".join(lines))] + [(fn.line, fn.end, "\n".join(lines[fn.line - 1:fn.end])) for fn in module.functions]
    for node in T.walk(module.body):
        if not isinstance(node, T.Call):
            continue
        name = dotted(node.func).lower()
        first = node.args[0] if node.args else None
        text = lines[node.line - 1] if node.line <= len(lines) else ""
        if name in ("md5", "sha1") and first is not None and re.search(r"pass|pwd|secret", " ".join(
                n.id if isinstance(n, T.Name) else n.name for n in T.walk(first) if isinstance(n, (T.Name, T.Member))), re.I):
            add(node.line, "crypto", LIKELY, f"A password is protected with {name}, which can be guessed quickly.", "High")
        elif name == "curl_setopt" and len(node.args) > 2 and re.match(r"CURLOPT_SSL_VERIFY(?:PEER|HOST)", dotted(node.args[1])) \
                and isinstance(node.args[2], T.Const) and node.args[2].value in (False, 0):
            add(node.line, "tls", LIKELY, "The certificate of the other side is not checked.")
        elif name == "ini_set" and isinstance(first, T.Const) and first.value == "display_errors" and len(node.args) > 1 \
                and isinstance(node.args[1], T.Const) and str(node.args[1].value).lower() in ("1", "on", "true"):
            add(node.line, "debug", POTENTIAL, "Error messages with internal details are shown to visitors.")
        elif name == "phpinfo":
            add(node.line, "debug", LIKELY, "phpinfo() shows the whole server configuration to every visitor.")
        elif name == "move_uploaded_file":
            scope = min((s for s in scopes if s[0] <= node.line <= s[1]), key=lambda s: s[1] - s[0])
            if not FILE_TYPE_SIGNS.search(scope[2]) and not re.search(r"in_array|pathinfo|getimagesize|finfo", scope[2]):
                add(node.line, "upload", LIKELY, "Uploaded files are saved, and no check of the file type was found.")
        elif name == "setcookie" and len(node.args) > 1 and isinstance(first, T.Const) and SENSITIVE_COOKIE.search(str(first.value)) \
                and "httponly" not in text.lower() and len(node.args) < 7:
            add(node.line, "cookie", LIKELY, "This login cookie can be read by scripts, because HttpOnly is not set.")
        elif name == "header" and first is not None and re.search(r"Access-Control-Allow-Origin.*HTTP_ORIGIN", text, re.I):
            scope = "\n".join(lines)
            if re.search(r"Access-Control-Allow-Credentials\W+true", scope, re.I) \
                    and not re.search(r"in_array|preg_match|===?\s*['\"]https?:", scope):
                add(node.line, "cors", LIKELY, "Any website may send requests with the cookies of your users.")
        elif name in ("mysqli_connect", "mysqli", "pdo", "mysql_connect") and len(node.args) > 2 and isinstance(node.args[2], T.Const) \
                and isinstance(node.args[2].value, str) and S.looks_like_secret_value(node.args[2].value):
            add(node.line, "secret", LIKELY, "The database password is written in the code.", secret=node.args[2].value)
        elif re.search(r"LIBXML_NOENT", text) and name.rpartition(".")[2] in ("simplexml_load_string", "loadxml", "simplexmlelement", "load"):
            add(node.line, "xxe", LIKELY, "The XML parser is told to load external entities.")
    return found
