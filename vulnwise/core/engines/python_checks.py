"""Finds risky single lines in Python, and protections that seem to be missing.

These checks look at the shape of the code (its syntax tree). They do not need
to follow data, so each one is short.
"""

from __future__ import annotations

import ast
import re

from ..models import HIGH, LIKELY, LOW, MEDIUM, POTENTIAL
from . import secrets as S
from .python_project import Function, Module, Project, dotted

SENSITIVE_COOKIE = re.compile(r"sess|auth|token|login|user|jwt|sid|remember", re.I)
SENSITIVE_ROUTE = re.compile(r"(?:^|[/_\-])(?:admin|delete|remove|destroy|manage|promote|ban|impersonate|"
                             r"settings|users/(?:edit|update)|change[_\-]?role)(?:$|[/_\-<{])", re.I)
PUBLIC_ROUTE = re.compile(r"login|logout|signin|signup|register|health|webhook|forgot|reset", re.I)
LOGIN_SIGNS = re.compile(r"current_user|login_required|session\b|g\.user|request\.user|is_authenticated|"
                         r"jwt_required|get_jwt|verify_token|check_auth|require|permission|abort\(40[13]|"
                         r"authorization|Depends\(|\.role\b|is_admin|owner", re.I)
FILE_TYPE_SIGNS = re.compile(r"allowed|extension|splitext|rsplit|suffix|mimetype|content_type|filetype|magic|"
                             r"endswith|imghdr|validate|Image\.open", re.I)


class Found:
    """What a check reports. `scanner.py` turns it into a Finding."""

    __slots__ = ("vuln", "file", "line", "evidence", "message", "severity", "secret", "fix", "example")

    def __init__(self, vuln, file, line, evidence, message, severity=None, secret=""):
        self.vuln, self.file, self.line = vuln, file, line
        self.evidence, self.message, self.severity, self.secret = evidence, message, severity, secret
        self.fix = self.example = ""      # used instead of the general advice, when set


def check_project(project: Project) -> list[Found]:
    found: list[Found] = []
    for module in project.modules:
        visitor = LineChecks(module)
        visitor.visit(module.tree)
        found += visitor.found
        guarded = _blueprint_is_protected(module)
        for function in module.functions:
            found += check_route(function, guarded)
    found += check_csrf(project)
    return found


class LineChecks(ast.NodeVisitor):
    def __init__(self, module: Module):
        self.module = module
        self.found: list[Found] = []
        self.names: list[str] = []           # names of the functions we are inside

    def add(self, node, vuln, evidence, message, severity=None, secret=""):
        self.found.append(Found(vuln, self.module.source.rel, node.lineno, evidence, message, severity, secret))

    def full(self, node) -> str:
        name = dotted(node)
        first, dot, rest = name.partition(".")
        return self.module.aliases.get(first, first) + dot + rest if name else ""

    def visit_FunctionDef(self, node):
        self.names.append(node.name)
        for decorator in node.decorator_list:
            name = dotted(decorator.func if isinstance(decorator, ast.Call) else decorator)
            if name.rpartition(".")[2] in ("csrf_exempt", "exempt"):
                self.add(decorator, "csrf", POTENTIAL, f"CSRF protection is switched off for `{node.name}`.")
        defaults = node.args.defaults
        for argument, default in zip((node.args.posonlyargs + node.args.args)[-len(defaults):] if defaults else [],
                                     defaults):
            self._secret(default, argument.arg, default)
        self.generic_visit(node)
        self.names.pop()

    visit_AsyncFunctionDef = visit_FunctionDef

    # --- name = value ----------------------------------------------------------
    def visit_Assign(self, node):
        for target in node.targets:
            self._assigned(node, target, node.value)
        self.generic_visit(node)

    def visit_AnnAssign(self, node):
        if node.value is not None:
            self._assigned(node, node.target, node.value)
        self.generic_visit(node)

    def _assigned(self, node, target, value) -> None:
        name = ""
        if isinstance(target, ast.Subscript) and isinstance(target.slice, ast.Constant):
            name = str(target.slice.value)
        else:
            name = dotted(target)
        if not name:
            return
        last = name.rpartition(".")[2]
        self._secret(node, last, value)
        constant = value.value if isinstance(value, ast.Constant) else None
        file = self.module.source.rel.rpartition("/")[2]
        if constant is True and (last in ("DEBUG", "FLASK_DEBUG") and ("settings" in file or "config" in file
                                 or isinstance(target, ast.Subscript)) or name.endswith("app.debug")):
            self.add(node, "debug", LIKELY, "Debug mode is switched on in the settings.")
        if last in ("SESSION_COOKIE_SECURE", "SESSION_COOKIE_HTTPONLY", "CSRF_COOKIE_SECURE") and constant is False:
            self.add(node, "cookie", LIKELY, f"`{last}` is switched off, so the login cookie is not protected.", MEDIUM)
        if last == "WTF_CSRF_ENABLED" and constant is False:
            self.add(node, "csrf", LIKELY, "CSRF protection is switched off for the whole app.")
        if last == "check_hostname" and constant is False or last == "verify_mode" and "CERT_NONE" in ast.unparse(value):
            self.add(node, "tls", LIKELY, "The TLS certificate of the other side is not checked.")
        if last in ("CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL") and constant is True \
                and re.search(r"^\s*CORS_ALLOW_CREDENTIALS\s*=\s*True", self.module.source.text, re.M):
            self.add(node, "cors", LIKELY, "Any website may send requests with the cookies of your users.")
        if last == "MIDDLEWARE" and isinstance(value, (ast.List, ast.Tuple)):
            text = ast.unparse(value)
            if "django" in text and "CsrfViewMiddleware" not in text:
                self.add(node, "csrf", LIKELY, "`CsrfViewMiddleware` is missing from the Django MIDDLEWARE list.")

    def _secret(self, node, name: str, value) -> None:
        if not (isinstance(value, ast.Constant) and isinstance(value.value, str)):
            return
        if S.looks_like_secret_name(name) and S.looks_like_secret_value(value.value):
            self.add(node, "secret", LIKELY, f"`{name}` is set to a fixed text in the code.", secret=value.value)

    def visit_Constant(self, node):
        if isinstance(node.value, str) and len(node.value) >= 16:
            known = S.find_known_key(node.value)
            if known:
                self.add(node, "secret", LIKELY, f"This text has the shape of a real {known[0]}.", secret=node.value)

    def visit_Dict(self, node):
        for key, value in zip(node.keys, node.values):
            if isinstance(key, ast.Constant) and isinstance(key.value, str):
                self._secret(value, key.value, value)
        self.generic_visit(node)

    # --- calls -------------------------------------------------------------------
    def visit_Call(self, node):
        name = self.full(node.func)
        last = node.func.attr if isinstance(node.func, ast.Attribute) else name.rpartition(".")[2]
        options = {k.arg: k.value for k in node.keywords if k.arg}

        def option(key):
            value = options.get(key)
            return value.value if isinstance(value, ast.Constant) else None

        for key, value in options.items():
            self._secret(value, key, value)
        if last == "run" and option("debug") is True:
            self.add(node, "debug", LIKELY, "The app is started with debug=True.", HIGH)
        if option("verify") is False and last != "decode":
            self.add(node, "tls", LIKELY, "The request is sent with verify=False.")
        if name in ("ssl._create_unverified_context", "ssl._create_stdlib_context"):
            self.add(node, "tls", LIKELY, "This creates a connection that does not check certificates.")
        if name.startswith("hashlib."):
            self._hash(node, name, option)
        if re.search(r"(?:^|\.)(?:DES3?|ARC4|ARC2|Blowfish)\.new$", name):
            self.add(node, "crypto", LIKELY, f"`{name}` uses an outdated cipher.")
        if any(dotted(a).endswith("MODE_ECB") for a in node.args + list(options.values())):
            self.add(node, "crypto", LIKELY, "ECB mode shows patterns of the original data in the encrypted data.")
        if last == "set_cookie" and node.args:
            self._cookie(node, options, option)
        if last == "decode" and "jwt" in name.lower():
            text = ast.unparse(node)
            if option("verify") is False or re.search(r"verify_signature['\"]?\s*:\s*False", text) \
                    or re.search(r"algorithms=\[[^\]]*['\"]none['\"]", text, re.I):
                self.add(node, "jwt", LIKELY, "The token is read without checking its signature.")
        if name.endswith(("CORSMiddleware", "flask_cors.CORS")) or last == "add_middleware" and node.args \
                and dotted(node.args[0]).endswith("CORSMiddleware"):
            self._cors(node, name, options, option)
        if last == "XMLParser" and "lxml" in name:
            if option("resolve_entities") is True or option("load_dtd") is True or option("no_network") is False:
                self.add(node, "xxe", LIKELY, "This XML parser is allowed to load external entities.")
        if last == "setFeature" and "external" in ast.unparse(node) and node.args[1:] \
                and isinstance(node.args[1], ast.Constant) and node.args[1].value in (True, 1):
            self.add(node, "xxe", LIKELY, "This XML parser is allowed to load external entities.")
        self.generic_visit(node)

    def _cors(self, node, name, options, option) -> None:
        flask = name.endswith("flask_cors.CORS")
        origins = options.get("origins" if flask else "allow_origins")
        everyone = origins is None and flask and "resources" not in options or origins is not None \
            and ast.unparse(origins) in ("'*'", "['*']", "('*',)") or option("allow_origin_regex") in (".*", "^.*$")
        if everyone and option("supports_credentials" if flask else "allow_credentials") is True:
            uses_cookies = flask or re.search(r"set_cookie|cookies|SessionMiddleware|Cookie\(", self.module.source.text)
            self.add(node, "cors", LIKELY if uses_cookies else POTENTIAL,
                     "Any website may send requests with the cookies of your users." + ("" if uses_cookies else
                                                                                       " This is a problem if the login uses a cookie."))

    def _hash(self, node, name, option) -> None:
        algorithm = name.rpartition(".")[2].lower()
        if algorithm == "new" and node.args and isinstance(node.args[0], ast.Constant):
            algorithm = str(node.args[0].value).lower()
        if algorithm not in ("md5", "sha1", "md4") or option("usedforsecurity") is False:
            return
        around = ast.unparse(node) + " " + " ".join(self.names) + " " + (
            self.module.source.lines[node.lineno - 1] if node.lineno <= len(self.module.source.lines) else "")
        if re.search(r"passw|pwd|secret|token|credential|login", around, re.I):
            self.add(node, "crypto", LIKELY, f"{algorithm.upper()} is used to protect a password or token.", HIGH)
        else:
            self.add(node, "crypto", POTENTIAL, f"{algorithm.upper()} is used here. This is a problem only if the "
                     "result protects something; for a simple checksum it is fine.", LOW)

    def _cookie(self, node, options, option) -> None:
        key = node.args[0]
        name = key.value if isinstance(key, ast.Constant) else ""
        missing = [f for f in ("secure", "httponly") if f not in options or option(f) is False]
        if missing and (SENSITIVE_COOKIE.search(str(name)) or not name):
            words = " and ".join({"secure": "Secure", "httponly": "HttpOnly"}[m] for m in missing)
            self.add(node, "cookie", LIKELY if name else POTENTIAL,
                     f"The cookie `{name or 'with a changing name'}` is set without {words}.",
                     MEDIUM if name and "httponly" in missing else LOW)


# --- Protections that seem to be missing ------------------------------------------
def _is_page(function: Function) -> bool:
    return function.route is not None


def _body_text(function: Function) -> str:
    return " ".join(function.decorators) + "\n" + ast.unparse(function.node)


def check_route(function: Function, guarded: bool) -> list[Found]:
    if not _is_page(function):
        return []
    found, file, line = [], function.module.source.rel, function.node.lineno
    text = _body_text(function)
    where = function.route or "/"
    protected = guarded or bool(LOGIN_SIGNS.search(text))
    if SENSITIVE_ROUTE.search(where + "/" + function.name) and not PUBLIC_ROUTE.search(where) and not protected:
        found.append(Found("noauth", file, line, POTENTIAL,
                           f"The page {where} looks sensitive, and no login check was found in `{function.name}`."))
    saves = next((n for n in ast.walk(function.node) if isinstance(n, ast.Call)
                  and isinstance(n.func, ast.Attribute) and n.func.attr == "save" and n.args), None)
    if saves is not None and re.search(r"request\.files|UploadFile", text) and not FILE_TYPE_SIGNS.search(
            text.replace("request.files", "")):
        found.append(Found("upload", file, saves.lineno, POTENTIAL,
                           "An uploaded file is saved, and no check of its type was found in this function."))
    ids = [p for p in function.params if re.search(r"(?:^|_)(?:id|pk|uuid)$", p) and p in where]
    if ids and not protected:
        query = _record_lookup(function, ids)
        if query is not None:
            found.append(Found("idor", file, query.lineno, POTENTIAL,
                               f"A record is loaded with `{ids[0]}` from the address, and no check of the owner was "
                               "found. Ignore this if the data is public."))
    return found


def _record_lookup(function: Function, ids: list[str]):
    for node in ast.walk(function.node):
        if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr in (
                "get", "get_or_404", "filter_by", "filter", "execute", "find_one", "get_object_or_404", "first"):
            used = {n.id for a in list(node.args) + [k.value for k in node.keywords] for n in ast.walk(a)
                    if isinstance(n, ast.Name)}
            if used & set(ids):
                return node
    return None


def _blueprint_is_protected(module: Module) -> bool:
    for function in module.functions:
        if any("before_request" in d for d in function.decorators) and LOGIN_SIGNS.search(_body_text(function)):
            return True
    return False


def check_csrf(project: Project) -> list[Found]:
    flask = [m for m in project.modules if m.framework == "flask"]
    if not flask:
        return []
    text = "\n".join(m.source.text for m in project.modules)
    if re.search(r"CSRFProtect|SeaSurf|csrf_token|FlaskForm|SameSite|SESSION_COOKIE_SAMESITE", text):
        return []
    if not re.search(r"\bsession\b|flask_login|set_cookie", text):
        return []                 # without cookies there is nothing for CSRF to abuse
    for module in flask:
        for function in module.functions:
            if _is_page(function) and function.methods & {"POST", "PUT", "DELETE", "PATCH"} \
                    and "request.form" in ast.unparse(function.node):
                return [Found("csrf", module.source.rel, function.node.lineno, POTENTIAL,
                              "The app uses cookies and accepts forms, but no CSRF protection was found in the "
                              "project. This is reported once for the whole app.")]
    return []
