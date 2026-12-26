"""Finds risky settings and missing protections in JavaScript and TypeScript.

These checks look at one place in the code at a time. They do not follow data.
"""

from __future__ import annotations

import re

from ..models import HIGH, LIKELY, POTENTIAL
from . import secrets as S
from . import tree as T
from .js_flow import JsEngine, JsWalker
from .js_tables import HTTP_METHODS, ROUTE_FILE
from .python_checks import SENSITIVE_COOKIE, Found
from .tree import dotted

LOGIN_SIGNS = re.compile(
    r"\bauth\s*\(|getServerSession|getSession|getUser\b|currentUser|useSession|session\b|clerk|kinde|lucia|better-?auth|"
    r"jwt|verify\w*\(|authorization|authenticat|isAdmin|is_admin|\brole\b|permission|protected|"
    r"(?:require|ensure|assert|check|with|get)\w*(?:auth|user|admin|session|login|role|owner|access|token|permission)|"
    r"\b(?:401|403)\b|api[_-]?key|x-api-key|signature|secret|locals\.user|req\.user|ctx\.user|passport|token", re.I)
OWNER_SIGNS = re.compile(
    r"(?:user|owner|author|account|customer|org|organization|team|tenant|created_?by|member)_?id|session\.user\.|user\.id|"
    r"isAdmin|is_admin|\.role\b|permission|can(?:Edit|Access|View)|isOwner|hasAccess|belongs|authorize|\bsub\b|email:\s*session", re.I)
PUBLIC_NAME = re.compile(
    r"log-?in|log-?out|sign-?(?:in|up|out)|regist|auth|webhook|contact|subscri|newsletter|waitlist|feedback|health|ping|"
    r"forgot|reset|verify|callback|track|analytics|view|cron|search|checkout|og\b|chat|revalidate", re.I)
WRITES = re.compile(
    r"\b(?:prisma|db|tx|\w*[Rr]epo(?:sitory)?|\w*[Mm]odel|[A-Z]\w+)\s*(?:\.\w+)?\s*\.(?:create|createMany|update|updateMany|upsert|"
    r"delete|deleteMany|insert|insertOne|insertMany|updateOne|deleteOne|destroy|findByIdAndUpdate|findByIdAndDelete|"
    r"findOneAndUpdate|findOneAndDelete|remove|save)\s*\(|"
    r"\b(?:supabaseAdmin|adminClient|serviceClient|supabaseService\w*|adminSupabase)\b[\s\S]{0,80}?\.(?:insert|update|upsert|delete)\s*\(|"
    r"[`\"'](?:\s*)(?:INSERT\s+INTO|UPDATE\s+\w+\s+SET|DELETE\s+FROM)\b", re.I)
NOT_WRITES = re.compile(r"^(?:Object|Array|Map|Set|Date|Promise|Math|JSON|Response|NextResponse|URL|Headers|crypto|React)\b")
BY_ID = re.compile(r"where:\s*\{\s*['\"]?(?:id|slug)\b['\"]?\s*[,:}]|\.eq\(\s*['\"]id['\"]|\bfindById\w*\(|\bfindByPk\(|WHERE\s+id\s*=", re.I)
PRIVATE_DATA = re.compile(r"order|invoice|payment|message|note|document|file|profile|account|user|customer|patient|booking|"
                          r"ticket|address|subscription|transaction|conversation|chat|report|medical|private", re.I)
TABLE = re.compile(r"""\.from\(\s*["'`](\w+)|\bprisma\.(\w+)\.|\bdb\.query\.(\w+)|\b([A-Z]\w+)\.(?:find|update|delete)|"""
                   r"""\bFROM\s+["`]?(\w+)|\b(?:update|delete)\((\w+)\)""")
FULL_ACCESS = re.compile(r"\bprisma\.|supabase\w*Admin|admin\w*(?:Client|Supabase)|service\w*(?:Client|Role)|\bdb\.|\bpool\.|[A-Z]\w+\.find", re.I)
PUBLIC_PREFIX = re.compile(r"^(?:NEXT_PUBLIC_|VITE_|REACT_APP_|EXPO_PUBLIC_|PUBLIC_|NUXT_PUBLIC_|GATSBY_)")
SECRET_WORDS = re.compile(
    r"SECRET|SERVICE_ROLE|PRIVATE|PASSWORD|DATABASE_URL|(?:OPENAI|ANTHROPIC|GEMINI|GROQ|MISTRAL|DEEPSEEK|COHERE|REPLICATE|"
    r"HUGGINGFACE|HF|RESEND|SENDGRID|TWILIO|GITHUB|AWS|ELEVENLABS|OPENROUTER)\w*_?(?:KEY|TOKEN)|ACCESS_TOKEN|ADMIN_KEY", re.I)
ENV_NAME = re.compile(r"(?:process\.env|import\.meta\.env)\.([A-Z][A-Z0-9_]+)$")


def public_secret(name: str) -> bool:
    """NEXT_PUBLIC_OPENAI_API_KEY: the prefix tells the framework to put the value into the page."""
    found = PUBLIC_PREFIX.match(name)
    return bool(found) and bool(SECRET_WORDS.search(name[found.end():])) and not re.search(r"PUBLISHABLE|DEMO|TEST|EXAMPLE", name)


def check_javascript(engine: JsEngine) -> list[Found]:
    found: list[Found] = []
    guarded = _guarded_by_middleware(engine)
    for module in engine.modules:
        if module.source.rel.lower().endswith((".html", ".htm")):
            continue
        found += ModuleChecks(engine, module, guarded).run()
    return found


def _guarded_by_middleware(engine: JsEngine) -> bool:
    """A middleware file, or app.use(requireLogin), can protect many routes at once."""
    for module in engine.modules:
        name = module.rel.rpartition("/")[2]
        if re.match(r"(?:middleware|proxy)\.[jt]s$", name) and LOGIN_SIGNS.search(module.source.text):
            return True
        if re.search(r"\b(?:app|router|server|api)\.use\([^\n]{0,300}(?:auth|requireLogin|verifyToken|protect|passport|clerk|session)",
                     module.source.text, re.I):
            return True
    return False


class ModuleChecks:
    def __init__(self, engine: JsEngine, module: T.Module, guarded: bool):
        self.module, self.guarded = module, guarded
        self.look = JsWalker(engine, module, None, dict(engine.module_env.get(module.rel, {})))
        self.found: list[Found] = []

    def add(self, line, vuln, evidence, message, severity=None, secret=""):
        self.found.append(Found(vuln, self.module.rel, line, evidence, message, severity, secret))

    def text(self, first: int, last: int) -> str:
        return "\n".join(self.module.source.lines[first - 1:last])

    def run(self) -> list[Found]:
        seen_env = set()
        for node in T.walk(self.module.body):
            if isinstance(node, T.Call):
                self.call(node)
            elif isinstance(node, T.Obj):
                self.options(node)
            elif isinstance(node, T.Logic) and node.op == "or":
                self.fallback(node)
            elif isinstance(node, T.Assign):
                name = dotted(node.target)
                if name.endswith("NODE_TLS_REJECT_UNAUTHORIZED") and isinstance(node.value, T.Const) and str(node.value.value) == "0":
                    self.add(node.line, "tls", LIKELY, "The certificate of the other side is not checked, in the whole program.")
            elif isinstance(node, T.Member):
                match = ENV_NAME.search(dotted(node) or _env_text(node))
                if match and public_secret(match.group(1)) and match.group(1) not in seen_env:
                    seen_env.add(match.group(1))
                    self.add(node.line, "exposed", LIKELY, f"`{match.group(1)}` has a public prefix, so its value is put into "
                                                          "the page that every visitor downloads.")
        self.entry_points()
        return self.found

    # --- single calls -----------------------------------------------------------------------
    def call(self, node: T.Call) -> None:
        full = self.look.full(node.func)
        last = node.func.name if isinstance(node.func, T.Member) else full.rpartition(".")[2]
        first = node.args[0] if node.args else None
        word = first.value if isinstance(first, T.Const) and isinstance(first.value, str) else ""
        if last == "createHash" and word.lower().replace("-", "") in ("md5", "sha1", "md4", "ripemd160"):
            whole = self.text(node.line, node.end)
            if re.search(r"passw|pwd", whole, re.I):
                self.add(node.line, "crypto", LIKELY, f"A password is hashed with {word}, which can be guessed quickly.", HIGH)
            elif not re.search(r"etag|cache|gravatar|avatar|checksum|integrity|color|revision|fingerprint", whole, re.I):
                self.add(node.line, "crypto", POTENTIAL, f"The outdated algorithm {word} is used. This is a problem if the "
                                                         "result protects a password or token.")
        elif last == "createHash" and word.lower() in ("sha256", "sha512", "sha-256"):
            if re.search(r"\.update\(\s*(?:\w+\.)?\w*passw", self.text(node.line, node.end + 1), re.I):
                self.add(node.line, "crypto", LIKELY, f"A password is hashed with {word} alone. It is too fast, so stolen hashes "
                                                      "can be guessed.")
        elif full in ("md5", "js-md5", "blueimp-md5", "sha1", "js-sha1", "crypto-js.MD5", "crypto-js.SHA1", "crypto-js/md5", "crypto-js/sha1"):
            whole = self.text(node.line, node.end)
            if re.search(r"passw|pwd|token|secret|login|email|user|session", whole, re.I) and not re.search(r"gravatar|avatar|cache|etag", whole, re.I):
                self.add(node.line, "crypto", POTENTIAL, "An outdated algorithm is used on a value that looks important. Anyone who knows "
                                                         "the input can make the same result.")
        elif last in ("createCipher", "createDecipher") or last == "createCipheriv" and re.search(r"(?i)ecb|^des|rc4", word):
            self.add(node.line, "crypto", LIKELY, "This encryption method is outdated.")
        elif last == "decode" and re.match(r"(?:jsonwebtoken|jwt|jwt-decode|jose)\b", full) and not self._verified(node):
            self.add(node.line, "jwt", POTENTIAL, "This reads the token without checking its signature. Use jwt.verify when "
                                                  "the content is trusted.")
        elif last in ("sign", "verify") and re.match(r"(?:jsonwebtoken|jwt)\b", full) and len(node.args) > 1:
            key = node.args[1]
            if isinstance(key, T.Const) and isinstance(key.value, str) and key.value:
                self.add(node.line, "secret", LIKELY, "The key that protects login tokens is written in the code. Anyone who "
                                                      "reads it can log in as any user.", secret=key.value)
            if len(node.args) > 2 and re.search(r"algorithms[^\]]*['\"]none['\"]", self.text(node.line, node.end)):
                self.add(node.line, "jwt", LIKELY, "Tokens without a signature are accepted.")
        elif last == "cookie" and len(node.args) > 1 and SENSITIVE_COOKIE.search(word):
            self.cookie(node, node.args[2] if len(node.args) > 2 else None)
        elif last == "set" and "cookies" in full and len(node.args) > 1 and SENSITIVE_COOKIE.search(word):
            self.cookie(node, node.args[2] if len(node.args) > 2 else None)
        elif full in ("express-session", "cookie-session", "koa-session") and isinstance(first, T.Obj):
            for key, value in first.items:
                if key == "secret" and isinstance(value, T.Const) and isinstance(value.value, str) and value.value:
                    self.add(value.line, "secret", LIKELY, "The key that protects the login sessions is written in the code.",
                             secret=value.value)
        elif full == "multer" and not re.search(r"fileFilter|memoryStorage", self.text(node.line, node.end)):
            if not re.search(r"fileFilter|mimetype|file-type|fileTypeFrom", self.module.source.text):
                self.add(node.line, "upload", POTENTIAL, "Uploaded files are saved to the disk, and no check of the file type was found in this file.")
        elif full in ("cors", "@fastify/cors", "hono/cors.cors") and first is not None:
            self.cors(node, first)
        elif last in ("parseXml", "parseXmlString") and re.search(r"noent\s*:\s*true", self.text(node.line, node.end)):
            self.add(node.line, "xxe", LIKELY, "The XML parser is told to load external entities.")
        elif last in ("createClient", "createBrowserClient") and len(node.args) > 1 and "client" in self.module.marks:
            key = dotted(node.args[1])
            if re.search(r"SERVICE_ROLE", key):
                self.add(node.line, "exposed", LIKELY, "The Supabase service role key is used in browser code. It skips all "
                                                       "row level security.")

    def _verified(self, node) -> bool:
        return bool(re.search(r"\.verify\(|jwtVerify", self.module.source.text))

    def cookie(self, node, options) -> None:
        value = node.args[1]
        if isinstance(value, T.Const) and value.value in ("", None) or re.search(r"maxAge:\s*(?:-|0\b)", self.text(node.line, node.end)):
            return                                       # this removes the cookie
        if options is None:
            self.add(node.line, "cookie", LIKELY, "This login cookie is set without HttpOnly and Secure.")
            return
        if not isinstance(options, T.Obj) or any(key is None for key, _ in options.items):
            return
        values = {key: value for key, value in options.items}
        http_only = values.get("httpOnly")
        if http_only is None or isinstance(http_only, T.Const) and http_only.value is False:
            self.add(node.line, "cookie", LIKELY, "This login cookie can be read by scripts, because httpOnly is not set.")

    def cors(self, node, options) -> None:
        if not isinstance(options, T.Obj):
            return
        values = dict(options.items)
        credentials, origin = values.get("credentials"), values.get("origin")
        if not (isinstance(credentials, T.Const) and credentials.value is True):
            return
        if isinstance(origin, T.Const) and origin.value in (True, "*"):
            self.add(node.line, "cors", LIKELY, "Any website may send requests with the cookies of your users.")
        elif isinstance(origin, T.Fn) and re.search(r"(?:callback|cb|done)\(\s*null\s*,\s*true\s*\)", self.text(origin.line, origin.end)) \
                and not re.search(r"includes|indexOf|has\(|===|test\(|endsWith", self.text(origin.line, origin.end)):
            self.add(node.line, "cors", LIKELY, "Any website may send requests with the cookies of your users.")

    def options(self, node: T.Obj) -> None:
        for key, value in node.items:
            if key == "rejectUnauthorized" and isinstance(value, T.Const) and value.value is False:
                self.add(value.line, "tls", LIKELY, "The certificate of the other side is not checked.")
            elif key == "dangerouslyAllowBrowser" and isinstance(value, T.Const) and value.value is True:
                self.add(value.line, "exposed", LIKELY, "The AI service is called from the browser, so every visitor can read "
                                                        "your API key and spend your money.")

    def fallback(self, node: T.Logic) -> None:
        """process.env.JWT_SECRET || "secret": if the variable is missing, the app starts with a public key."""
        name = ENV_NAME.search(dotted(node.left) or _env_text(node.left))
        value = node.right
        if not name or not isinstance(value, T.Const) or not isinstance(value.value, str) or len(value.value) < 3:
            return
        protects_login = re.search(r"JWT|SESSION|AUTH|COOKIE|ENCRYPT|SIGN|TOKEN", name.group(1))
        if not protects_login and (re.search(r"placeholder|dummy|test|example|fake|build|missing", value.value, re.I)
                                   or not S.looks_like_secret_value(value.value)):
            return
        if S.looks_like_secret_name(name.group(1)) and not PUBLIC_PREFIX.match(name.group(1)):
            self.add(node.line, "secret", LIKELY, f"If `{name.group(1)}` is not set, the app silently uses a value that is "
                                                  "written in the code.", secret=value.value)

    # --- login and owner checks -----------------------------------------------------------------
    def entry_points(self) -> None:
        rel = self.module.rel
        is_action_file = "use server" in self.module.marks
        seen: set[str] = set()
        for fn in self.module.functions:
            exported = "exported" in fn.marks
            if ROUTE_FILE.search(rel) and exported and fn.name in HTTP_METHODS - {"HEAD", "OPTIONS"}:
                self.entry(fn, f"{fn.name} {_route(rel)}", fn.name != "GET", rel)
            elif is_action_file and exported or "use server" in fn.marks:
                self.entry(fn, f"server action `{fn.name or 'without a name'}`", True, fn.name or rel, action=True)
            elif re.search(r"(?:^|/)pages/api/", rel) and "default" in fn.marks:
                self.entry(fn, f"the API route {_route(rel)}", True, rel)
        for node in T.walk(self.module.body):
            if (isinstance(node, T.Call) and isinstance(node.func, T.Member) and node.func.name in ("post", "put", "patch", "delete")
                    and len(node.args) > 1 and isinstance(node.args[0], T.Const) and isinstance(node.args[0].value, str)
                    and node.args[0].value.startswith("/") and isinstance(node.args[-1], T.Fn)
                    and re.match(r"(?:app|router|server|api|\w*[Rr]outer|\w*Routes?|fastify)$", dotted(node.func.obj))):
                guards = self.text(node.line, node.args[-1].line)
                if not LOGIN_SIGNS.search(guards):
                    path = node.args[0].value
                    seen.add(node.args[-1].uid)
                    self.entry(node.args[-1], f"{node.func.name.upper()} {path}", True, path)

        # exports.updateUser = (req, res) => ... : the login check is in another file, so only the owner check is looked at
        for fn in self.module.functions:
            names = [param.name for param in fn.params[:2]]
            text = self.text(fn.line, fn.end)
            if fn.name and fn.uid not in seen and names in (["req", "res"], ["request", "reply"], ["request", "response"]) \
                    and fn.marks & {"exported", "assigned", "method"} and re.search(r"(?:req|request)\.(?:body|params|query)\.\w*id\b", text, re.I) \
                    and [m for m in WRITES.finditer(text) if not NOT_WRITES.match(m.group(0))]:
                self.entry(fn, f"`{fn.name}`", False, "login", assume_login=True)

    def entry(self, fn: T.Fn, title: str, changes: bool, name: str, action=False, assume_login=False) -> None:
        text = self.text(fn.line, fn.end)
        before = self.module.source.lines[fn.line - 1]
        writes = [m for m in WRITES.finditer(text) if not NOT_WRITES.match(m.group(0))]
        login = assume_login or LOGIN_SIGNS.search(text) or re.search(r"(?:auth|protect|admin|session)\w{0,60}\(", before[:1000], re.I)
        if not login and changes and writes and not PUBLIC_NAME.search(name):
            if self.guarded and not action:
                return
            what = "Anyone can call a server action, even without your page. " if action else ""
            self.add(fn.line, "noauth", POTENTIAL, f"{title[0].upper() + title[1:]} changes data, and no login check was found "
                                                   f"in it. {what}".strip())
            return
        by_id = BY_ID.search(text)
        if not by_id or OWNER_SIGNS.search(text) or not FULL_ACCESS.search(text):
            return
        tables = " ".join(name for match in TABLE.finditer(text) for name in match.groups() if name)
        if login and (writes or PRIVATE_DATA.search(tables)) or not login and PRIVATE_DATA.search(tables) \
                and not PUBLIC_NAME.search(name) and not self.guarded:
            who = "No check was found that the record belongs to the user." if assume_login else "The user must be logged in, but no check was found that the record belongs to them." if login else \
                "No login check and no owner check was found."
            self.add(fn.line + text[:by_id.start()].count("\n"), "idor", POTENTIAL,
                     f"In {title}, the record is chosen by an ID from the request. {who}")


def _env_text(node) -> str:
    """import.meta.env.VITE_KEY is not a plain chain of names in the tree."""
    if isinstance(node, T.Member) and isinstance(node.obj, T.Member) and node.obj.name == "env":
        return f"import.meta.env.{node.name}"
    return ""


def _route(rel: str) -> str:
    path = re.sub(r"^(?:.*/)?(?:app|pages)/", "/", "/" + rel)
    return re.sub(r"/(?:route|index)?\.?[cm]?[jt]sx?$|/route\.\w+$|\.\w+$", "", path) or "/"
