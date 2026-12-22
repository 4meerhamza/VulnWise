"""Finds passwords and keys written in the source code, in any language."""

from __future__ import annotations

import base64
import math
import re
from collections import Counter

# Keys with a well-known shape. These are almost never false alarms.
KNOWN_KEYS = [
    ("AWS access key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{50,}\b")),
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z\-]{10,}")),
    ("Stripe secret key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    ("Stripe webhook secret", re.compile(r"\bwhsec_[0-9A-Za-z+/=]{24,}")),
    ("Anthropic API key", re.compile(r"\bsk-ant-(?:api|admin)\d\d-[\w\-]{40,}")),
    ("OpenAI API key", re.compile(r"\bsk-(?:proj|svcacct|admin)-[\w\-]{40,}|\bsk-[A-Za-z0-9]{48}\b")),
    ("OpenRouter API key", re.compile(r"\bsk-or-v1-[0-9a-f]{40,}\b")),
    ("Groq API key", re.compile(r"\bgsk_[A-Za-z0-9]{40,}\b")),
    ("Hugging Face token", re.compile(r"\bhf_[A-Za-z0-9]{30,}\b")),
    ("Replicate token", re.compile(r"\br8_[A-Za-z0-9]{35,}\b")),
    ("Resend API key", re.compile(r"\bre_[A-Za-z0-9]{6,12}_[A-Za-z0-9]{20,}\b")),
    ("SendGrid API key", re.compile(r"\bSG\.[\w\-]{20,}\.[\w\-]{30,}")),
    ("Supabase secret key", re.compile(r"\bsb_secret_[A-Za-z0-9_\-]{20,}|\bsbp_[0-9a-f]{40}\b")),
    ("Vercel token", re.compile(r"\bvc[pk]_[A-Za-z0-9]{24,}\b")),
    ("npm token", re.compile(r"\bnpm_[A-Za-z0-9]{36}\b")),
    ("Telegram bot token", re.compile(r"\b\d{8,10}:AA[\w\-]{33}\b")),
    ("private key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----"
                               r"(?=\s*$|(?:\\r)?(?:\\n)?[A-Za-z0-9+/=]{20})")),
]

SECRET_NAME = re.compile(
    r"(?:^|_|\b)(?:password|passwd|pwd|passphrase|secret|secret_?key|api_?key|apikey|access_?key|auth_?token|"
    r"access_?token|private_?key|client_?secret|db_?pass|jwt_?secret|encryption_?key|signing_?key|token)$", re.I)
NOT_A_SECRET_NAME = re.compile(
    r"(?:url|uri|path|file|field|label|name|header|prefix|param|column|type|hint|help|error|message|regex|"
    r"placeholder|length|expires|ttl|algorithm)s?$|^(?:no|has|is|show|reset|forgot|csrf|next|page)_", re.I)
PLACEHOLDER = re.compile(
    r"^(?:x+|\*+|\.+|<.*>|(?:0?123456\d*|abcdef\w*)|\$\{.*\}|\{\{.*\}\}|%.*%|your[-_ ].*|change[-_ ]?(?:me|this|it).*|(?:my|super|your)?[-_]?secret[-_]?(?:key|value|here)?|replace[-_ ]?me.*|todo.*|"
    r"none|null|true|false|example.*|(?:preview|sample|demo|fake|mock|fixture|playwright|e2e|test|testing|redacted|\[redacted)[-_ ].*|placeholder.*|dummy|test|password|passwd|secret|token|string|"
    r"enter .*|insert .*|.*_here|n/?a)$", re.I)

# name = "value"   name: "value"   $name = 'value'   'name' => 'value'   define('NAME', 'value')
ASSIGNMENT = re.compile(
    r"""(?P<set>\b(?:define|set|put|config|putenv)\s*\(\s*)?['"]?(?P<name>[A-Za-z_$][\w$.\-]*)['"]?\s*(?:=>|:|=|(?P<comma>,))\s*"""
    r"""(?P<q>['"`])(?P<value>[^'"`\n]{1,200})(?P=q)""")
CONNECT = re.compile(r"\b(?:mysqli_connect|new\s+mysqli|new\s+PDO)\s*\(")


def camel_to_snake(name: str) -> str:
    return re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name)


def looks_like_secret_name(name: str) -> bool:
    name = camel_to_snake(name.lstrip("$").rpartition(".")[2]).replace("-", "_")
    return bool(SECRET_NAME.search(name)) and not NOT_A_SECRET_NAME.search(name)


def looks_like_secret_value(value: str) -> bool:
    value = value.strip()
    if len(value) < 6 or PLACEHOLDER.match(value) or " " in value or re.search(r"^\$[A-Za-z]|\$\{|\{\$|\{\{", value):
        return False
    if re.match(r"^(?:https?://|/|\./|env[:(]|os\.|process\.)", value) and "@" not in value:
        return False
    if re.match(r"(?:required|nullable|sometimes|confirmed|string|filled|present)(?:\||$)", value):    # a validation rule
        return False
    if re.fullmatch(r"[A-Z][A-Z0-9_]+", value) and "_" in value:      # the name of an environment variable
        return False
    if re.fullmatch(r"[#:@]?[a-z]+\d?(?:[_\-.:][a-z]+\d?)+#?", value):               # e.g. "reset_password"
        return False
    return True


# Most lines hold nothing that looks like a secret. This one quick test saves a lot of time.
QUICK = re.compile(r"(?i)pass|pwd|secret|token|key|auth|akia|asia|gh[pousr]_|aiza|xox|k_live_|whsec_|sk-|gsk_|hf_|r8_|re_|sg\.|sb[p_]|"
                   r"vc[pk]_|npm_|:aa|private|eyj|://")


def find_known_key(line: str) -> tuple[str, str] | None:
    for name, pattern in KNOWN_KEYS:
        match = pattern.search(line)
        if match and "EXAMPLE" not in match.group(0) and not re.search(r"(.)\1{7}|your|xxxx|1234567890", match.group(0), re.I):
            return name, match.group(0)
    return find_service_token(line) or find_address_with_password(line)


JWT = re.compile(r"\beyJ[\w\-]{10,}\.(eyJ[\w\-]{10,})\.[\w\-]{10,}")
ADDRESS = re.compile(r"\b(?:postgres(?:ql)?|mysql2?|mongodb(?:\+srv)?|redis|rediss|amqps?|mssql)://(?P<user>[^\s:/@'\"`]*):"
                     r"(?P<password>[^\s@/'\"`]{3,})@(?P<host>[^\s/'\"`:?]+)", re.I)


def find_service_token(line: str) -> tuple[str, str] | None:
    """Supabase has two long keys. The "anon" key is public, but "service_role" skips all protection."""
    match = JWT.search(line)
    if not match:
        return None
    part = match.group(1)
    try:
        content = base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)).decode("utf-8", "replace")
    except ValueError:
        return None
    return ("Supabase service role key", match.group(0)) if "service_role" in content else None


def find_address_with_password(line: str) -> tuple[str, str] | None:
    match = ADDRESS.search(line)
    if not match:
        return None
    password, host = match["password"], match["host"].lower()
    if password == match["user"] or PLACEHOLDER.match(password) or re.search(r"[${}<>\[\]]|^(?:postgres|root|user|pass|admin|mysql|changeme)$", password, re.I) \
            or re.match(r"localhost|127\.|0\.0\.|host|example|db$|postgres$|mysql$|mongo$|redis$", host):
        return None
    return "database address with a password", password


def find_in_text(line: str) -> tuple[str, str] | None:
    """Look at one line of JavaScript or PHP. Returns (description, secret)."""
    if not QUICK.search(line):
        return None
    known = find_known_key(line)
    if known:
        return known
    if line.lstrip().startswith(("//", "*", "#", "/*")) or "placeholder=" in line:
        return None
    for match in ASSIGNMENT.finditer(line):
        if match["name"].lower() == match["value"].lower() or line[match.end():].lstrip().startswith(".") and match["value"][0].islower() and \
                match["value"].isidentifier() or match["comma"] and not match["set"] or re.search(r"\$\w|->|\(|<\?", match["value"]):
            continue
        if re.fullmatch(r"[^\W\d_]{1,19}", match["value"]):          # one plain word is a label, e.g. password: "Passwort"
            continue
        if looks_like_secret_name(match["name"]) and looks_like_secret_value(match["value"]):
            return f"value of `{match['name'].lstrip('$')}`", match["value"]
    return None


TRANSLATIONS = re.compile(r"(?:^|/)(?:locales?|i18n|lang|languages?|translations?|messages)/|(?:^|/)[a-z]{2}(?:[-_][A-Z]{2})?\.(?:json|[jt]s)$")


def public_by_design(lines: list[str], number: int, kind: str) -> bool:
    """The Google key in a Firebase web configuration is meant to be public."""
    if kind != "Google API key":
        return False
    around = "\n".join(lines[max(0, number - 7):number + 7])
    return bool(re.search(r"authDomain|firebaseapp\.com|messagingSenderId", around))


def entropy(text: str) -> float:
    """How random a text looks, in bits per character. Real keys are usually above 3."""
    counts = Counter(text)
    return -sum(n / len(text) * math.log2(n / len(text)) for n in counts.values()) if text else 0.0


def mask(text: str, secret: str) -> str:
    """Hide a secret, so reports and AI requests never contain it."""
    if not secret or len(secret) < 4:
        return text
    return text.replace(secret, secret[:2] + "\u2022" * 8)
