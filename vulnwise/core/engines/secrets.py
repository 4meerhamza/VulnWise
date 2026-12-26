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
    r"""(?<![\w$.\-])(?P<set>(?:define|set|put|config|putenv)\s{0,9}\(\s{0,9})?['"]?(?P<name>[A-Za-z_$][\w$.\-]*)['"]?\s{0,50}(?:=>|:|=|(?P<comma>,))\s{0,50}"""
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
                   r"vc[pk]_|npm_|:aa|private|eyj|://|credential|bearer|basic")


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


# en.json and de-AT.ts hold translations. Only real languages count: db.js, ai.ts and pg.js are program code.
LANGUAGE = "ar|bg|bn|ca|cs|cy|da|de|el|en|es|et|eu|fa|fi|fr|ga|gl|he|hi|hr|hu|id|is|it|ja|ka|kk|ko|lt|lv|mk|mn|ms|nb|ne|nl|nn|no|pl|pt|ro|ru|sk|sl|sq|sr|sv|sw|ta|te|th|tr|uk|ur|uz|vi|zh"
TRANSLATION_FOLDER = re.compile(r"(?:^|/)(?:locales?|i18n|lang|languages?|translations?|messages)/", re.I)
TRANSLATION_FILE = re.compile(rf"(?:^|/)(?:{LANGUAGE})(?:[-_][A-Za-z]{{2,4}})?\.(?:json|[jt]s)$")


def is_label(rel: str, value: str) -> bool:
    """In a translation file, `password: "Kennwort-eingeben"` is a text for people. Outside of a folder for translations, a value
    that looks random still counts, because id.ts and it.js can be program code as well."""
    return bool(TRANSLATION_FOLDER.search(rel)) or bool(TRANSLATION_FILE.search(rel)) and not (
        re.search(r"\d", value) and entropy(value) > 3 and ":" not in value)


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
    return text.replace(secret, _dots(secret))


# --- Hiding everything that could be a secret --------------------------------------------------------
# Finding a secret needs care, because a false alarm costs time. Hiding one does not: when in doubt, it is hidden.
DOTS = "\u2022" * 8
KEY_START = re.compile(r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----|--\u2022{8}")        # the second form is in old saved scans
KEY_END = re.compile(r"-----END [A-Z ]{0,30}PRIVATE KEY(?: BLOCK)?-----")
ADDRESS_LOGIN = re.compile(r"\b(?P<start>[A-Za-z][A-Za-z0-9+.\-]{1,20}://[^\s:/@'\"`]{0,100}:)(?P<value>[^\s@/'\"`]{1,300})(?=@)")
HEADER = re.compile(r"\b(?P<start>(?:Bearer|Basic|Token)\s{1,5})(?P<value>[^\s\"'`,;<>{}$()\[\]]{12,})", re.I)
ANY_TOKEN = re.compile(r"\beyJ[\w\-]{10,}(?:\.[\w\-]*){1,4}")
QUOTED = re.compile(
    r"""(?P<start>(?<![\w$.\-])['"\[]{0,2}(?P<name>[A-Za-z_$][\w$.\-]{0,80})['"\]]{0,2}\)?\s{0,20}(?:[?!]?:\s{0,5}[A-Za-z][\w.<>\[\]| ]{0,60}(?==)|)(?:===?|!==?|=>|:=|\?\?=?|\|\|=?|\bor\b|\+=|\?:|:|=|,)\s{0,20}[bru]{0,2})"""
    r"""(?P<q>\"\"\"|\'\'\'|['"`])(?P<value>(?:\\.|(?!(?P=q))[^\\\n]){1,3000})""")
PLAIN = re.compile(r"""(?P<start>(?<![\w$.\-])(?P<name>[A-Za-z_][\w.\-]{0,80})\s{0,20}[:=]\s{0,20})(?P<value>[^\s'"`{\[$<|>&#][^\n]{0,3000})""")


# To hide a value, the end of the name is enough: USERPASSWORD, sessiontoken, my_api_key, API_KEYS
HIDDEN_NAME = re.compile(r"(?:passw(?:or)?d|pwd|passphrase|passcode|secret|token|credential|(?:api|access|private|secret|encryption|signing|auth|master|service|account)_?key|"
                         r"db_?pass|client_?secret)s?$", re.I)
LIST = re.compile(r"""(?<![\w$.\-])['"]?(?P<name>[A-Za-z_$][\w$.\-]{0,80})['"]?\s{0,20}(?:=>|:|=)\s{0,20}[\[({]""")


OPTION = re.compile(r"(?P<start>(?:[?&]|(?<![\w\-])--?)[\w\-]{0,30}(?:password|passwd|pwd|token|secret|key)(?:=|\s{1,3}(?![\-|&<>])))(?P<value>[^\s&\"'`;,)}\]$<{]{6,300})", re.I)
UNFINISHED = re.compile(r"""(?<![\w$.\-])['"]?(?P<name>[A-Za-z_$][\w$.\-]{0,80})['"]?\s{0,20}(?::\s{0,5}\w{1,30}\s{0,5})?(?:=>|:|=|,)\s{0,20}[(\[{]?\s{0,20}\\?\s{0,20}$""")


def hide_strings(text: str) -> str:
    """Hides every text in quotation marks, but not short ones and no templates."""
    return re.sub(r"""(['"`])([^'"`\n]{6,3000})(?:\1|$)""", lambda m: m[1] + _dots(m[2]) + m[1], text)


def goes_on(line: str) -> bool:
    """Does the line end after the name of a secret, so that its value is on the next line?"""
    match = UNFINISHED.search(line[-200:])
    return bool(match) and _hidden_name(match["name"])


def _hidden_name(name: str) -> bool:
    return looks_like_secret_name(name) or bool(HIDDEN_NAME.search(camel_to_snake(name.lstrip("$").rpartition(".")[2]).replace("-", "_")))


def _dots(value: str) -> str:
    return value[:2] + DOTS if len(value) >= 8 else DOTS


def _hide_value(match: re.Match) -> str:
    value = match["value"]
    if value.startswith(("${", "{{", "<", "%", "$(")) or value.lower() == match["name"].lower() \
            or not any(_hidden_name(word) for word in re.findall(r"[A-Za-z_$][\w$.\-]*", match["start"])):       # "old: const password ="
        return match.group(0)
    if "q" in match.re.groupindex and match.end() == len(match.string) < 3900 and match["q"] in "'\"":
        return match.group(0)                    # "WHERE token = " + x: the quotation mark closes a text, it does not open one
    return match["start"] + (match["q"] if "q" in match.re.groupindex else "") + _dots(value)


def hide_in_line(line: str, plain: bool = False) -> str:
    """Hides everything in this line that has the shape or the name of a secret. `plain` is for settings files, where
    values have no quotation marks."""
    begin = KEY_START.search(line)
    if begin:
        end = KEY_END.search(line, begin.end())
        if line[begin.end():end.start() if end else len(line)].strip():
            line = line[:begin.end()] + DOTS + (line[end.start():] if end else "")
    if not QUICK.search(line):
        return line
    for name, pattern in KNOWN_KEYS:
        if name != "private key":
            line = pattern.sub(lambda m: _dots(m.group(0)), line)
    line = ANY_TOKEN.sub(lambda m: _dots(m.group(0)), line)
    line = ADDRESS_LOGIN.sub(lambda m: m.group(0) if m["value"].startswith(("$", "{", "<", "%")) else m["start"] + DOTS, line)
    line = HEADER.sub(lambda m: m["start"] + _dots(m["value"]), line)
    line = QUOTED.sub(_hide_value, line)
    for opened in LIST.finditer(line):               # API_KEYS = ["...", "..."]
        if opened["name"][-1] in "sS" and _hidden_name(opened["name"]):
            stop = re.search(r"[\])}]", line[opened.end():])
            stop = opened.end() + stop.start() if stop else len(line)
            line = line[:opened.end()] + hide_strings(line[opened.end():stop]) + line[stop:]
            break
    line = OPTION.sub(lambda m: m["start"] + _dots(m["value"]), line)
    return PLAIN.sub(_hide_value, line) if plain else line


class Values:
    """Finds many known secrets in a text at once. Searching for them one by one would take hours with thousands of them."""

    def __init__(self, values):
        self.values = {value for value in values if len(value) >= 6}
        self.lengths: dict[str, list[int]] = {}
        for value in self.values:
            self.lengths.setdefault(value[:5], []).append(len(value))
        self.lengths = {start: sorted(set(lengths), reverse=True)[:50] for start, lengths in self.lengths.items()}

    def hide(self, text: str) -> str:
        if not self.values:
            return text
        out, place, last = [], 0, 0
        while place < len(text) - 5:
            for length in self.lengths.get(text[place:place + 5], ()):
                if text[place:place + length] in self.values:
                    out += [text[last:place], _dots(text[place:place + length])]
                    place = last = place + length
                    break
            else:
                place += 1
        return "".join(out) + text[last:] if out else text


def key_lines(lines: list[str]) -> set[int]:
    """The numbers of the lines between BEGIN PRIVATE KEY and END PRIVATE KEY."""
    found, inside = set(), 0
    for number, line in enumerate(lines, 1):
        if inside:
            if KEY_END.search(line) or number - inside > 400:
                inside = 0
            else:
                found.add(number)
        elif KEY_START.search(line) and not KEY_END.search(line):
            inside = number
    return found
