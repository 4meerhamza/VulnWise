"""Lists of sources, sinks and protections for Python web code.

To teach the analyzer about a new library, this is usually the only file you
need to change.
"""

# request.<attribute> that a visitor of the site controls
SOURCE_ATTRS = {
    "args", "form", "values", "json", "data", "cookies", "headers", "files", "query_string",
    "full_path", "path", "url", "referrer", "view_args", "get_json", "get_data", "stream",     # Flask
    "GET", "POST", "COOKIES", "META", "FILES", "body",                                  # Django
    "query_params", "path_params",                                                      # FastAPI, DRF
}
STRUCTURED_SOURCES = {"json", "get_json", "body"}
UPLOAD_SOURCES = {"files", "FILES"}
GETTERS = {"get", "getlist", "get_list", "getall", "pop"}

NUMBER_TYPES = {"UUID", "uuid.UUID", "UUID4", "UUID1", "int", "float", "bool", "complex", "UUID", "uuid.UUID", "date", "datetime",
                "datetime.date", "datetime.datetime", "Decimal", "decimal.Decimal"}

# --- Sinks: full name -> (vulnerability, argument positions, keyword names) ---
SINKS = {
    "os.system": ("cmdi", (0,), ("command",)),
    "os.popen": ("cmdi", (0,), ("cmd",)),
    "subprocess.getoutput": ("cmdi", (0,), ("cmd",)),
    "subprocess.getstatusoutput": ("cmdi", (0,), ("cmd",)),
    "commands.getoutput": ("cmdi", (0,), ()),
    "asyncio.create_subprocess_shell": ("cmdi", (0,), ("cmd",)),
    "pty.spawn": ("cmdi", (0,), ()),

    "eval": ("codei", (0,), ()),
    "exec": ("codei", (0,), ()),
    "compile": ("codei", (0,), ("source",)),
    "__import__": ("codei", (0,), ("name",)),
    "importlib.import_module": ("codei", (0,), ("name",)),

    "open": ("path", (0,), ("file",)),
    "io.open": ("path", (0,), ("file",)),
    "codecs.open": ("path", (0,), ("filename",)),
    "os.open": ("path", (0,), ("path",)),
    "os.remove": ("path", (0,), ("path",)),
    "os.unlink": ("path", (0,), ("path",)),
    "os.rmdir": ("path", (0,), ("path",)),
    "os.listdir": ("path", (0,), ("path",)),
    "os.scandir": ("path", (0,), ("path",)),
    "os.makedirs": ("path", (0,), ("name",)),
    "os.rename": ("path", (0, 1), ("src", "dst")),
    "os.replace": ("path", (0, 1), ("src", "dst")),
    "shutil.rmtree": ("path", (0,), ("path",)),
    "shutil.copy": ("path", (0, 1), ("src", "dst")),
    "shutil.copyfile": ("path", (0, 1), ("src", "dst")),
    "shutil.move": ("path", (0, 1), ("src", "dst")),

    "requests.request": ("ssrf", (1,), ("url",)),
    "httpx.request": ("ssrf", (1,), ("url",)),
    "urllib.request.urlopen": ("ssrf", (0,), ("url",)),
    "urllib.request.urlretrieve": ("ssrf", (0,), ("url",)),
    "urllib2.urlopen": ("ssrf", (0,), ("url",)),
    "http.client.HTTPConnection": ("ssrf", (0,), ("host",)),
    "http.client.HTTPSConnection": ("ssrf", (0,), ("host",)),

    "jinja2.Template": ("ssti", (0,), ("source",)),
    "mako.template.Template": ("ssti", (0,), ("text",)),
    "django.template.Template": ("ssti", (0,), ("template_string",)),

    "sqlalchemy.text": ("sqli", (0,), ("text",)),
    "sqlalchemy.sql.text": ("sqli", (0,), ("text",)),
    "django.db.models.expressions.RawSQL": ("sqli", (0,), ("sql",)),
    "pandas.read_sql": ("sqli", (0,), ("sql",)),
    "pandas.read_sql_query": ("sqli", (0,), ("sql",)),
}
for _lib in ("requests", "httpx"):
    for _verb in ("get", "post", "put", "patch", "delete", "head", "options"):
        SINKS[f"{_lib}.{_verb}"] = ("ssrf", (0,), ("url",))

# Matched by the last part of the name, because frameworks export them from several places.
SINKS_BY_LAST_NAME = {
    "render_template_string": ("ssti", (0,), ("source",)),
    "from_string": ("ssti", (0,), ("source",)),
    "send_file": ("path", (0,), ("path_or_file", "filename_or_fp")),
    "FileResponse": ("path", (0,), ("path",)),
    "Markup": ("xss", (0,), ("object",)),
    "mark_safe": ("xss", (0,), ("s",)),
    "make_response": ("xss", (0,), ()),
    "HttpResponse": ("xss", (0,), ("content",)),
    "HTMLResponse": ("xss", (0,), ("content",)),
    "Response": ("xss", (0,), ("response",)),
    "redirect": ("redirect", (0,), ("location", "to")),
    "HttpResponseRedirect": ("redirect", (0,), ("redirect_to",)),
    "RedirectResponse": ("redirect", (0,), ("url",)),
    "RawSQL": ("sqli", (0,), ("sql",)),
}

SINKS["elementpath.select"] = ("xpath", (1,), ("path",))
SINKS["lxml.etree.XPath"] = ("xpath", (0,), ("path",))

# Method names that are too common to guess which class they belong to.
COMMON_METHODS = {
    "get", "set", "add", "update", "save", "delete", "remove", "run", "execute", "find", "filter", "all", "first",
    "create", "close", "open", "read", "write", "send", "start", "stop", "append", "extend", "insert", "pop", "join",
    "split", "strip", "replace", "format", "encode", "decode", "lower", "upper", "items", "keys", "values", "copy",
    "index", "count", "search", "match", "load", "loads", "dump", "dumps", "commit", "__init__",
}

SUBPROCESS_CALLS = {"subprocess.run", "subprocess.call", "subprocess.check_call",
                    "subprocess.check_output", "subprocess.Popen"}
EXEC_PREFIXES = ("os.exec", "os.spawn", "os.posix_spawn")
SHELL_NAMES = {"sh", "bash", "zsh", "/bin/sh", "/bin/bash", "cmd", "cmd.exe", "powershell", "powershell.exe"}

DESERIALIZERS = {
    "pickle.load", "pickle.loads", "cPickle.load", "cPickle.loads", "_pickle.loads", "dill.load", "dill.loads",
    "cloudpickle.load", "cloudpickle.loads", "marshal.load", "marshal.loads", "shelve.open",
    "jsonpickle.decode", "joblib.load", "pandas.read_pickle", "yaml.unsafe_load", "yaml.unsafe_load_all",
}
SAFE_YAML_LOADERS = {"SafeLoader", "CSafeLoader", "BaseLoader", "CBaseLoader"}

SQL_METHODS = {"execute", "executemany", "executescript", "raw", "exec_driver_sql"}
NOSQL_METHODS = {"find", "find_one", "update_one", "update_many", "delete_one", "delete_many",
                 "count_documents", "find_one_and_update", "find_one_and_delete", "replace_one", "aggregate"}

HTTP_SESSIONS = {"requests.Session", "requests.session", "httpx.Client", "httpx.AsyncClient",
                 "aiohttp.ClientSession", "urllib3.PoolManager"}
HTTP_VERBS = {"get", "post", "put", "patch", "delete", "head", "options", "request"}
PATH_METHODS = {"read_text", "read_bytes", "write_text", "write_bytes", "open", "unlink", "rmdir", "iterdir"}

# --- Protections: function name -> (reason, vulnerabilities it protects against) ---
PROTECTIONS = {
    "shlex.quote": ("escaped with shlex.quote", ("cmdi",)),
    "pipes.quote": ("escaped with pipes.quote", ("cmdi",)),
    "html.escape": ("escaped with html.escape", ("xss",)),
    "markupsafe.escape": ("escaped with escape()", ("xss",)),
    "flask.escape": ("escaped with escape()", ("xss",)),
    "django.utils.html.escape": ("escaped with escape()", ("xss",)),
    "ldap3.utils.conv.escape_filter_chars": ("escaped with escape_filter_chars", ("ldapi",)),
    "ldap.filter.escape_filter_chars": ("escaped with escape_filter_chars", ("ldapi",)),
    "bleach.clean": ("cleaned with bleach", ("xss",)),
    "nh3.clean": ("cleaned with nh3", ("xss",)),
    "werkzeug.utils.secure_filename": ("cleaned with secure_filename", ("path",)),
    "werkzeug.secure_filename": ("cleaned with secure_filename", ("path",)),
    "werkzeug.utils.safe_join": ("joined with safe_join", ("path",)),
    "flask.safe_join": ("joined with safe_join", ("path",)),
    "os.path.basename": ("reduced to a file name with basename", ("path",)),
    "urllib.parse.urlencode": ("encoded with urlencode", ("ssrf", "redirect", "xss", "path")),
    "urllib.parse.quote": ("encoded with quote", ("ssrf", "redirect", "xss")),
    "urllib.parse.quote_plus": ("encoded with quote_plus", ("ssrf", "redirect", "xss", "path")),
    "urllib.parse.urlencode": ("encoded with urlencode", ("ssrf", "redirect", "xss", "path")),
}
CHECKERS = {   # functions used in an `if` that really do protect
    "url_has_allowed_host_and_scheme": ("host checked by url_has_allowed_host_and_scheme", ("redirect", "ssrf")),
    "is_safe_url": ("host checked by is_safe_url", ("redirect", "ssrf")),
}

HASHES = {"hexdigest", "digest", "generate_password_hash", "hash_password"}
STRICT_TEXT_CHECKS = {"isdigit", "isdecimal", "isnumeric", "isalnum", "isalpha", "isidentifier"}
NUMBER_METHODS = {"count", "find", "index", "rfind", "startswith", "endswith", "bit_length"} | STRICT_TEXT_CHECKS

# Functions that give back the data they were given, possibly changed.
PASS_THROUGH = {
    "str", "bytes", "repr", "format", "list", "tuple", "set", "dict", "sorted", "reversed", "iter", "next",
    "zip", "enumerate", "map", "filter", "min", "max", "sum", "vars", "ascii",
    "json.loads", "json.dumps", "copy.copy", "copy.deepcopy",
    "bytes.fromhex", "bytearray.fromhex", "binascii.unhexlify", "binascii.a2b_base64", "zlib.decompress",
    "base64.b64decode", "base64.b64encode", "base64.urlsafe_b64decode", "base64.decodebytes",
    "urllib.parse.unquote", "urllib.parse.unquote_plus", "urllib.parse.urljoin",
    "os.path.join", "os.path.normpath", "os.path.expanduser", "os.path.expandvars", "os.fspath",
    "codecs.decode", "codecs.encode", "textwrap.dedent",
    "ast.literal_eval", "yaml.safe_load", "urllib.request.Request",
}
REAL_PATHS = {"os.path.realpath", "os.path.abspath"}
URL_PARSERS = {"urllib.parse.urlparse", "urllib.parse.urlsplit", "urlparse.urlparse"}
RETURNS_NOTHING_USEFUL = {"print", "logging.info", "logging.debug", "logging.warning", "logging.error",
                          "url_for", "flask.url_for", "isinstance", "hasattr", "type", "id", "time.sleep"}
JSON_RESPONSES = {"jsonify", "JsonResponse", "JSONResponse"}
TEMPLATE_RESPONSES = {"render_template", "render", "TemplateResponse", "send_from_directory"}
STOPS = {"abort", "sys.exit", "exit", "quit", "os._exit", "flask.abort", "werkzeug.exceptions.abort"}
