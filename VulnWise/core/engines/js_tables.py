"""What the JavaScript and TypeScript analyzer knows about libraries and frameworks."""

from __future__ import annotations

import re

# --- Where untrusted data enters ----------------------------------------------------------
REQUEST_NAMES = {"req", "request", "_req", "_request"}
REQUEST_TYPES = re.compile(r"^(?:\w+\.)?(?:Request|NextRequest|NextApiRequest|FastifyRequest|IncomingMessage|"
                           r"AuthenticatedRequest|AuthRequest)\b")
CONTEXT_NAMES = {"ctx", "context", "c"}
CONTEXT_LIBRARIES = re.compile(r"^(?:koa|hono|@hono/|@koa/|koa-|oak|elysia|https://deno\.land/x/oak)")
REQUEST_DATA = {"body", "query", "params", "cookies", "headers", "files", "file", "rawBody", "signedCookies",
                "queryStringParameters", "pathParameters", "multiValueQueryStringParameters"}
REQUEST_ADDRESS = {"url", "originalUrl", "nextUrl", "path", "href"}
REQUEST_CALLS = {"json", "text", "formData", "blob", "arrayBuffer", "query", "queries", "param", "header", "get",
                 "parseBody", "valid", "headers", "body"}
STRUCTURED = {"body", "query", "json", "parseBody", "valid"}
ROUTE_FILE = re.compile(r"(?:^|/)route\.[cm]?[jt]sx?$")
PAGE_FILE = re.compile(r"(?:^|/)(?:page|layout|template|not-found|opengraph-image)\.[jt]sx?$")
HTTP_METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
SERVER_PROPS = {"getServerSideProps", "getInitialProps", "loader", "action"}
VALIDATED_KEYS = {"input", "parsedInput", "rawInput", "clientInput", "data"}
VALIDATED_CALLS = {"mutation", "query", "action", "handler", "subscription", "stateAction"}
NEST_MARKS = {"Query": True, "Param": False, "Body": True, "Headers": False, "Cookies": False, "UploadedFile": False}
PAGE_SOURCES = {
    "location.search", "location.hash", "location.href", "location.pathname", "document.URL", "document.documentURI",
    "document.referrer", "window.name", "document.location.search", "document.location.hash", "document.location.href"}
PAGE_HOOKS = {"next/navigation.useSearchParams", "next/navigation.useParams", "react-router-dom.useParams",
              "react-router.useParams", "wouter.useParams", "wouter.useSearch"}
PAGE_PAIR_HOOKS = {"react-router-dom.useSearchParams", "react-router.useSearchParams"}

# --- Dangerous functions ---------------------------------------------------------------------
DATABASE = re.compile(r"(?i)(?:^|_|\b)(?:\w*db|database|pool|client|conn|connection|sql|mysql2?|pg|postgres|knex|"
                      r"sequelize|sqlite|prisma|drizzle|tx|trx|transaction|session|executor|queryrunner|manager|"
                      r"datasource|repository|repo|d1|turso|libsql|cursor|stmt)\d*(?:\(\))?$")
SQL_ALWAYS = {"$queryRawUnsafe", "$executeRawUnsafe", "whereRaw", "orWhereRaw", "havingRaw", "orderByRaw", "groupByRaw",
              "joinRaw", "fromRaw", "unsafe"}
SQL_METHODS = {"query", "execute", "raw", "$queryRaw", "$executeRaw", "all", "get", "run", "each", "exec", "prepare",
               "queryRaw", "executeSql", "literal", "queryObject", "queryArray", "batch"}
SQL_CHAIN = {"where", "andWhere", "orWhere", "having", "andHaving", "orderBy", "addOrderBy"}
SQL_SAFE_TAGS = re.compile(r"(?i)(?:^|\.)(?:sql|\w*sql|pg|postgres|tx|trx|neon|empty|\$queryRaw|\$executeRaw|"
                           r"\$?queryraw|db|client|conn|connection)$")

EXEC = {"exec", "execSync"}
SPAWN = {"spawn", "spawnSync", "execFile", "execFileSync", "fork"}
PROCESS_MODULES = re.compile(r"^(?:child_process|cp|childProcess|child|proc|cross-spawn|execa|shelljs|shell|node-cmd|"
                             r"teen_process)\b")
CODE = {"eval", "Function", "vm.runInNewContext", "vm.runInThisContext", "vm.runInContext", "vm.Script",
        "vm.compileFunction", "vm2.VM().run", "globalThis.eval", "window.eval", "new Function", "mathjs.eval", "mathjs.evaluate",
        "safe-eval", "static-eval", "notevil"}
FILE_MODULES = re.compile(r"^(?:fs|fsp|fs/promises|fsPromises|fs-extra|graceful-fs|promises)\b")
FILE_METHODS = {
    "readFile", "readFileSync", "createReadStream", "writeFile", "writeFileSync", "createWriteStream", "unlink",
    "unlinkSync", "readdir", "readdirSync", "rm", "rmSync", "rmdir", "rmdirSync", "appendFile", "appendFileSync",
    "open", "openSync", "copyFile", "copyFileSync", "rename", "renameSync", "remove", "removeSync", "outputFile",
    "readJson", "readJSON", "readJsonSync", "writeJson", "mkdir", "mkdirSync", "cp"}
REQUESTERS = re.compile(
    r"^(?:fetch|globalThis\.fetch|node-fetch|cross-fetch(?:\.fetch)?|undici\.(?:fetch|request|stream)|"
    r"axios(?:\.(?:get|post|put|patch|delete|head|request))?|got(?:\.\w+)?|ky(?:\.\w+)?|needle(?:\.\w+)?|"
    r"superagent(?:\.\w+)?|request(?:\.(?:get|post|put))?|request-promise(?:\.\w+)?|https?\.(?:get|request)|"
    r"ofetch(?:\.ofetch)?|\$fetch|page\.goto|urllib\.request|phin)$")
REDIRECTS = re.compile(
    r"^(?:next/server\.NextResponse\.redirect|NextResponse\.redirect|Response\.redirect|"
    r"next/navigation\.(?:redirect|permanentRedirect)|@remix-run/\w+\.redirect|react-router(?:-dom)?\.redirect|"
    r"@sveltejs/kit\.redirect|astro\.redirect|Astro\.redirect)$")
RESPONSE = re.compile(r"(?i)^(?:\w*\.)?_?(?:res|resp|response|reply|ctx|context|c|h)(?:\(\))?$")
MONGO_QUERY = {"find", "findOne", "findOneAndUpdate", "findOneAndDelete", "findOneAndReplace", "updateOne", "updateMany",
               "deleteOne", "deleteMany", "countDocuments", "aggregate", "exists", "replaceOne", "distinct"}
MONGO_LIBRARY = re.compile(r"^(?:mongoose|mongodb|monk|mongoist|@typegoose/)")
PRISMA_LOOSE = {"findFirst", "findFirstOrThrow", "findMany", "updateMany", "deleteMany", "count"}
SECRET_FIELD = re.compile(r"(?i)token|password|passcode|secret|otp|code|api_?key|hash|session")
MASS_WRITE = {"create", "update", "updateOne", "updateMany", "upsert", "insert", "insertOne", "insertMany",
              "findByIdAndUpdate", "findOneAndUpdate", "createMany", "save", "build", "bulkCreate", "set", "values", "merge"}
TEMPLATES = re.compile(r"^(?:ejs\.(?:render|compile)|pug\.(?:render|compile)|jade\.(?:render|compile)|"
                       r"(?:H|h)andlebars\.compile|nunjucks\.(?:renderString|compile)|lodash\.template|_\.template|"
                       r"mustache\.render|Mustache\.render|eta\.(?:render|renderString)|doT\.template|"
                       r"liquidjs\.\w+\.parseAndRender)$")
DESERIALIZE = re.compile(r"^(?:node-serialize|serialize|funcster|cryo|serialize-to-js)\.(?:unserialize|deepDeserialize|parse|"
                         r"deserialize)$")
HTML_PROPERTIES = {"innerHTML", "outerHTML", "srcdoc"}
HTML_CALLS = {"insertAdjacentHTML": 1, "createContextualFragment": 0}
JQUERY_HTML = {"html", "append", "prepend", "after", "before", "replaceWith"}

# --- Functions that make data safe ----------------------------------------------------------------
NUMBERS = {"parseInt", "parseFloat", "Number", "BigInt", "Number.parseInt", "Number.parseFloat"}
HTML_CLEANERS = re.compile(
    r"(?i)(?:^|\.)(?:dompurify(?:\(\w*\))?(?:\.sanitize)?|isomorphic-dompurify\.\w+|purify\.sanitize|sanitize-html|sanitizehtml|sanitize_html|"
    r"escapehtml|escape-html|escape_html|he\.(?:encode|escape)|xss|filterxss|validator\.escape|lodash\.escape|"
    r"_\.escape|html-escaper\.escape|entities\.(?:encode|escape)\w*|encodeentities|htmlescape|rehype-sanitize)$")
SQL_ESCAPE = re.compile(r"(?i)(?:^|\.)(?:escape|escapeid|escapeliteral|escapeidentifier|pg-format|sqlstring\.\w+)$")
SHELL_ESCAPE = re.compile(r"(?i)(?:^|\.)(?:shell-quote\.quote|shell-escape|shellescape|shellescape\.\w+|escapeshellarg)$")
SAME_TEXT = {
    "trim", "trimStart", "trimEnd", "toLowerCase", "toUpperCase", "toLocaleLowerCase", "slice", "substring", "substr",
    "split", "concat", "padStart", "padEnd", "repeat", "normalize", "toString", "valueOf", "at", "charAt", "match",
    "matchAll", "join", "reverse", "flat", "entries", "values", "keys", "getAll", "get", "pop", "shift", "sort",
    "text", "json", "formData", "arrayBuffer", "stream", "toWellFormed", "clone", "toJSON", "flatMap", "first", "body"}
PASS_FUNCTIONS = {
    "decodeURIComponent", "decodeURI", "unescape", "atob", "btoa", "encodeURI", "JSON.stringify", "Buffer.from", "Object.values",
    "Object.entries", "Object.assign", "Object.fromEntries", "Array.from", "structuredClone", "URLSearchParams",
    "Promise.resolve", "path.join", "path.normalize", "path.dirname", "String.raw", "util.format", "Array.of", "Set",
    "lodash.get", "lodash.trim", "lodash.pick", "lodash.omit", "lodash.merge", "_.get", "_.pick", "_.omit", "querystring.parse",
    "querystring.stringify", "qs.parse", "qs.stringify", "url.parse", "url.format", "url.resolve", "Prisma.sql", "react.use", "TextDecoder().decode"}
ID_CHECKS = {"isUUID", "isInt", "isNumeric", "isAlphanumeric", "isAlpha", "isHexadecimal", "isMongoId", "isInteger",
             "isSafeInteger", "isDecimal", "isBoolean", "isIn", "isFinite", "isDate", "isISO8601", "isIP", "isPort"}
SCHEMA_SAFE = {"number", "boolean", "bigint", "date", "enum", "nativeEnum", "literal", "int", "uuid", "cuid", "cuid2", "ulid",
               "nanoid", "datetime", "ip", "ipv4", "time", "int32", "guid", "integer", "picklist", "bool"}
SCHEMA_TEXT = {"string", "email", "url", "coerce", "object", "array", "record", "tuple", "union", "discriminatedUnion",
               "intersection", "optional", "nullable", "nullish", "strictObject", "looseObject", "lazy", "preprocess"}
SCHEMA_ANY = {"any", "unknown", "passthrough", "custom"}
SCHEMA_LIBRARY = re.compile(r"^(?:zod(?:/v\d|/mini)?(?:\.z)?(?:\.coerce)?|yup(?:\.\w+)?|valibot|v|joi|Joi|@sinclair/typebox\.Type)\.(\w+)$")
WRAPPERS = {"promisify", "util.promisify", "cache", "react.cache", "unstable_cache", "memo", "useCallback", "debounce", "throttle"}
COMMON_METHODS = {
    "get", "set", "add", "push", "map", "filter", "forEach", "find", "then", "catch", "log", "error", "json", "send",
    "render", "end", "write", "emit", "on", "use", "post", "put", "delete", "update", "create", "query", "execute", "run",
    "all", "call", "apply", "bind", "join", "split", "replace", "test", "match", "toString", "parse", "stringify", "includes",
    "constructor", "save", "exec", "select", "from", "where", "status", "redirect", "open", "close", "start", "stop", "reset"}
LIST_CALLS = {"map", "forEach", "filter", "find", "some", "every", "flatMap", "findIndex", "sort", "findLast"}
VALIDATION_STEP = re.compile(r"\b(?:validate|validator|celebrate|checkSchema|zValidator|sValidator|expressValidator)\w*\(|express-validator|"
                             r"ValidationPipe|express-zod-api|@hono/zod-validator|ajv")
STOP_CALLS = {"process.exit", "next/navigation.redirect", "next/navigation.notFound", "next/navigation.permanentRedirect",
              "next/navigation.unauthorized", "next/navigation.forbidden", "notFound"}
