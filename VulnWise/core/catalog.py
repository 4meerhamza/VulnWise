"""What VulnWise knows about each type of vulnerability.

The text here is what users read when AI is switched off, so every entry says
why the code is dangerous and how to fix it.
"""

from __future__ import annotations

from dataclasses import dataclass

from .models import HIGH, LOW, MEDIUM


@dataclass(frozen=True)
class VulnType:
    title: str
    cwe: str
    severity: str
    why: str
    fix: str
    safe_example: str = ""


CATALOG: dict[str, VulnType] = {
    # --- Untrusted data reaches a dangerous function -----------------------
    "sqli": VulnType(
        "SQL injection", "CWE-89", HIGH,
        "Text from the user becomes part of the SQL command. An attacker can add their own SQL "
        "to read, change or delete data in the database.",
        "Keep the SQL text fixed and pass the values separately (a parameterized query). "
        "Do not build SQL with f-strings, + or format().",
        'cursor.execute("SELECT * FROM users WHERE name = ?", (name,))'),
    "cmdi": VulnType(
        "Command injection", "CWE-78", HIGH,
        "Text from the user becomes part of a system command. An attacker can add characters such as "
        "; or && and run their own commands on the server.",
        "Pass the command as a list and do not use a shell. Check the value against a list of allowed values.",
        'subprocess.run(["ping", "-c", "1", host], check=True)'),
    "codei": VulnType(
        "Code injection", "CWE-94", HIGH,
        "The program runs text as code. If a user controls that text, they can run any code on the server.",
        "Remove eval/exec. To read simple values use ast.literal_eval or json.loads. "
        "To choose an action, look it up in a dictionary of allowed actions.",
        "value = ast.literal_eval(text)"),
    "path": VulnType(
        "Path traversal", "CWE-22", HIGH,
        "The user controls part of a file path. With ../ they can leave the intended folder and reach "
        "other files on the server.",
        "Turn the path into its real, absolute form and check that it is still inside the intended folder. "
        "In Flask, send_from_directory does this for you.",
        "return send_from_directory(UPLOAD_DIR, name)"),
    "ssrf": VulnType(
        "Server-side request forgery (SSRF)", "CWE-918", HIGH,
        "The server requests an address chosen by the user. An attacker can make it contact internal systems, "
        "such as cloud metadata at 169.254.169.254.",
        "Compare the host name with a list of allowed hosts before sending the request. "
        "Checking that the address contains a word is not enough.",
        'if urlparse(url).hostname not in ALLOWED_HOSTS:\n    abort(400)'),
    "ssti": VulnType(
        "Server-side template injection", "CWE-1336", HIGH,
        "The user controls the template itself, not only a value inside it. Template engines can run code, "
        "so this often leads to full control of the server.",
        "Keep templates fixed and pass user data as variables.",
        'render_template("hello.html", name=name)'),
    "xss": VulnType(
        "Cross-site scripting (XSS)", "CWE-79", MEDIUM,
        "Text from the user is placed in the page without escaping. An attacker can add a script that runs "
        "in other people's browsers.",
        "Send the value through a template that escapes it, or escape it yourself before output.",
        'return render_template("search.html", query=query)'),
    "redirect": VulnType(
        "Open redirect", "CWE-601", MEDIUM,
        "The user decides where the site sends the browser. Attackers use such links for phishing, because "
        "the link starts with your trusted domain.",
        "Only redirect to addresses from a fixed list, or to pages you build with url_for.",
        'return redirect(url_for("home"))'),
    "deser": VulnType(
        "Insecure deserialization", "CWE-502", HIGH,
        "This function can run code while it loads the data. If an attacker supplies the data, they can run "
        "code on the server.",
        "Use a data-only format such as JSON, or yaml.safe_load for YAML.",
        "data = json.loads(body)"),
    "xxe": VulnType(
        "XML external entities (XXE)", "CWE-611", HIGH,
        "The XML parser may load external entities. A crafted XML file can then read files from the server or "
        "make it send requests.",
        "Turn off external entities, or use the defusedxml library.",
        "parser = etree.XMLParser(resolve_entities=False, no_network=True)"),
    "nosqli": VulnType(
        "NoSQL injection", "CWE-943", HIGH,
        "Data from the user becomes part of a database query. An attacker can send operators such as $ne or "
        "$where to change what the query does.",
        "Convert each value to the type you expect (for example a string) and never build $where from input.",
        'users.find_one({"name": str(name)})'),
    "ldapi": VulnType(
        "LDAP injection", "CWE-90", HIGH,
        "Text from the user becomes part of an LDAP search filter. An attacker can change the filter to skip a "
        "login check or read other entries.",
        "Escape the value before you put it in the filter.",
        "from ldap3.utils.conv import escape_filter_chars\nflt = f\"(uid={escape_filter_chars(uid)})\""),
    "xpath": VulnType(
        "XPath injection", "CWE-643", HIGH,
        "Text from the user becomes part of an XPath query. An attacker can change the query and read other parts "
        "of the XML document.",
        "Keep the query fixed and pass the value as a variable.",
        'root.xpath("//user[@id = $uid]", uid=user_id)'),
    "fileinc": VulnType(
        "File inclusion", "CWE-98", HIGH,
        "The user chooses which PHP file is loaded and run. An attacker can load a file that was never meant "
        "to be a page.",
        "Look the page up in a fixed list of allowed names.",
        "$pages = ['home' => 'home.php'];\ninclude $pages[$name] ?? 'home.php';"),

    # --- A risky line or setting -------------------------------------------
    "secret": VulnType(
        "Hardcoded secret", "CWE-798", HIGH,
        "A password or key is written in the source code. Everyone who can read the code, or its Git history, "
        "can use it.",
        "Move it to an environment variable and replace the old secret, because it must be treated as leaked.",
        'SECRET_KEY = os.environ["SECRET_KEY"]'),
    "crypto": VulnType(
        "Weak cryptography", "CWE-327", MEDIUM,
        "This algorithm is broken or too fast for protecting secrets. Stolen password hashes made with it can "
        "be guessed quickly.",
        "For passwords use a slow password hash (bcrypt, scrypt or Argon2). For other data use SHA-256 or AES-GCM.",
        "generate_password_hash(password)"),
    "random": VulnType(
        "Predictable random value", "CWE-338", MEDIUM,
        "This random generator is made for games and statistics. Its output can be predicted, so tokens made "
        "with it can be guessed.",
        "Use the secrets module for tokens, passwords and codes.",
        "token = secrets.token_urlsafe(32)"),
    "debug": VulnType(
        "Debug mode is on", "CWE-489", MEDIUM,
        "Debug mode shows source code and internal values in error pages. In Flask, the debugger can also let "
        "a visitor run code.",
        "Turn debug mode off in production and control it with an environment variable.",
        'app.run(debug=os.environ.get("APP_DEBUG") == "1")'),
    "tls": VulnType(
        "Certificate check turned off", "CWE-295", MEDIUM,
        "The program no longer checks who it is talking to. Someone on the network can read or change the traffic.",
        "Leave certificate checks on. For a private certificate, point to its CA file.",
        'requests.get(url, verify="/path/to/ca.pem")'),
    "cookie": VulnType(
        "Cookie without protection flags", "CWE-614", LOW,
        "Without HttpOnly, scripts can read the cookie. Without Secure, it can travel over plain HTTP.",
        "Set the Secure, HttpOnly and SameSite options on cookies that matter.",
        'resp.set_cookie("session", value, secure=True, httponly=True, samesite="Lax")'),
    "jwt": VulnType(
        "Token signature is not checked", "CWE-347", HIGH,
        "The program accepts a login token without checking its signature, so anyone can write their own token.",
        "Verify the signature and name the algorithm you expect.",
        'jwt.decode(token, key, algorithms=["HS256"])'),

    # --- A protection seems to be missing ----------------------------------
    "csrf": VulnType(
        "CSRF protection seems to be missing", "CWE-352", MEDIUM,
        "Another website may be able to submit this form in the name of a logged-in user. This only matters when "
        "the site uses cookies for login.",
        "Turn on CSRF protection for the whole app, for example CSRFProtect from Flask-WTF.",
        "csrf = CSRFProtect(app)"),
    "noauth": VulnType(
        "Sensitive action without a login check", "CWE-306", MEDIUM,
        "This code looks like it changes or manages data, and no login check was found on it.",
        "Require login on the route, and check that this user is allowed to do the action.",
        '@app.route("/admin/delete")\n@login_required'),
    "upload": VulnType(
        "File upload without a type check", "CWE-434", MEDIUM,
        "Uploaded files are saved and no check of the file type was found. An attacker could upload a script or "
        "a web page.",
        "Allow only the file types you need, give the file a new name, and store it outside the web folder.",
        'if ext not in {"png", "jpg", "pdf"}:\n    abort(400)'),
    "idor": VulnType(
        "Record is loaded without an owner check", "CWE-639", MEDIUM,
        "The record is chosen by an ID from the address, and no comparison with the logged-in user was found. "
        "Changing the number may show someone else's data.",
        "Add the current user to the query, or compare the record's owner with the current user.",
        "Order.query.filter_by(id=order_id, user_id=current_user.id).first_or_404()"),

    # --- Mistakes that are common in modern JavaScript apps ----------------------
    "filter": VulnType(
        "Database filter injection", "CWE-943", MEDIUM,
        "Text from the user becomes part of a filter expression. With a comma or a bracket an attacker can add their "
        "own conditions and read rows that should stay hidden.",
        "Use the separate filter functions such as .eq() and .ilike(), which treat the value as plain text.",
        'supabase.from("products").select().ilike("name", `%${q}%`)'),
    "mass": VulnType(
        "Whole request is saved to the database", "CWE-915", MEDIUM,
        "Every field that the user sends is written to the database. An attacker can add fields you did not expect, "
        "such as role: \"admin\" or price: 0.",
        "Pick the fields that may be changed, or check the data with a schema first.",
        "const { name, bio } = await request.json();\nawait prisma.user.update({ where, data: { name, bio } });"),
    "proto": VulnType(
        "Prototype pollution", "CWE-1321", MEDIUM,
        "Data from the user is merged into an object. With the key __proto__ an attacker can change all objects in "
        "the program.",
        "Check the data with a schema before merging, or copy only the fields you need.",
        "const settings = { theme: body.theme, language: body.language };"),
    "cors": VulnType(
        "Every website may use the login of your users", "CWE-942", MEDIUM,
        "The server accepts requests with cookies from any website. Another site can then read private data of a "
        "logged-in visitor.",
        "List the exact addresses that may send requests with cookies.",
        'cors({ origin: "https://app.example.com", credentials: true })'),
    "exposed": VulnType(
        "Secret is sent to the browser", "CWE-200", HIGH,
        "This value becomes part of the JavaScript that every visitor downloads, so anyone can read it and use it.",
        "Keep the secret on the server: call the service from an API route or server action, remove the public prefix, "
        "and replace the old key.",
        'const client = new OpenAI({ apiKey: process.env.OPENAI_API_KEY }); // in a server file'),

    # --- Settings outside the code --------------------------------------------------
    "envfile": VulnType(
        "Secret file is not hidden from Git", "CWE-538", HIGH,
        "This file holds real keys, and Git is not told to ignore it. The next push can publish them. Bots find such "
        "keys on GitHub within minutes.",
        "Add the file to .gitignore. If it was pushed before, replace every key in it, because deleting the file does "
        "not remove it from the history.",
        "# .gitignore\n.env\n.env.*\n!.env.example"),
    "rls": VulnType(
        "Database table is open to everyone", "CWE-862", HIGH,
        "Supabase lets the browser talk to the database directly. Without strict row level security, anyone with the "
        "public key from your site can read or change this table.",
        "Turn on row level security and write a policy that compares the owner with the logged-in user.",
        "alter table notes enable row level security;\ncreate policy \"own notes\" on notes\n  for all using "
        "(auth.uid() = user_id);"),
    "rules": VulnType(
        "Firebase rules allow everyone", "CWE-862", HIGH,
        "These rules let anyone on the internet read or change the data, without logging in.",
        "Allow access only for the owner of the data.",
        "allow read, write: if request.auth != null && request.auth.uid == userId;"),
    "library": VulnType(
        "Library with a known security hole", "CWE-1395", MEDIUM,
        "This version of the library has a published security problem. Attackers scan the internet for sites that "
        "still use it.",
        "Update to the fixed version and test your app.",
        "npm install next@latest"),
}

# How to fix the same problem in another language: (what to do, example). Missing entries use the text above.
FIXES: dict[tuple[str, str], tuple[str, str]] = {
    ("sqli", "JavaScript"): (
        "Keep the SQL text fixed and pass the values separately (a parameterized query). Do not build SQL with + or ${}.",
        'await pool.query("SELECT * FROM users WHERE email = $1", [email]);'),
    ("sqli", "PHP"): (
        "Use a prepared statement. Keep the SQL text fixed and pass the values separately.",
        '$stmt = $pdo->prepare("SELECT * FROM users WHERE name = ?");\n$stmt->execute([$name]);'),
    ("cmdi", "JavaScript"): (
        "Use execFile or spawn with a list of arguments, so no shell is involved. Check the value against a list of "
        "allowed values.",
        'execFile("ping", ["-c", "1", host]);'),
    ("cmdi", "PHP"): (
        "Avoid shell commands. If you need one, wrap every value in escapeshellarg().",
        'exec("ping -c 1 " . escapeshellarg($host));'),
    ("codei", "JavaScript"): (
        "Remove eval and new Function. Use JSON.parse for data, or look the action up in an object of allowed actions.",
        "const data = JSON.parse(text);"),
    ("codei", "PHP"): ("Remove eval. Look the action up in an array of allowed actions.", "$data = json_decode($text, true);"),
    ("path", "JavaScript"): (
        "Build the full path, then check that it is still inside the intended folder.",
        'const full = path.resolve(UPLOADS, name);\nif (!full.startsWith(UPLOADS + path.sep)) return notFound();'),
    ("path", "PHP"): (
        "Use basename(), or compare realpath() with the intended folder.", "$file = $folder . '/' . basename($_GET['name']);"),
    ("ssrf", "JavaScript"): (
        "Compare the host name with a list of allowed hosts before sending the request.",
        "const host = new URL(url).hostname;\nif (!ALLOWED_HOSTS.includes(host)) return forbidden();"),
    ("ssrf", "PHP"): (
        "Compare the host name with a list of allowed hosts before sending the request.",
        "if (!in_array(parse_url($url, PHP_URL_HOST), $allowed, true)) { http_response_code(400); exit; }"),
    ("xss", "JavaScript"): (
        "Let React or your template escape the value. If you must show HTML, clean it first with DOMPurify.",
        "<div dangerouslySetInnerHTML={{ __html: DOMPurify.sanitize(html) }} />"),
    ("xss", "PHP"): ("Escape the value with htmlspecialchars() where you print it.",
                     "echo htmlspecialchars($name, ENT_QUOTES, 'UTF-8');"),
    ("redirect", "JavaScript"): (
        "Accept only paths on your own site: they start with one / and not with //.",
        'const safe = next.startsWith("/") && !next.startsWith("//") ? next : "/";'),
    ("redirect", "PHP"): ("Look the target up in a list of allowed pages.",
                          "header('Location: ' . ($pages[$_GET['next']] ?? '/'));"),
    ("ssti", "JavaScript"): ("Keep templates fixed and pass user data as variables.", 'res.render("hello", { name });'),
    ("deser", "JavaScript"): ("Use JSON.parse, which cannot run code.", "const data = JSON.parse(body);"),
    ("deser", "PHP"): ("Use json_decode, which cannot create objects of your classes.", "$data = json_decode($text, true);"),
    ("nosqli", "JavaScript"): (
        "Check that each value is text or a number before it goes into the query, for example with zod or String().",
        "User.findOne({ email: String(req.body.email) });"),
    ("secret", "JavaScript"): (
        "Move it to an environment variable that only the server reads, and replace the old secret, because it must be "
        "treated as leaked.", "const secret = process.env.JWT_SECRET;"),
    ("secret", "PHP"): ("Move it to an environment variable and replace the old secret.", "$password = getenv('DB_PASSWORD');"),
    ("secret", "Settings"): (
        "Move it to an environment variable or a secret store, and replace the old secret, because it must be treated "
        "as leaked.", "OPENAI_API_KEY=...   # in .env, which Git ignores"),
    ("crypto", "JavaScript"): (
        "For passwords use bcrypt, scrypt or Argon2. For other data use SHA-256.", "const hash = await bcrypt.hash(password, 12);"),
    ("crypto", "PHP"): ("For passwords use password_hash(). For other data use SHA-256.",
                        "$hash = password_hash($password, PASSWORD_DEFAULT);"),
    ("random", "JavaScript"): ("Use the crypto module for tokens, passwords and codes.",
                               'const token = crypto.randomBytes(32).toString("hex");'),
    ("random", "PHP"): ("Use random_bytes() or random_int().", "$token = bin2hex(random_bytes(32));"),
    ("tls", "JavaScript"): ("Leave certificate checks on. For a private certificate, give its CA file.",
                            'new https.Agent({ ca: fs.readFileSync("ca.pem") })'),
    ("tls", "PHP"): ("Leave certificate checks on.", "curl_setopt($ch, CURLOPT_SSL_VERIFYPEER, true);"),
    ("cookie", "JavaScript"): (
        "Set httpOnly, secure and sameSite on cookies that matter.",
        'res.cookie("session", id, { httpOnly: true, secure: true, sameSite: "lax" });'),
    ("jwt", "JavaScript"): ("Verify the signature and name the algorithm you expect.",
                            'jwt.verify(token, process.env.JWT_SECRET, { algorithms: ["HS256"] });'),
    ("noauth", "JavaScript"): (
        "Check the login at the start of the function, and check that this user is allowed to do the action. "
        "Server actions need this too: anyone can call them.",
        'const session = await auth();\nif (!session) return new Response("Unauthorized", { status: 401 });'),
    ("idor", "JavaScript"): (
        "Add the current user to the query, or compare the owner of the record with the current user.",
        "await prisma.order.findFirst({ where: { id, userId: session.user.id } });"),
    ("debug", "PHP"): ("Turn off display_errors in production and write errors to a log file.", "ini_set('display_errors', '0');"),
    ("upload", "JavaScript"): (
        "Allow only the file types you need, set a size limit, give the file a new name, and do not serve the folder directly.",
        'multer({ dest: "uploads/", limits: { fileSize: 2_000_000 },\n         fileFilter: (req, file, cb) => cb(null, ["image/png", "image/jpeg"].includes(file.mimetype)) })'),
    ("cors", "Python"): (
        "List the exact addresses that may send requests with cookies.",
        'app.add_middleware(CORSMiddleware, allow_origins=["https://app.example.com"], allow_credentials=True)'),
    ("cors", "PHP"): (
        "Compare the address with a fixed list before you send it back.",
        "if (in_array($_SERVER['HTTP_ORIGIN'] ?? '', $allowed, true)) {\n    header('Access-Control-Allow-Origin: ' . $_SERVER['HTTP_ORIGIN']);\n}"),
    ("upload", "PHP"): (
        "Allow only the file types you need, give the file a new name, and store it outside the web folder.",
        "if (!in_array($ext, ['png', 'jpg', 'pdf'], true)) { exit('Not allowed'); }"),
}


def info(vuln_id: str) -> VulnType:
    return CATALOG[vuln_id]


def advice(finding) -> tuple[str, str]:
    """(how to fix it, example code) in the language of the finding."""
    if finding.fix:
        return finding.fix, finding.example
    entry = CATALOG[finding.vuln_id]
    return FIXES.get((finding.vuln_id, finding.language), (entry.fix, entry.safe_example))
