"""JavaScript, TypeScript and PHP: cases that are not in corpus/."""

import pytest

from vulnwise.core.models import LIKELY, LIKELY_FALSE, POTENTIAL


def one(result, vuln):
    found = [f for f in result.findings if f.vuln_id == vuln]
    assert len(found) == 1, [(f.vuln_id, f.file, f.line) for f in result.findings]
    return found[0]


def test_path_through_three_files(scan_code):
    result = scan_code({
        "src/app/api/items/route.ts": 'import { search } from "@/services/items";\nexport async function GET(request: Request) {\n'
                                      '  const { searchParams } = new URL(request.url);\n  return Response.json(await search(searchParams.get("q")!));\n}\n',
        "src/services/items.ts": 'export { search } from "./search";\n',
        "src/services/search.ts": 'import { db } from "../db";\nexport const search = async (term: string) => {\n'
                                  '  const text = `SELECT * FROM items WHERE name = \'${term}\'`;\n  return db.query(text);\n};\n'})
    finding = one(result, "sqli")
    assert [(s.file.rpartition("/")[2], s.line) for s in finding.steps] == [
        ("route.ts", 3), ("route.ts", 4), ("search.ts", 3), ("search.ts", 4)]
    assert finding.evidence == LIKELY and 'searchParams.get("q")' in finding.message


def test_the_same_input_checked_on_another_line(scan_code):
    code = "app.get('/', (req, res) => {{\n  {check}\n  res.redirect(req.query.next);\n}});\n"
    assert one(scan_code({"a.js": code.format(check="log(1);")}), "redirect").evidence == LIKELY
    safe = scan_code({"a.js": code.format(check="if (!['/a', '/b'].includes(req.query.next)) return res.sendStatus(400);")})
    assert one(safe, "redirect").evidence == LIKELY_FALSE


@pytest.mark.parametrize("schema, evidence", [("z.string()", LIKELY), ("z.string().uuid()", LIKELY_FALSE), ("z.enum(['a', 'b'])", LIKELY_FALSE),
                                              ("z.coerce.number()", LIKELY_FALSE), ("z.string().min(3).max(9)", LIKELY)])
def test_zod_schemas(scan_code, schema, evidence):
    result = scan_code({"route.ts": f'import {{ z }} from "zod";\nconst Body = z.object({{ id: {schema} }});\n'
                                    'export async function POST(req: Request) {\n  const { id } = Body.parse(await req.json());\n'
                                    "  await pool.query(`DELETE FROM t WHERE id = '${id}'`);\n}\n"})
    assert one(result, "sqli").evidence == evidence


def test_browser_code_is_not_a_server(scan_code):
    result = scan_code({"components/list.tsx": '"use client";\nexport function List() {\n  const id = useSearchParams().get("id");\n'
                                               "  fetch(`/api/items/${id}`);\n  fetch(id);\n  return <a href=\"/x\">{id}</a>;\n}\n"})
    assert result.findings == []


def test_scripts_in_html_vue_and_svelte(scan_code):
    page = "<html>\n<body>\n<script>\n  const name = new URLSearchParams(location.search).get('n');\n  out.innerHTML = 'Hi ' + name;\n</script>\n"
    result = scan_code({"index.html": page, "A.vue": "<template>\n  <p v-html=\"bio\"></p>\n</template>\n<script setup>\nconst bio = 1;\n</script>\n",
                        "B.svelte": "<script>\n  export let text;\n</script>\n{@html text}\n"})
    assert sorted((f.file, f.line, f.evidence) for f in result.findings) == [
        ("A.vue", 2, POTENTIAL), ("B.svelte", 4, POTENTIAL), ("index.html", 5, LIKELY)]


def test_nest_controllers_and_injected_services(scan_code):
    result = scan_code({
        "users.controller.ts": 'import { UsersService } from "./users.service";\n@Controller("users")\nexport class UsersController {\n'
                               "  constructor(private readonly users: UsersService) {}\n  @Get()\n  find(@Query('name') name: string) {\n"
                               "    return this.users.find(name);\n  }\n}\n",
        "users.service.ts": "export class UsersService {\n  constructor(private db: Pool) {}\n  find(name: string) {\n"
                            "    return this.db.query(`SELECT * FROM users WHERE name = '${name}'`);\n  }\n}\n"})
    finding = one(result, "sqli")
    assert finding.file == "users.service.ts" and finding.evidence == LIKELY and len(finding.steps) == 3


def test_copies_of_libraries_and_ignored_folders(scan_code):
    bad = "eval(location.hash);\n"
    result = scan_code({
        "public/jquery.js": "/*! jQuery v3.7.1 */\n" + bad + "x();\n" * 9000, "public/app.min.js": bad, "public/bundle.js": bad + "a" * 6000 + "\n",
        "old/a.js": bad, "src/gen.generated.js": bad, ".vulnwiseignore": "# not ours\nold/\n*.generated.js\n", "src/b.js": bad})
    assert [f.file for f in result.findings] == ["src/b.js"]
    assert any(".vulnwiseignore" in n for n in result.notes) and any("copies of a library" in n for n in result.notes)


def test_strange_javascript_and_php(scan_code):
    result = scan_code({
        "a.js": "const x = " + "(" * 900 + "1" + ")" * 900 + ";\n", "b.ts": "function f( {\n", "c.js": "",
        "d.js": "function a(x) { return b(x); }\nfunction b(x) { return a(x); }\napp.get('/', (req) => a(req.query.x));\n",
        "e.js": "let s = '';\n" + "s = s + s;\n" * 80, "f.php": "<?php function (", "g.php": "no php here",
        "h.js": "app.get('/', (req, res) => eval(req.query.x));\n", "i.js": "const t = " + " + ".join(["'a'"] * 3000) + ";\n"})
    assert one(result, "codei").file == "h.js"


def test_php_stored_text_and_blade(scan_code):
    result = scan_code({
        "list.php": "<?php\n$rows = $pdo->query('SELECT * FROM posts');\nwhile ($row = $rows->fetch()) {\n  echo $row['id'];\n  echo $row['title'];\n}\n",
        "resources/views/post.blade.php": "<h1>{{ $post->title }}</h1>\n{!! $post->body !!}\n{!! csrf_field() !!}\n"})
    assert sorted((f.file, f.line, f.evidence) for f in result.findings) == [
        ("list.php", 5, POTENTIAL), ("resources/views/post.blade.php", 2, POTENTIAL)]


def test_ignore_comment_works_in_every_language(scan_code):
    result = scan_code({"a.js": "app.get('/', (req, res) => {\n  // vulnwise: ignore\n  eval(req.query.x);\n});\n",
                        "supabase/a.sql": "-- vulnwise: ignore\ncreate table notes (id int);\n"})
    assert result.findings == [] and result.ignored == 2


def test_middleware_protects_routes_but_not_server_actions(scan_code):
    files = {"middleware.ts": "export default auth((req) => {});\n",
             "app/api/posts/route.ts": "export async function DELETE(req: Request) {\n  await prisma.post.deleteMany({});\n}\n",
             "app/actions.ts": '"use server";\nexport async function wipe() {\n  await prisma.post.deleteMany({});\n}\n'}
    assert [(f.vuln_id, f.file) for f in scan_code(files).findings] == [("noauth", "app/actions.ts")]


def test_guessable_token_and_changed_id(scan_code):
    result = scan_code({"auth.js": '''
const md5 = require("md5");
const db = require("./db");
exports.reset = (req, res) => { if (req.query.token == md5(req.query.login)) res.send("ok"); };
exports.picture = (req, res) => res.json({ avatar: md5(req.user.email) });
exports.updateUser = (req, res) => {
  db.User.findByPk(req.body.id).then((user) => user.update({ name: req.body.name }));
};
exports.updateMine = (req, res) => {
  db.User.findByPk(req.user.id).then((user) => user.update({ name: req.body.name }));
};
'''})
    found = {(f.vuln_id, f.line) for f in result.findings if f.evidence != "Likely false positive"}
    assert ("crypto", 4) in found and ("crypto", 5) not in found
    assert any(kind == "idor" and line in (6, 7) for kind, line in found)
    assert not any(kind == "idor" and line >= 9 for kind, line in found)


def test_every_website_may_use_the_login(scan_code):
    result = scan_code({
        "main.py": '''
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_credentials=True)
''',
        "fine.py": '''
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
app = FastAPI()
app.add_middleware(CORSMiddleware, allow_origins=["https://shop.example"], allow_credentials=True)
''',
        "web.py": 'from flask_cors import CORS\nCORS(app, supports_credentials=True)\n',
        "open.php": '<?php\nheader("Access-Control-Allow-Origin: " . $_SERVER["HTTP_ORIGIN"]);\nheader("Access-Control-Allow-Credentials: true");\n',
        "list.php": '<?php\nif (in_array($_SERVER["HTTP_ORIGIN"], $ok)) header("Access-Control-Allow-Origin: " . $_SERVER["HTTP_ORIGIN"]);\n'
                    'header("Access-Control-Allow-Credentials: true");\n'})
    assert {(f.file, f.evidence) for f in result.findings if f.vuln_id == "cors"} == {
        ("main.py", "Potential"), ("web.py", "Likely"), ("open.php", "Likely")}


def test_uploads_in_express(scan_code):
    result = scan_code({
        "a.js": 'const multer = require("multer");\nconst up = multer({ dest: "public/" });\n'
                'app.post("/photo", (req, res) => { req.files.photo.mv("public/" + req.files.photo.name); res.send("ok"); });\n',
        "b.js": 'const multer = require("multer");\nconst up = multer({ dest: "tmp/", fileFilter: onlyImages });\n'
                'app.post("/photo", (req, res) => { req.files.photo.mv("public/" + crypto.randomUUID()); res.send("ok"); });\n'})
    assert {(f.vuln_id, f.file) for f in result.findings if f.vuln_id in ("upload", "path")} == {("upload", "a.js"), ("path", "a.js")}
