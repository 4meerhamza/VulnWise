"""Checks of files that are not program code: .env, settings, SQL, Firebase rules and libraries."""

import json
import shutil
from pathlib import Path

import pytest

from vulnwise.core.engines import libraries
from vulnwise.core.models import HIGH, LIKELY, POTENTIAL
from vulnwise.core.scanner import scan

KEY = "sk_live_" + "4eC39HqLyjWDarjtT1zdp7dc"          # split, so that key scanners do not stop at this file


def kinds(result):
    return sorted((f.vuln_id, f.file, f.line) for f in result.findings)


# --- .env and keys --------------------------------------------------------------------------------
def test_env_file_that_git_would_publish(scan_code):
    result = scan_code({".env": f"# settings\nPORT=3000\nSTRIPE_KEY={KEY}\nDB_PASSWORD=Tr0ub4dor&3\n"})
    finding, = result.findings
    assert (finding.vuln_id, finding.line, finding.evidence) == ("envfile", 3, LIKELY)
    assert "`STRIPE_KEY`, `DB_PASSWORD`" in finding.message
    shown = " ".join(text for _, text in finding.context)
    assert KEY not in shown and "Tr0ub4dor" not in shown


@pytest.mark.parametrize("ignore", [".env\n", ".env*\n!.env.example\n", "/.env\n", "**/.env\n", "*.env\n"])
def test_env_file_that_git_ignores(scan_code, ignore):
    assert scan_code({".gitignore": ignore, ".env": f"STRIPE_KEY={KEY}\n"}).findings == []


def test_env_file_that_is_ignored_and_then_included_again(scan_code):
    result = scan_code({".gitignore": ".env*\n!.env.production\n", ".env.production": f"STRIPE_KEY={KEY}\n"})
    assert kinds(result) == [("envfile", ".env.production", 1)]


def test_example_env_files(scan_code):
    result = scan_code({".env.example": "API_KEY=your-key-here\n", "web/.env.sample": f"STRIPE_KEY={KEY}\n"})
    assert kinds(result) == [("secret", "web/.env.sample", 1)]


def test_public_prefix_with_a_secret(scan_code):
    result = scan_code({".gitignore": ".env\n", ".env": "NEXT_PUBLIC_SUPABASE_ANON_KEY=abc123def456\nVITE_OPENAI_API_KEY=abc123def456\n"})
    assert kinds(result) == [("exposed", ".env", 2)]


def test_supabase_keys(scan_code):
    import base64

    def key(role):
        body = base64.urlsafe_b64encode(json.dumps({"iss": "supabase", "role": role}).encode()).decode().rstrip("=")
        return "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9." + body + ".Zm9vYmFyYmF6cXV4"
    result = scan_code({"a.ts": f'export const a = createClient(URL, "{key("anon")}");\n', "b.ts": f'export const b = createClient(URL, "{key("service_role")}");\n'})
    assert kinds(result) == [("secret", "b.ts", 1)]


def test_values_that_are_not_secrets(scan_code):
    result = scan_code({
        "firebase.ts": 'export const c = {\n  apiKey: "AIza' + "SyA1234abcd5678efgh9012ijkl3456mnop" + '",\n  authDomain: "x.firebaseapp.com",\n};\n',
        "labels.ts": 'export const t = { password: "Passwort", token: "reset_token", apiKey: process.env.KEY };\n',
        "messages/de.json": '{"password": "Kennwort-eingeben"}\n',
        "app.test.ts": 'const password = "Hunter2hunter";\n'})
    assert result.findings == []


# --- databases --------------------------------------------------------------------------------------
def test_supabase_tables(scan_code):
    result = scan_code({
        "supabase/migrations/1_start.sql": "create table notes (id int);\ncreate table public.tags (id int);\ncreate table old (id int);\n",
        "supabase/migrations/2_rules.sql": "alter table notes enable row level security;\n-- alter table tags enable row level security;\n"
                                           "drop table old;\ncreate policy p on notes\n  for delete using ( true );\n"})
    assert kinds(result) == [("rls", "supabase/migrations/1_start.sql", 2), ("rls", "supabase/migrations/2_rules.sql", 4)]


def test_other_sql_files_are_left_alone(scan_code):
    assert scan_code({"schema.sql": "CREATE TABLE users (id INT);\n"}).findings == []


def test_firebase_rules(scan_code):
    result = scan_code({"firestore.rules": "match /a/{x} { allow read, write: if true; }\n"
                                           "match /b/{x} { allow write: if request.auth.uid == x; }\nmatch /c/{x} { allow read: if true; }\n"})
    assert [(f.line, f.evidence) for f in result.findings] == [(1, LIKELY), (3, POTENTIAL)]


# --- libraries --------------------------------------------------------------------------------------------
@pytest.fixture
def small_database(monkeypatch):
    hole = ["GHSA-1", "CVE-2025-1", 3, "Everyone can log in", [["1.0.0", "1.4.2", ""], ["2.0.0", "2.1.0", ""]]]
    mild = ["GHSA-2", "", 0, "Slow page", [["0", "3.0.0", ""]]]
    data = {"date": "2026-01-01", "packages": {"npm": {"door": [hole], "@a/b": [mild]}, "PyPI": {"door-py": [hole]}, "Packagist": {"x/door": [hole]}}}
    monkeypatch.setattr(libraries, "database", lambda: data)


LOCKS = {
    "package-lock.json": json.dumps({"lockfileVersion": 3, "packages": {"": {}, "node_modules/door": {"version": "1.4.1"}}}),
    "yarn.lock": 'door@^1.0.0:\n  version "1.4.1"\n  resolved "https://x"\n',
    "pnpm-lock.yaml": "importers:\n  .:\n    dependencies:\n      door:\n        specifier: ^1.0.0\n        version: 1.4.1\npackages:\n  door@1.4.1:\n    resolution: {}\n",
    "bun.lock": '{\n  "packages": {\n    "door": ["door@1.4.1", "", {}, "sha"],\n  },\n}\n',
}


@pytest.mark.parametrize("name", LOCKS)
def test_npm_lock_files(scan_code, small_database, name):
    result = scan_code({"package.json": '{\n  "dependencies": {\n    "door": "^1.0.0"\n  }\n}\n', name: LOCKS[name]})
    finding, = result.findings
    assert (finding.file, finding.line, finding.severity, finding.evidence) == ("package.json", 3, HIGH, LIKELY)
    assert "1.4.1" in finding.message and "CVE-2025-1" in finding.message
    assert finding.example == "npm install door@1.4.2"
    assert result.libraries_from == "2026-01-01"


def test_other_package_managers(scan_code, small_database):
    result = scan_code({
        "a/requirements.txt": "# tools\ndoor_py==2.0.5  # old\n", "b/poetry.lock": '[[package]]\nname = "door-py"\nversion = "1.0.0"\n',
        "c/composer.json": '{"require": {"x/door": "^2.0"}}', "c/composer.lock": '{"packages": [{"name": "x/door", "version": "v2.0.0"}]}'})
    assert [(f.file, f.line) for f in result.findings] == [("a/requirements.txt", 2), ("b/poetry.lock", 2), ("c/composer.json", 1)]


def test_a_new_installation_would_be_fixed_already(scan_code, small_database):
    assert scan_code({"package.json": '{"dependencies": {"door": "^1.0.0"}}', "requirements.txt": "door-py>=1.0\n"}).findings == []
    assert len(scan_code({"package.json": '{"dependencies": {"door": "1.0.0"}}'}).findings) == 1


def test_tools_for_development_matter_less(scan_code, small_database):
    result = scan_code({"package.json": '{"devDependencies": {"door": "1.0.0"}}'})
    assert result.findings[0].severity == "Low"


@pytest.mark.parametrize("small, big", [("1.9.0", "1.10.0"), ("2.0.0-beta.1", "2.0.0"), ("2.0rc1", "2.0"), ("1.0", "1.0.1"), ("1.0", "1.0.post1"),
                                        ("15.0.0-canary.3", "15.0.0-canary.12")])
def test_order_of_versions(small, big):
    assert libraries.version_key(small) < libraries.version_key(big)


def test_the_real_list_is_part_of_the_app():
    data = libraries.database()
    assert data["date"] >= "2026-01-01" and len(data["packages"]["npm"]) > 3000
    assert any(libraries.affected("14.1.0", p[4]) and p[1] == "CVE-2025-29927" for p in data["packages"]["npm"]["next"])
    assert not any(libraries.affected("14.2.25", p[4]) for p in data["packages"]["npm"]["next"] if p[1] == "CVE-2025-29927")


# --- ZIP files ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("top", ["", "demo_shop/"])            # with and without one folder around everything
def test_a_zip_gives_the_same_result_as_the_folder(tmp_path, top):
    """Version 1.0.0 unpacked only the code, so .env files, database rules and libraries were not checked."""
    shop = Path(__file__).parent / "demo_shop"
    archive = shutil.make_archive(str(tmp_path / "shop"), "zip", shop.parent if top else shop, "demo_shop" if top else None)
    in_zip = sorted((kind, file.removeprefix(top), line) for kind, file, line in kinds(scan(Path(archive))))
    assert in_zip == kinds(scan(shop))
    assert {"envfile", "rls", "library"} <= {kind for kind, _, _ in in_zip}
