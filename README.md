# VulnWise

[![Tests](../../actions/workflows/build.yml/badge.svg)](../../actions/workflows/build.yml)

Finds security problems in the source code of web apps, shows the path the attacker's data takes, and helps you fix
them. Free, open source, and it runs on your own computer.

![VulnWise shows a SQL injection that crosses two files of a Next.js app](docs/screenshot.png)

- **Made for the web apps people build today:** Next.js, React, Express, Supabase, Firebase, Django, Flask, FastAPI,
  Laravel and plain PHP. It does not matter if you or an AI tool wrote the code.
- **Follows data across files:** from the request to the database call, step by step.
- **Private:** your code stays on your computer. Only if you switch on an online AI service, a few lines go there, and
  the app asks first.
- **Safe:** VulnWise only reads code. It never runs it.

Scan only code that you own or have permission to test.

## Download

| Your computer | File |
| --- | --- |
| Windows 10 or 11 | [VulnWise-Windows.zip](../../releases/latest/download/VulnWise-Windows.zip) |
| Mac with an Apple chip (M1 or newer) | [VulnWise-macOS.zip](../../releases/latest/download/VulnWise-macOS.zip) |
| Linux | [VulnWise-Linux.tar.gz](../../releases/latest/download/VulnWise-Linux.tar.gz) |

You do not need Python or an account.

1. Download the file and unpack it.
2. Start **VulnWise** in the unpacked folder (Windows: `VulnWise.exe`, Linux: `./VulnWise`).
3. The app is not signed, so the first start shows a warning. Windows: click **More info**, then **Run anyway**. Mac: open
   **System Settings**, **Privacy & Security**, and click **Open Anyway**.
4. Drop your project folder or a ZIP file on the window and click **Start scan**.

### Start it from the source code

This also works on Macs with an Intel chip. You need [Python](https://www.python.org/downloads/) 3.10 or newer.
[Download the source code](../../archive/refs/heads/main.zip), unpack it, and then:

- **Windows:** double-click `run.bat`
- **Linux and macOS:** open a terminal in the folder and run `sh run.sh`

The first start installs everything into a `.venv` folder and takes a few minutes. Later starts are fast.

## Five ways to use it

| Where | How |
| --- | --- |
| Desktop app | [Download it](#download) and start VulnWise |
| Terminal | `vulnwise scan my-project`, with a report: `vulnwise scan my-project -o report.html` |
| Before every `git push` | `vulnwise hook install my-project` stops a push that has a serious problem |
| On GitHub | The [GitHub Action](docs/usage.md#github-action) checks every push and pull request |
| Inside Cursor, VS Code or Claude Code | The [editor connection](docs/usage.md#ai-editors) lets the AI scan the code that it wrote |

To get the `vulnwise` command, [download the source code](../../archive/refs/heads/main.zip) and run `pip install .` in its
folder. Details are in [docs/usage.md](docs/usage.md).

## What it finds

| Group | Problems | Python | JS/TS | PHP |
| --- | --- | --- | --- | --- |
| Untrusted data reaches dangerous code | SQL, command and code injection, path traversal, SSRF, XSS, open redirect, insecure deserialization, XML entities (XXE) | yes | yes | yes |
| | NoSQL injection, template injection | yes | yes | no |
| | LDAP and XPath injection | yes | no | no |
| | File inclusion | no | no | yes |
| | Supabase filter injection, prototype pollution | no | yes | no |
| Missing protection | Login checks, owner checks | yes | yes | no |
| | CSRF | yes | no | no |
| | File upload checks | yes | yes | yes |
| | Whole request saved to the database | no | yes | yes |
| Risky lines and settings | Passwords and keys in code, weak cryptography, predictable tokens, certificate checks off, unsafe cookies | yes | yes | yes |
| | Tokens that are not verified | yes | yes | no |
| | Every website may use the login (CORS) | yes | yes | yes |
| | Debug mode | yes | no | yes |
| Whole project | Secrets sent to the browser (`NEXT_PUBLIC_`, `VITE_`), `.env` files not hidden from Git, Supabase tables without row security, open Firebase rules, libraries with known security holes (npm, PyPI, Composer) | | | |

It **cannot** find errors in business logic, prove that permissions are right, or check servers. A clean result does
not prove that the code is safe.

### How sure is it?

- **Likely:** the whole path of the data was found without protection, or a setting is clearly risky.
- **Potential:** the code looks risky, but there is no proof, or there is a check that may not be enough. Look at it.
- **Probably safe:** a protection was found on the path. These are hidden at first.

To silence one line, add a comment with a reason: `// vulnwise: ignore - value is a constant`. To leave out folders, list
them in a file named `.vulnwiseignore`.

## Fix it

Every problem comes with the reason, the fix and an example in the same language. **Copy fix request** copies a ready
text with the place, the path and the fix. Paste it into Cursor, Copilot or Claude, let it change the code, and scan
again. Secrets are hidden in this text.

The built-in **AI explanations** are optional: with [Ollama](https://ollama.com/download) (free, and your code stays on
your computer), or with your own key for Gemini, Groq, OpenAI or a compatible service. The AI only explains. It cannot
add findings or change how sure VulnWise is.

## How good is it?

Measured on 22 December 2026. The method, the weak points and the numbers for real projects are in
[docs/evaluation.md](docs/evaluation.md).

| Test | Result |
| --- | --- |
| OWASP Benchmark for Python, held-out half (597 cases) | 215 of 215 problems found, 43 false alarms: 100% recall, 83% precision |
| The same cases with Bandit 1.9.4 | 47% recall, 70% precision |
| Library check against `npm audit`, 26 real lock files | all 745 packages that `npm audit` reports, plus 4 more |
| Nine open-source web apps that VulnWise had never seen | 14 of the 43 "Likely" findings were real. After fixing the causes, it was 14 of 21 |

The benchmark programs are artificial. The last row is closer to daily use: **expect to check what you see.**

## How it works

```
project -> collector -> analyzers -> evidence -> results, reports, Git check, editors
                          |
                          |- Python: follows data with the ast module
                          |- JavaScript, TypeScript, PHP: tree-sitter reads the code, one engine follows the data
                          |- Templates: Jinja, EJS, Handlebars, Pug, Twig, Vue, Svelte, Astro
                          '- Project files: .env, Supabase, Firebase, lock files
```

| Part | File |
| --- | --- |
| Runs a scan and merges the results | `vulnwise/core/scanner.py` |
| Follows data in Python | `vulnwise/core/engines/python_flow.py` |
| Follows data in JavaScript, TypeScript and PHP | `vulnwise/core/engines/flow.py`, `js_flow.py`, `php_flow.py` |
| Lists of sources, dangerous calls and protections | `vulnwise/core/engines/*_tables.py` |
| Keys, `.env`, databases, libraries | `secrets.py`, `project_checks.py`, `libraries.py` in the same folder |
| Text for each problem | `vulnwise/core/catalog.py` |
| Window, command, editor connection | `vulnwise/gui/`, `vulnwise/cli.py`, `vulnwise/mcp_server.py` |

## Work on it

```bash
python -m venv .venv
.venv\Scripts\activate               # Linux and macOS: source .venv/bin/activate
pip install -e ".[dev]"
python -m pytest                     # all tests
python scripts/evaluate_corpus.py    # the labeled examples in corpus/
```

New rules are welcome. [CONTRIBUTING.md](CONTRIBUTING.md) shows how to add one.

## Publish a version

1. Push to GitHub. The tests run on Windows, macOS and Linux.
2. Push a version tag: `git tag v1.0.0` and `git push origin v1.0.0`
3. GitHub builds the app for all three systems and prepares a draft under **Releases**. Try it, then publish it. The links
   under [Download](#download) work as soon as the first version is published.

## Problems

| What you see | What to do |
| --- | --- |
| "Python was not found" on Windows | Install Python from python.org and tick **Add python.exe to PATH** |
| Linux: `could not load the Qt platform plugin "xcb"` | `sudo apt install libxcb-cursor0` |
| Linux: `ensurepip is not available` | `sudo apt install python3-venv` |
| "Ollama is not running" | Start the Ollama app |
| A false alarm, or a problem that was missed | [Open an issue](../../issues/new/choose) |
| Something else | Settings, **Open data folder**, and read `vulnwise.log` |

## License

[MIT](LICENSE). The list of known library holes comes from the
[GitHub Advisory Database](https://github.com/github/advisory-database) under
[CC BY 4.0](https://creativecommons.org/licenses/by/4.0/). It is shortened, and only npm, PyPI and Composer are included.
VulnWise uses Qt through PySide6 (LGPL) and tree-sitter (MIT). [Semgrep](https://github.com/semgrep/semgrep) (LGPL 2.1)
can be asked for a second opinion if you install it.
