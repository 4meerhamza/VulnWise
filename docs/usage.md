# Use VulnWise everywhere

Install the command first. In the VulnWise folder:

```bash
pip install .
```

On newer Linux systems, use `pipx install .` or a virtual environment. If you already started the desktop app once, the
command is also in its `.venv` folder: `.venv\Scripts\vulnwise.exe` on Windows, `.venv/bin/vulnwise` elsewhere.

## Terminal

```bash
vulnwise scan                              # this folder
vulnwise scan my-project                   # a folder, a ZIP or one file
vulnwise scan . -o report.html -o r.sarif  # reports: .html, .md, .json, .sarif
vulnwise scan . --fail-on medium --strict  # stricter
vulnwise scan . --no-ignore                # also what .vulnwiseignore and "vulnwise: ignore" comments hide
```

| Exit code | Meaning |
| --- | --- |
| 0 | No serious problem |
| 1 | At least one problem of the chosen severity (`--fail-on`, default `high`) with the evidence "Likely". With `--strict`, "Potential" counts too |
| 2 | The scan could not run |

## Before every push

```bash
vulnwise hook install my-project
```

From now on, `git push` first scans the commits that you push and stops when it finds a serious problem, or when the check cannot
run. Changes that are not committed yet do not count. Skip it once with
`git push --no-verify`. Remove it with `vulnwise hook remove my-project`.

## GitHub Action

Save this as `.github/workflows/security.yml` in the project that you want to check.

```yaml
name: Security
on: [push, pull_request]
permissions:
  contents: read
jobs:
  vulnwise:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
      - uses: 4meerhamza/VulnWise@v1.0.2
        with:
          fail-on: high
          # no-ignore: "true"      # for public projects: a stranger cannot hide a problem with an ignore comment
```

The result is on the summary page of the run. To see the problems in the **Security** tab too, add the permission
`security-events: write` and this step at the end (free for public repositories):

```yaml
      - uses: github/codeql-action/upload-sarif@v4
        if: always()
        with:
          sarif_file: vulnwise.sarif
```

## AI editors

VulnWise is an MCP server. The AI in your editor can then scan the code that it just wrote, read the findings, and fix
them. The editor's AI sees the findings and a few lines of code around them, so use it only where that is fine for you.

Write the full path of the command. On Windows, use `/` or `\\` in the path.

**VS Code and Claude Code:** a file named `.mcp.json` in your project folder.
**Cursor:** a file named `.cursor/mcp.json` in your project folder.

```json
{
  "mcpServers": {
    "vulnwise": {
      "type": "stdio",
      "command": "C:/VulnWise/.venv/Scripts/vulnwise.exe",
      "args": ["mcp"]
    }
  }
}
```

Then ask: *"Scan this project with VulnWise and fix the serious problems."* Read every change before you accept it, and
scan again.
