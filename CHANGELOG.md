# Changes

## 1.0.2 (24 December 2026)

A security update. Please replace older versions. If you use the check before `git push`, run `vulnwise hook install` again.

**Security**

- Windows: a scanned project could start its own `git.exe` or `semgrep.exe` when VulnWise was started inside its folder. Programs
  are now only taken from the folders in PATH.
- Private keys, a second secret in the same line and secrets in comments were visible in reports, AI requests and the history.
  Now they are hidden everywhere, also in scans that were saved earlier.
- A key for "Other server" is only sent to the server it was saved for.
- Small files made for this purpose could freeze the app for hours. Links to endless devices could fill the memory.
- Control characters in the code of a project could hide findings in the terminal. File names could add pictures to the Markdown
  report. AI tools are told that quoted code is only data.
- On Linux and macOS, other users of the computer can no longer read the history.
- The builds on GitHub use fixed versions with checksums, and every release has a list of checksums.

**Nothing is skipped in silence anymore**

- Pages in folders such as `app/api/vendor` or `app/api/test` are checked. Folders with libraries or generated code are only left
  out when there is a sign for it, and a note names them. The same goes for tests and for everything that `.vulnwiseignore` or a
  comment hides.
- Passwords in files such as `db.js` and `ai.ts` are found. They were taken for translations.
- "Not a problem" counts only for the same code in the same function. You will have to decide once more about old findings.
- The check before a push reads the commits, not the files on the disk, and stops the push when it cannot run.
- New: `vulnwise scan --no-ignore`, for code from people you do not know.

## 1.0.1 (December 2026)

**Fixed**

- A project in a ZIP file is now checked completely. Version 1.0.0 skipped `.env` files, database rules and library
  lists inside a ZIP.

## 1.0.0 (22 December 2026)

**New**

- Own analyzer for JavaScript, TypeScript, JSX and PHP. It follows data across functions and files. Version 0.1 used
  Semgrep here and saw only one function at a time.
- Next.js: route handlers, server actions, page props. Also Express, Fastify, NestJS, tRPC, Prisma and Supabase.
- Missing login and owner checks in JavaScript and TypeScript.
- Secrets that are sent to the browser, `.env` files that Git would upload, Supabase tables without row security, open
  Firebase rules.
- Libraries with known security holes (npm, PyPI, Composer), without internet.
- **Copy fix request:** a ready text for Cursor, Copilot or Claude.
- The `vulnwise` command, a check before every `git push`, a GitHub Action, and a connection for AI editors (MCP).

**Changed**

- The demo project is no longer part of the app. Scan your own project instead.
- Semgrep is not needed anymore. It is an optional second opinion and is off at first.
- Fewer false alarms, after checking findings in real open-source projects.

## 0.1.0 (22 December 2026)

- First desktop app: Python analyzer, Semgrep rules, AI explanations, reports, history.
