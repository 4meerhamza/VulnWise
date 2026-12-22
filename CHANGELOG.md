# Changes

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
