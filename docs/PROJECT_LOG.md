# Project log

## Current state

Version 1.0.2, 24 December 2026: desktop app, command, Git push check, GitHub Action, connection for AI editors. A review with attacks on
version 1.0.1 found 15 weaknesses. They are fixed, and `tests/test_security.py` repeats the attacks.

## Decisions

| Decision | Reason |
| --- | --- |
| Desktop app with PySide6 | Easy to use, and code stays on the computer |
| Own analyzers for all languages | The free Semgrep follows data only inside one function. Version 0.1 used it with rules for Express and found 1 of 8 holes in our Next.js example |
| tree-sitter for JavaScript, TypeScript and PHP | Fast, free, no Node or PHP needed on the user's computer |
| One data-flow engine for JavaScript and PHP | A fix helps both languages. Python keeps its own, because the `ast` module knows more |
| Semgrep is optional and off | It found nothing more in our examples and added false alarms |
| Library list inside the app | Nothing about the project leaves the computer |
| Evidence levels instead of "confirmed" | Reading code cannot prove that a problem can be exploited |
| AI only explains | It can be wrong, and the scanned code can try to trick it |
| AI key in the password store of the computer | Never in a file or in Git |

## Tested how?

| What | How |
| --- | --- |
| Linux | All tests, the packaged app, the real window |
| Windows | All tests that need no Git and no Semgrep, with the Windows version of Python inside Wine. The packaged Windows app was also built and started there. Not yet on a real Windows computer |
| macOS | Not yet. GitHub Actions does it after the first push |
| GitHub Action | The steps were run by hand on Linux. Not yet on GitHub |
| AI | With a simulated server. Not yet with real models |

## Ideas for later

- A study: does the shown data path help beginners to fix more problems?
- Test with real AI models: are their fixes right? The scanner can check them again.
- Nuxt, SvelteKit and Remix in full
- Signed installers

## Bugs found and open

(write them here)
