# Help with VulnWise

Thank you. The most useful help is a small piece of code where VulnWise is wrong: a false alarm, or a problem that it
missed. Please open an issue for it. Never paste real secrets or code that you may not share.

## Set up

```bash
python -m venv .venv
.venv\Scripts\activate               # Linux and macOS: source .venv/bin/activate
pip install -e ".[dev]"
python -m pytest
```

## Add or change a rule

1. Write two examples first: one vulnerable file in `corpus/<language>/vulnerable/` and one safe file in
   `corpus/<language>/safe/`. Mark the dangerous line with a comment such as `// VULN: sqli`.
2. Change the lists. Most rules are one line in `python_tables.py`, `js_tables.py` or `php_flow.py` in
   `vulnwise/core/engines/`: a **source** (where untrusted data comes in), a **sink** (a dangerous call) or a **guard** (a
   protection).
3. A new kind of problem also needs a text in `vulnwise/core/catalog.py`.
4. Run `python scripts/evaluate_corpus.py` and `python -m pytest`.

## Rules of this project

- VulnWise reads code and never runs it.
- "Likely" needs evidence. If you are not sure, use "Potential".
- A new rule must not add false alarms to `corpus/*/safe`.
- Do not invent measurements. Write down how you got a number.
- Use simple English in every text that users see.
- Test only code that you own or have permission to test.
