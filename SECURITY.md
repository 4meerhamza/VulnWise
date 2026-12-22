# Security

## Report a problem in VulnWise

Please do not open a public issue. Use **Security**, **Report a vulnerability** on the GitHub page of this project. Tell
us what you did, what happened, and which version you used.

Problems we care about most: a scanned project that makes VulnWise run code, read or write files outside the project, or
show unescaped text in a report, and secrets that leave the computer.

The newest version gets fixes.

## Vulnerable on purpose

The folders `corpus/` and `tests/demo_shop/` hold vulnerable examples. All passwords and keys in them are invented. GitHub
may warn about the old library in `tests/demo_shop/web/package.json`. That is on purpose.
