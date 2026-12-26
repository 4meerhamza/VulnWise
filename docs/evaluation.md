# Evaluation

Measured on 22 December 2026 with VulnWise 1.0.0, Semgrep 1.190.0 and Bandit 1.9.4 on Linux. A finding counts as reported
when its evidence is "Likely" or "Potential", unless the text says something else.

**Short version:** very good on benchmarks, useful on real projects, but you must check what it says. All tests were made
within this project. An independent test is still missing.

## Real projects that VulnWise had never seen

This is the most honest test. Nine well-known open-source web apps (React, Next.js, Django, FastAPI, Laravel, Symfony, Vue)
were scanned once the rules were finished. Every "Likely" finding (without the library check) was then
compared with the code, one by one.

| | "Likely" findings | Real | False alarm |
| --- | --- | --- | --- |
| First look | 43 | 14 | 29 |
| After fixing the causes of the false alarms | 21 | 14 | 7 |

- The first row is what you should expect for a new project: about one in three "Likely" findings was real.
- The second row is better than reality, because the rules were changed after looking at these projects.
- "Real" means that the code does what the finding says, such as an open redirect, a weak default password or a certificate
  check that is off. It does not mean that somebody can break in. No independent expert has checked these
  decisions.
- There were also 292 "Potential" findings on the first look. They were not all read. Most of them are hints to look at, not
  problems.
- Nobody knows how many problems VulnWise missed in these projects.

The projects are not named here, because some findings may be real holes that are not fixed yet.

## OWASP Benchmark for Python 0.1

The benchmark has 1,230 small Flask programs with known answers. 37 cases about trust boundaries are not covered by
VulnWise and are left out, for Bandit as well.

**Method.** The cases were split by number before any tuning. Mistakes in the odd half ("dev") were read and used to
improve the analyzer. Mistakes in the even half ("test") were never looked at.

| Half | Tool | Found | Missed | False alarms | Clean | Precision | Recall |
| --- | --- | --- | --- | --- | --- | --- | --- |
| dev | VulnWise | 218 | 1 | 37 | 340 | 85% | 100% |
| test | VulnWise | 215 | 0 | 43 | 339 | 83% | 100% |
| test | Bandit | 102 | 113 | 43 | 339 | 70% | 47% |

**Read these numbers with care.**

- Both halves come from the same generator and share templates, so the test half is not fully independent.
- Bandit has no check for five of the thirteen problem types, which explains 89 of its 113 misses.
- The programs are tiny and artificial. Real projects use more libraries and indirect code, so recall will be lower.

Repeat it:

```bash
git clone https://github.com/OWASP-Benchmark/BenchmarkPython.git
python scripts/owasp_benchmark.py BenchmarkPython --half test
python scripts/owasp_benchmark.py BenchmarkPython --half test --bandit      # needs: pip install bandit
```

## Libraries

The library check was compared with `npm audit` on 26 lock files of real projects. `npm audit` reported 745 packages.
VulnWise reported the same 745 and 4 more. The list in the app is from 22 December 2026 and works without internet. For PyPI
and Composer there was no such comparison.

## Own examples

`corpus/` has small vulnerable and safe programs. The rules were written together with these files, so this shows that
nothing broke, not how good the scanner is.

| Language | Problems found | Missed | False alarms | With Semgrep added |
| --- | --- | --- | --- | --- |
| Python | 38 | 0 | 0 | nothing new, 1 false alarm |
| JavaScript and TypeScript | 45 | 0 | 0 | nothing new, 3 false alarms |
| PHP | 23 | 0 | 0 | nothing new |

This is why Semgrep is switched off at first. (These are our own Semgrep rules, not the paid ones.)

## Speed

On two processor cores: a small app takes less than a second, a typical starter project 1 to 2 seconds, a project with 4,300
files about 40 seconds, and a Django project with 1,200 files about a minute.

## Not measured

- Real AI models. The connection was tested with a simulated server only.
- How well AI editors fix the problems with "Copy fix request".
- How much VulnWise helps beginners. That needs a study with people.

## Known limits

- A path is lost when data goes through a library that VulnWise does not know, a message queue, or a database and back.
- PHP files that share variables through `include` are read one by one.
- Login and owner checks are searched by typical names. A check with an unusual name leads to a false alarm. A check that
  exists but is wrong is not noticed.
- Next.js and Express are covered best. Nuxt, SvelteKit, Remix and Astro are covered in part. Java, C#, Go and Ruby are not
  covered.
- One scan reads at most 10,000 files or 30 MB of code.
