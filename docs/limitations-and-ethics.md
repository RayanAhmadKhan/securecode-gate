# SecureCode Gate — Limitations and Ethics

What the scanner can't do, how much to trust its results, what it keeps, and how to use it
responsibly. Owner: Ikhlas Ahmad. The rules themselves are in [rules.md](rules.md).

## 1. What the scanner is

SecureCode Gate reads Python and JavaScript source code, builds a syntax tree for each file, and
looks for 11 known dangerous patterns ([rules.md](rules.md)): `eval` on data, SQL or shell
commands built from strings, unsafe deserialization, weak hashes, disabled TLS checks, unsafe
HTML sinks and hardcoded secrets.

It **never runs the uploaded code**. That is what makes it safe to point at untrusted code, and
it is also the source of most of its limits.

**A clean report does not mean the code is secure.** It means none of these 11 patterns were found
in the files that could be analysed. Treat the scanner as one check alongside code review,
dependency scanning and testing, not instead of them.

## 2. What static analysis can't see

### No real data-flow (taint) tracking

The scanner does not follow data through the program the way an attacker's input actually moves.
It does only **simple variable tracing**: from a call back to the most recent assignment of a
variable, in the same function (or an enclosing one, in JavaScript), at most 3 assignments deep.
So:

- **Values through function calls are lost.** If a helper builds the SQL and returns it,
  `cur.execute(build_query(name))` is not reported. If a function receives a dangerous value as
  a parameter, its origin is unknown.
- **Branches and loops are ignored.** "The most recent assignment above this line" is used even
  if a different branch would run.
- **Untrusted input is recognised by name only**: `request.*`, `input()`, `sys.argv`,
  `req.query/body/params/headers/cookies`, `location.*`, `document.cookie`, `process.argv` and
  similar ([rules.md](rules.md#how-confidence-is-decided)). Input from a database, a file, a
  message queue or your own framework wrapper counts as an ordinary variable (medium confidence),
  not as untrusted.
- **Sanitising is not understood.** Escaping or validating a value earlier doesn't lower the
  finding. The only exception is HTML passed straight through DOMPurify or sanitize-html (JS002).

### Indirection hides calls

Calls the scanner can't name are missed: `getattr(builtins, "eval")`, `run = eval; run(x)`,
`window["eval"](x)`, `__import__("os").system(x)`. Wrappers, decorators, monkey-patching and
dynamically built names have the same effect.

### Only what the rules describe

- **Languages and files**: only `.py`, `.js`, `.mjs` and `.cjs`. TypeScript, `.jsx`/`.tsx`,
  templates (HTML, Jinja, EJS), configuration files and notebooks are counted as ignored files and
  not analysed.
- **Libraries and frameworks**: each rule knows specific APIs (for example `subprocess`,
  `child_process.exec`, `.query()`, `requests`/`httpx`). An ORM's raw-SQL helper, jQuery's
  `.html()` or `spawn(…, {shell: true})` is not covered.
- **Vulnerability classes**: the rules don't cover authentication or authorization flaws, business
  logic, race conditions, path traversal, SSRF, CSRF, insecure configuration, or vulnerable
  dependency versions.

### Files that can't be analysed

A file is listed under **"Files not analysed"** on the scan page, never silently dropped, when it:
- has a syntax error (including code for a newer Python than the server runs);
- isn't UTF-8 text, or looks binary;
- is a symbolic link;
- is larger than 1 MB;
- takes longer than 10 s to analyse;
- isn't reached because the whole scan ran past 120 s.

Anything in a skipped file may contain problems the report doesn't show.

### Scoring is generic

Severity is the rule's default, or the admin's override, for every finding of that rule. It doesn't
know whether the code is reachable from the internet, runs with high privileges, or is only a test.
Confidence describes how the argument was built, not whether an attacker can actually reach it.

### Suppressions follow the code, not the line

A suppression is stored against the finding's fingerprint: the rule, the file path and the
normalised flagged code. Moving the code within the file keeps the suppression. Editing the flagged
line, or renaming or moving the file, makes it a new finding that has to be reviewed again. That is
deliberate: changed code deserves a second look.

## 3. How accurate it is

On the project's labelled fixtures ([evaluation.md](evaluation.md), from `scripts/run_eval.py`):

| Set | True positives | False positives | False negatives | Precision | Recall |
|---|---|---|---|---|---|
| Core: vulnerable + safe look-alikes | 74 | 0 | 0 | 1.00 | 1.00 |
| Full: plus the documented limitations | 74 | 3 | 7 | 0.96 | 0.91 |

Mean scan time is about 2 ms per file.

Read these numbers carefully. The fixtures were **written by the team that wrote the rules**, so
they measure whether the rules do what they were designed to do, not how they perform on code in
the wild. The 3 false positives and 7 misses in the full set are the cases listed under each rule
in [rules.md](rules.md). On real projects, expect more of both, especially misses through helper
functions and frameworks.

**False positives** are handled with suppression. An analyst marks the finding as not a problem with
a written justification of 10–500 characters. The suppression is audited and follows the code into
later scans, and only an admin can reopen it. Suppress with a reason a colleague could check, such
as "constant command, no user input", not "false positive".

## 4. What is kept, and what isn't

| Kept in the database | Not kept |
|---|---|
| For each scan: file name, size, SHA-256 of the ZIP, number of files, the paths of files not analysed, the rule configuration version, timings | The uploaded ZIP and its source code |
| For each finding: rule, file path, line, message, evidence, and a snippet of at most 5 lines / 200 characters | Any other source code |
| Suppressions (who, when, why) and the audit log | Secret values: hardcoded secrets are replaced with `[REDACTED]` in snippets, and GEN001 records only the name, length and entropy |

- **Source code is deleted.** Each upload is unpacked into a temporary folder that is deleted when
  the scan ends, and on the next start if the server crashed mid-scan.
- **Secrets are redacted twice.** Snippets are redacted for well-known token formats, `user:password@`
  in URLs, and secret-looking names before they are stored, and again when a JSON or SARIF report is
  built.
- **Nothing expires.** Scans, findings and the audit log stay until the database is reset; there is no
  per-scan delete. A snippet still shows the code around a vulnerability, and file paths show the
  project's structure, so treat the database, backups and exported reports as **confidential**.

## 5. Using it responsibly

**Only scan code you are allowed to scan.** That means your own code, your organisation's code
with its permission, or open-source code whose licence and project policy allow it. Uploading
someone else's proprietary code can breach a licence, a contract or an NDA, even if the tool keeps
none of it.

**Findings are a map of weaknesses.** A report says where code can be attacked and how.
- Share reports only with people who will fix the problems.
- Exports are limited to analysts and admins, and every export is audited (`report.export`).
- Don't attach reports to public tickets, chats or repositories.

**If you find a vulnerability in someone else's software**, report it privately to its maintainers,
following their security policy (often `SECURITY.md`), and give them time to fix it before saying
anything publicly. Don't test whether it can be exploited against systems you don't own.

**Keep a human in the loop.** The scanner is a reviewer's assistant.
- Every finding needs someone to read the evidence and decide.
- Don't block releases or judge people automatically on raw finding counts.
- Don't treat "no findings" as approval.

**Suppress honestly.** A suppression hides a finding from everyone, in every later scan. Give a
reason a colleague could check. Admins should review suppressions in the audit log
(`finding.suppress`) from time to time.

**Hardcoded secrets.** When GEN001 finds one, removing it from the code isn't enough: it stays in
version history and in every copy. **Rotate the secret**, then load it from the environment or a
secrets manager.

**Don't use it against others.** This is a defensive tool for improving your own code. Using its
results to attack systems you're not authorised to test is illegal in most countries and is not
what it is for.
