# SecureCode Gate — Rules

What each of the 11 rules detects, why it matters, how its confidence is decided, and where it is
known to be wrong. Owner: Ikhlas Ahmad. The limits that apply to every rule are in
[limitations-and-ethics.md](limitations-and-ethics.md); measured precision and recall are in
[evaluation.md](evaluation.md).

**Every example on this page is checked by a test.** `tests/test_rules_doc.py` scans each code
block with the real engine. Lines marked `# flagged: RULE (confidence)` must be reported exactly
like that; blocks under "Not flagged" and "Missed" must produce nothing. If the engine and this page
ever disagree, CI fails.

| Rule | Detects | Language | Default severity | CWE |
|---|---|---|---|---|
| [PY001](#py001--use-of-evalexeccompile) | Use of eval/exec/compile | Python | critical | [CWE-95](https://cwe.mitre.org/data/definitions/95.html) |
| [PY002](#py002--sql-built-from-strings) | SQL built from strings | Python | high | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) |
| [PY003](#py003--shell-command-execution) | Shell command execution | Python | high | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) |
| [PY004](#py004--unsafe-deserialization) | Unsafe deserialization | Python | high | [CWE-502](https://cwe.mitre.org/data/definitions/502.html) |
| [PY005](#py005--weak-hash-algorithm) | Weak hash algorithm | Python | medium | [CWE-327](https://cwe.mitre.org/data/definitions/327.html) |
| [PY006](#py006--tls-certificate-verification-disabled) | TLS certificate verification disabled | Python | medium | [CWE-295](https://cwe.mitre.org/data/definitions/295.html) |
| [JS001](#js001--code-built-from-strings) | Code built from strings (eval/Function/string timers) | JavaScript | critical | [CWE-95](https://cwe.mitre.org/data/definitions/95.html) |
| [JS002](#js002--html-injection-sink) | HTML injection sink (innerHTML/outerHTML/document.write) | JavaScript | high | [CWE-79](https://cwe.mitre.org/data/definitions/79.html) |
| [JS003](#js003--shell-command-built-from-strings) | Shell command built from strings (child_process.exec) | JavaScript | high | [CWE-78](https://cwe.mitre.org/data/definitions/78.html) |
| [JS004](#js004--sql-built-from-strings) | SQL built from strings (.query) | JavaScript | high | [CWE-89](https://cwe.mitre.org/data/definitions/89.html) |
| [GEN001](#gen001--hardcoded-secret) | Hardcoded secret | Python and JavaScript | high | [CWE-798](https://cwe.mitre.org/data/definitions/798.html) |

An admin can turn any rule off, change its severity, or hide findings below a minimum confidence
([admin guide §3](admin-guide.md#3-rule-configuration)). Each scan records the configuration
version it used.

## How confidence is decided

Severity says how bad the problem would be. **Confidence** says how sure the scanner is that it
is a real problem. For most rules it depends on how the dangerous argument was built:

| The argument is… | Confidence | `evidence.arg_kind` |
|---|---|---|
| a string literal (`"ls -l"`) | low (several rules don't report it at all, see each rule) | `literal` |
| a variable, attribute, index, call result or other expression | medium | `variable`, `attribute`, `subscript`, `call_result`, `expression` |
| built from pieces: `+`, f-string, `%`, `.format()`, template literal, `join()` | high | `concatenation`, `f-string`, `percent_format`, `format`, `template`, `join` |
| or contains untrusted input (below) | high | `untrusted_input`, plus `evidence.source` |

**Untrusted input** means:
- Python: `request.*` (Flask, Django, FastAPI request objects), `input()`, `sys.argv`.
- JavaScript: `req.` / `request.` `query`, `body`, `params`, `headers`, `cookies`; `location`
  and `window.location` / `document.location` (`.search`, `.hash`, `.href`, `.pathname`);
  `document.URL`, `.cookie`, `.referrer`, `.documentURI`; `process.argv`.

**Simple variable tracing.** For `q = "SELECT …" + name` followed by `cur.execute(q)`, the scanner
follows `q` to its most recent assignment before the call, in the same function or an
enclosing one (JavaScript), or the same function or module (Python). It follows at most 3
assignments. It does not follow values through function calls, branches or loops: see
[limitations](limitations-and-ethics.md#2-what-static-analysis-cant-see).

Every finding explains itself. `evidence.confidence_reason` says which case applied, for example
`argument is built by string concatenation (via variable 'q' assigned on line 4); it includes data
from request.args`. PY005, PY006 and GEN001 use their own signals, described under each rule.

---

## PY001 — Use of eval/exec/compile

**What it detects.** `eval()`, `exec()` or `compile()` (also as `builtins.eval` etc.) called with
anything other than a string literal.

**Why it's dangerous.** These run a string as Python code with the full rights of the server. If
any part of the string comes from a user, they can read files, open a shell or steal secrets.

**Flagged**
```python flagged
def calc(expr):
    return eval(expr)  # flagged: PY001 (medium)


def run_snippet(request):
    exec(request.args["code"])  # flagged: PY001 (high)
```

**Not flagged**
```python not-flagged
import ast


def calc(expr):
    return ast.literal_eval(expr)  # only literals: numbers, strings, lists, dicts


print(eval("1 + 2"))  # constant code is not attacker-controlled
```

**Confidence.** The general table. A literal argument is never reported.

**Missed** (from `fixtures/limitations/`): calls the scanner can't see through.
```python missed
import builtins


def via_getattr(code):
    getattr(builtins, "eval")(code)


def via_alias(code):
    run_code = eval
    run_code(code)
```

**Fix.** Never evaluate data as code. Use `ast.literal_eval()` for Python literals, `json.loads()`
for data, or map allowed inputs to functions explicitly.

---

## PY002 — SQL built from strings

**What it detects.** A query built with `+`, `%`, `.format()` or an f-string passed to
`execute()`, `executemany()` or `executescript()`, also inside SQLAlchemy's `text("…")`.

**Why it's dangerous.** Values pasted into SQL text can change the query itself (SQL injection):
`name = "x' OR '1'='1"` returns every row; worse inputs delete data or read other tables.

**Flagged**
```python flagged
def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")  # flagged: PY002 (high)


def find_order(cur, order_id):
    query = f"SELECT * FROM orders WHERE id = {order_id}"
    cur.execute(query)  # flagged: PY002 (high)


def run_built(cur, prefix, clause):
    cur.execute(prefix + clause)  # flagged: PY002 (medium)
```

**Not flagged**
```python not-flagged
def find_user(cur, name):
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))  # parameterized


def count(cur):
    cur.execute("SELECT COUNT(*) FROM users")
```

**Confidence.** High when the query is built from pieces. Lowered to **medium** when none of the
string pieces contains a SQL keyword and no untrusted input is involved, as in `prefix + clause`
above: it may not be SQL at all. Literals and plain variables are **not reported**, because
`execute(sql)` with an opaque variable is usually a parameterized query defined elsewhere.

**Missed**: a query built in another function, or passed in as a plain variable.
```python missed
def build_query(name):
    return "SELECT * FROM users WHERE name = '" + name + "'"


def via_helper(cur, name):
    cur.execute(build_query(name))


def via_parameter(cur, sql):
    cur.execute(sql)
```

**Fix.** Parameterized queries: `cur.execute("SELECT * FROM users WHERE id = ?", (user_id,))`.

---

## PY003 — Shell command execution

**What it detects.** Commands run through a shell: `os.system`, `os.popen`,
`subprocess.getoutput` / `getstatusoutput`, `asyncio.create_subprocess_shell`, and
`subprocess.run` / `call` / `check_call` / `check_output` / `Popen` with `shell=` set to a true
value or an expression.

**Why it's dangerous.** The shell interprets `;`, `|`, `&&` and `$(…)`. If part of the command comes
from a user, `host = "8.8.8.8; rm -rf ~"` runs a second command.

**Flagged**
```python flagged
import os
import subprocess


def ping(host):
    os.system("ping -c 1 " + host)  # flagged: PY003 (high)


def run(cmd):
    subprocess.run(cmd, shell=True)  # flagged: PY003 (medium)


def backup():
    subprocess.run("tar czf /tmp/backup.tgz /srv/data", shell=True)  # flagged: PY003 (low)


def listing(folder, use_shell):
    subprocess.call("ls " + folder, shell=use_shell)  # flagged: PY003 (medium)
```

**Not flagged**
```python not-flagged
import subprocess


def ping(host):
    subprocess.run(["ping", "-c", "1", host], check=True)  # argument list, no shell


def build():
    subprocess.run("make all", shell=False)
```

**Confidence.** The general table, and a literal command is still reported (**low**), because
shell use is a risk worth seeing. When `shell=` is an expression (`shell=use_shell`) the scanner
can't tell whether it's true, so confidence is capped at **medium**.

**Missed**
```python missed
def via_dunder_import(cmd):
    __import__("os").system(cmd)
```

**Fix.** Pass the command as a list without `shell=True`, and check inputs against an allow-list.

---

## PY004 — Unsafe deserialization

**What it detects.** `pickle.load(s)`, `pickle.Unpickler`, `dill`, `marshal.load(s)`,
`yaml.unsafe_load`, and `yaml.load` / `load_all` without a safe loader (`SafeLoader`,
`CSafeLoader`, `BaseLoader`, `CBaseLoader`).

**Why it's dangerous.** Loading a pickle (or unsafe YAML) can run code that the data asks for. A
crafted file or cookie becomes remote code execution while it is being loaded, before your code
even looks at the result.

**Flagged**
```python flagged
import pickle

import yaml


def load_session(blob):
    return pickle.loads(blob)  # flagged: PY004 (medium)


def load_config(request):
    return yaml.load(request.data)  # flagged: PY004 (high)
```

**Not flagged**
```python not-flagged
import json

import yaml


def load_session(blob):
    return json.loads(blob)


def load_config(text):
    return yaml.safe_load(text)


def load_config_explicit(text):
    return yaml.load(text, Loader=yaml.SafeLoader)
```

**Confidence.** The general table, applied to the data being loaded.

**Known false positives.** The scanner can't know where the data comes from, so
`pickle.load(open("model.pkl", "rb"))` on a file your own build wrote is reported like any other.
Suppress it with that justification.

**Fix.** Use JSON for data exchange; for YAML use `yaml.safe_load()`. Never unpickle data that
crossed a trust boundary.

---

## PY005 — Weak hash algorithm

**What it detects.** `hashlib.md5()`, `hashlib.sha1()`, and `hashlib.new("md5" / "sha1")`.

**Why it's dangerous.** MD5 and SHA-1 collisions are practical, so they can't protect integrity
or signatures. For passwords, any fast hash, these included, lets stolen hashes be cracked at
billions of guesses per second.

**Flagged**
```python flagged
import hashlib


def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()  # flagged: PY005 (high)


def file_digest(data):
    return hashlib.sha1(data).hexdigest()  # flagged: PY005 (medium)
```

**Not flagged**
```python not-flagged
import hashlib


def file_digest(data):
    return hashlib.sha256(data).hexdigest()


def cache_key(url):
    return hashlib.md5(url.encode(), usedforsecurity=False).hexdigest()  # declared non-security use
```

**Confidence.** Not from the argument kind. **High** when names around the call (arguments, the
variable it is assigned to, the enclosing function and its parameters) contain password, passwd,
pwd, pass, passphrase, secret, token, credential(s), auth, pin or otp; otherwise **medium**,
because it may only be a checksum. `usedforsecurity=False` means no finding.

**Known false positive** (from `fixtures/limitations/`): a word like "token" near a non-security
use raises the confidence and the finding.
```python false-positive
import hashlib


def cache_token(url):
    return hashlib.md5(url.encode()).hexdigest()  # flagged: PY005 (high)
```

**Fix.** SHA-256 or better for integrity; bcrypt, scrypt, argon2 or `hashlib.pbkdf2_hmac` for
passwords. For a genuine non-security checksum, pass `usedforsecurity=False`.

---

## PY006 — TLS certificate verification disabled

**What it detects.** An HTTP request made with `verify=False` (or `verify=0`).

**Why it's dangerous.** Without certificate checks, anyone on the network path (public Wi-Fi, a
compromised router) can impersonate the server, read the traffic and change it.

**Flagged**
```python flagged
import requests


def fetch(url):
    return requests.get(url, verify=False)  # flagged: PY006 (high)


def fetch_with(session, url):
    return session.get(url, verify=False)  # flagged: PY006 (medium)
```

**Not flagged**
```python not-flagged
import requests


def fetch(url):
    return requests.get(url, timeout=10)


def fetch_internal(url):
    return requests.get(url, verify="/etc/ssl/internal-ca.pem")  # a private CA, still verified
```

**Confidence.** **High** for `requests.*` and `httpx.*` calls. **Medium** for any other
`.get/.post/.put/.patch/.delete/.head/.options/.request/.stream` call, which is probably an HTTP
session but might not be.

**Missed**: only a literal `False` or `0` is recognised.
```python missed
import requests

VERIFY = False


def fetch(url):
    return requests.get(url, verify=VERIFY)
```

**Fix.** Remove `verify=False`. For a private CA, pass its bundle: `verify="/path/to/ca.pem"`.

---

## JS001 — Code built from strings

**What it detects.** `eval()` (also `window.eval`, `globalThis.eval`), `new Function(…)` (its last
argument, the body), and `setTimeout` / `setInterval` given a string instead of a function.

**Why it's dangerous.** These compile a string into JavaScript. In a browser that is cross-site
scripting with full access to the page and its session; in Node.js it is code execution on the
server.

**Flagged**
```javascript flagged
function calc(req) {
  return eval(req.query.expr); // flagged: JS001 (high)
}

function makeFunction(body) {
  return new Function("a", body); // flagged: JS001 (medium)
}

function later(name) {
  setTimeout("refresh('" + name + "')", 1000); // flagged: JS001 (high)
}
```

**Not flagged**
```javascript not-flagged
function parse(text) {
  return JSON.parse(text);
}

setTimeout(() => refresh(), 1000); // a function, the normal use
setTimeout(refresh, 1000);
```

**Confidence.** The general table. `eval` / `new Function` with a literal are not reported. For
timers, a function or function reference is never reported; a string literal is reported (low).

**Missed** (from `fixtures/limitations/`)
```javascript missed
function viaBracket(code) {
  return window["eval"](code);
}

function viaAlias(code) {
  const run = eval;
  return run(code);
}
```

**Fix.** Parse data with `JSON.parse()`; pass functions, not strings, to timers.

---

## JS002 — HTML injection sink

**What it detects.** Assigning to `.innerHTML` / `.outerHTML` (`=` or `+=`),
`document.write()` / `writeln()`, and `insertAdjacentHTML()`, with anything other than a string
literal, unless the value comes straight from `DOMPurify.sanitize()` or `sanitizeHtml()`.

**Why it's dangerous.** The browser parses the value as HTML. A name like
`<img src=x onerror=alert(document.cookie)>` runs script in the page (cross-site scripting).

**Flagged**
```javascript flagged
function show(el, name) {
  el.innerHTML = "<b>" + name + "</b>"; // flagged: JS002 (high)
}

function render(el, html) {
  el.innerHTML = html; // flagged: JS002 (medium)
}

document.write(location.hash); // flagged: JS002 (high)
```

**Not flagged**
```javascript not-flagged
function show(el, name) {
  el.textContent = name; // text, never parsed as HTML
}

function render(el, html) {
  el.innerHTML = DOMPurify.sanitize(html);
}

function loading(el) {
  el.innerHTML = "<p>Loading</p>";
}
```

**Confidence.** The general table.

**Known false positive** (from `fixtures/limitations/`): only DOMPurify and sanitize-html are
recognised, so your own escaping function is not trusted.
```javascript false-positive
function rendered(el, text) {
  el.innerHTML = renderMarkdownSafely(text); // flagged: JS002 (medium)
}

function renderMarkdownSafely(text) {
  return String(text).replace(/</g, "&lt;");
}
```

**Missed**: sinks of libraries, such as jQuery's `.html()`.
```javascript missed
function show($el, name) {
  $el.html("<b>" + name + "</b>");
}
```

**Fix.** Create elements with `document.createElement()` and set `textContent`. If HTML is
really needed, sanitise it with DOMPurify first.

---

## JS003 — Shell command built from strings

**What it detects.** `child_process.exec()` / `execSync()` with a command built by concatenation
or a template literal, or containing untrusted input. It recognises `require("child_process")`
and `node:child_process`, imports, destructuring and renames.

**Why it's dangerous.** `exec` runs the string through `/bin/sh` (or `cmd.exe`), so shell
metacharacters in an inserted value run extra commands on the server.

**Flagged**
```javascript flagged
const { exec } = require("child_process");
const cp = require("child_process");

function ping(host) {
  exec("ping -c 1 " + host); // flagged: JS003 (high)
}

function list(dir) {
  return cp.execSync(`ls ${dir}`); // flagged: JS003 (high)
}
```

**Not flagged**
```javascript not-flagged
const { execFile } = require("child_process");
const cp = require("child_process");

function ping(host) {
  execFile("ping", ["-c", "1", host]); // argument array, no shell
}

function version() {
  return cp.execSync("git --version"); // constant command
}
```

**Confidence.** The general table. Constant commands and plain variables are **not reported**.

**Missed**: a command in an opaque variable, or a shell started another way.
```javascript missed
const { exec, spawn } = require("child_process");

function run(cmd) {
  exec(cmd);
}

function runShell(userCommand) {
  spawn(userCommand, { shell: true });
}
```

**Fix.** `execFile` / `spawn` with an argument array and no shell; check inputs against an
allow-list.

---

## JS004 — SQL built from strings

**What it detects.** A SQL string built by concatenation or a template literal, or containing
untrusted input, passed to `.query()` (mysql, pg and similar).

**Why it's dangerous.** The same as PY002: values pasted into SQL text can rewrite the query.

**Flagged**
```javascript flagged
function findUser(db, name) {
  return db.query("SELECT * FROM users WHERE name = '" + name + "'"); // flagged: JS004 (high)
}

function findOrder(pool, req) {
  return pool.query(`SELECT * FROM orders WHERE id = ${req.params.id}`); // flagged: JS004 (high)
}
```

**Not flagged**
```javascript not-flagged
function findUser(db, name) {
  return db.query("SELECT * FROM users WHERE name = ?", [name]); // placeholders
}

function search(index, term) {
  return index.query("title:" + term); // no SQL keywords and no request data: not SQL
}
```

**Confidence.** The general table. `.query()` is a common method name (search indexes, GraphQL
clients), so a built string is only reported when its text contains a SQL keyword (`SELECT`,
`INSERT`, `WHERE`, `FROM`, …) or it contains untrusted input.

**Known false positive.** A non-SQL `.query()` that receives request data is still reported.
```javascript false-positive
function search(index, req) {
  return index.query(req.query.q); // flagged: JS004 (high)
}
```

**Missed** (from `fixtures/limitations/`): a query built in another function.
```javascript missed
function buildQuery(name) {
  return "SELECT * FROM users WHERE name = '" + name + "'";
}

function viaHelper(db, name) {
  return db.query(buildQuery(name));
}
```

**Fix.** Placeholders, with values passed separately: `db.query("… WHERE id = ?", [id])` (mysql)
or `pool.query("… WHERE id = $1", [id])` (pg).

---

## GEN001 — Hardcoded secret

**What it detects.** A secret-looking **name** given a secret-looking **string literal**, in Python
or JavaScript: variables, attributes, keyword arguments, dictionary/object keys and class fields.

- **Name**: contains password, passwd, pwd, passphrase, secret, token, credential(s), apikey,
  privatekey or accesskey, or a pair such as api + key, client + secret, auth + token (strong);
  or only key, api or auth (weak).
- **Value**: at least 16 characters, at least 3.5 bits of entropy per character, at least two
  kinds of character (lower, upper, digit, symbol), and no spaces, brackets, quotes or
  backslashes. Weak names also need a digit and at least 4.0 bits. Ruled out: URLs without
  credentials, environment-variable names (`DJANGO_SECRET_KEY`), lowercase word lists
  (`/accounts/password/reset/`) and placeholders (`changeme`, `xxx`, `<your-key>`, `${VAR}`,
  `example`, `dummy`, …).

**Why it's dangerous.** Anyone who can read the code, or any old copy of it (forks, backups, git
history), has the secret. Deleting the line later doesn't help; the secret must be rotated.

**The value is never stored.** The finding's message and evidence give only the name, length and
entropy, and the value is blanked out of the stored snippet (`[REDACTED]`).

**Flagged**
```python flagged
DB_PASSWORD = "q9X2vL7mB4tR8wZ1kP6sD3fG"  # flagged: GEN001 (high)
AUTH_HEADER = "Zq81Lm40Xw93Kp27Vn56Tb4"  # flagged: GEN001 (medium)
```
```javascript flagged
const config = { apiKey: "Hk3PzW8qL2vN6tX0rB5m" }; // flagged: GEN001 (high)
```
(These values are made up for this page.)

**Not flagged**
```python not-flagged
import os

DB_PASSWORD = os.environ["DB_PASSWORD"]  # loaded at runtime
API_KEY = "<your-api-key-here>"  # placeholder
SECRET_KEY_SETTING = "DJANGO_SECRET_KEY"  # the name of an environment variable
PASSWORD_RESET_URL = "/accounts/password/reset/"
```

**Confidence.** **High** for a strong name and a value with at least 4.0 bits per character;
otherwise **medium**.

**Known false positive** (from `fixtures/limitations/`): a random-looking value that isn't secret,
under a secret-sounding name.
```python false-positive
api_key_fingerprint = "9f86d081884c7d659a2feaa0c55ad015"  # flagged: GEN001 (medium)
```

**Missed**: secrets shorter than 16 characters, under names without a secret word, or built from
pieces.
```python missed
PASSWORD = "Tr0ub4dor&3"
conn_string = "Xk29Lp47Qm81Zt36Wn"
TOKEN = "Xk29Lp47" + "Qm81Zt36Wn55"
```

**Fix.** Remove the secret from the code and **rotate it**. Load it at runtime from an
environment variable or a secrets manager.
