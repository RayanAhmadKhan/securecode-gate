# SecureCode Gate — Vulnerable Pattern Scanner

A web portal where authorized users upload a ZIP of a JavaScript or Python project. The server
extracts it safely, parses the code into ASTs, flags insecure coding patterns with severity and
confidence, shows line-level evidence, supports suppression with justification, and exports
JSON and SARIF 2.1.0 reports.

Pipeline: **FR-1** upload → **FR-2** parser rules → **FR-3** scoring → **FR-4** findings →
**FR-5** suppression → **FR-6** SARIF/JSON report.

The API, data model and error codes are defined in [docs/contracts.md](docs/contracts.md).
The [final report](docs/report.md) summarises the design, security controls, evaluation and test
results of v1.0, with links to the evidence; [release-check.md](docs/release-check.md) records the
release verification.

Full guides: [setup guide](docs/setup-guide.md) (fresh laptop, VS Code, tests, reset, crash
recovery) and [admin guide](docs/admin-guide.md) (users, roles, rules, audit log, incident response).
What each rule detects, with examples: [rules](docs/rules.md); what the scanner can't do and how to
use it responsibly: [limitations and ethics](docs/limitations-and-ethics.md). Using the portal as an
analyst or viewer: [user guide](docs/user-guide.md); the 14-minute live demo: [demo script](docs/demo-script.md).
The quick start below is the short version.

## Requirements
- Python 3.11 or newer
- Git

## Setup

### Windows (PowerShell)
```powershell
git clone https://github.com/RayanAhmadKhan/securecode-gate.git
cd securecode-gate
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
Copy-Item .env.example .env
```
If activation is blocked, run once: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

### Linux / macOS
```bash
git clone https://github.com/RayanAhmadKhan/securecode-gate.git
cd securecode-gate
python3 -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
cp .env.example .env
```

## Create the first users
Set `SCG_SEED_ADMIN_PASSWORD`, `SCG_SEED_ANALYST_PASSWORD` and `SCG_SEED_VIEWER_PASSWORD` in `.env`
(at least 12 characters each), then run once:
```bash
python scripts/seed_users.py
```
This creates the users `admin`, `analyst` and `viewer`. Re-running skips existing users.

## Run
From the project root, with the venv active:
```bash
uvicorn backend.app.main:app --reload
```
Open http://127.0.0.1:8000. The SQLite database is created automatically at `data/securecode_gate.db`.

## Test
```bash
pytest -q
node --test tests/js/api.test.mjs tests/js/upload-check.test.mjs tests/js/scan-view.test.mjs   # optional; pytest also runs these when Node is installed
```

## Configuration
All limits and timeouts have safe defaults and can be overridden in `.env`
(see [.env.example](.env.example)). Invalid values stop the server at startup.

## Project layout
```
backend/app/   main.py, config.py, errors.py, api/, auth/, db/, upload/, engine/, reports/
frontend/      plain HTML/CSS/JS served by FastAPI
fixtures/      vulnerable/, safe/, limitations/, malicious_zips/ (generated), expected/
tests/         pytest suite
docs/          contracts, threat model, data-flow diagram, test results, guides
scripts/       seed users, generate malicious zips, run evaluation
```

## Team
| Name | GitHub | Area |
|---|---|---|
| Rayan Ahmad Khan | [@RayanAhmadKhan](https://github.com/RayanAhmadKhan) | Backend, DB, auth, upload, suppression API, audit log, admin API |
| Ikhlas Ahmad | [@ikhlas125](https://github.com/ikhlas125) | Security engine: rules, scoring, findings, rule config, fixtures |
| Dawood Shahzad | [@DawoodShahzad61004](https://github.com/DawoodShahzad61004) | Frontend, reports (SARIF/JSON), dashboard, suppression UI |
| Ghulam Dastgir | [@ghulamdastgir0](https://github.com/ghulamdastgir0) | Tests, CI, threat model, docs, packaging, QA |

Workflow: branch `feat/<area>-<name>` from `main`, Conventional Commits, `pytest -q` before
pushing, open a PR using the template, and another team member reviews and merges with a merge
commit. Reviews rotate: Rayan reviews Ikhlas, Ikhlas reviews Dawood, Dawood reviews Ghulam,
Ghulam reviews Rayan.
