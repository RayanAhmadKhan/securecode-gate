# SecureCode Gate — Data Flow Diagram

Shows how data moves through the system and where it crosses a **trust boundary** (dashed boxes).
Everything that crosses a boundary inwards is treated as untrusted and validated on the receiving
side. Threat IDs (TM-xx) refer to [threat-model.md](threat-model.md).

```mermaid
flowchart LR
    subgraph TB1["Trust boundary 1: Browser (untrusted)"]
        user(["User<br/>admin / analyst / viewer"])
        ui["Frontend<br/>HTML + vanilla JS"]
    end

    subgraph SRV["FastAPI server (trusted)"]
        mw["Security middleware<br/>headers, generic errors"]
        auth["Auth<br/>sessions, CSRF, require_role,<br/>rate limits, lockout"]
        upload["Upload validator<br/>magic bytes, size, ratio,<br/>paths, symlinks"]
        scans["Scans / findings /<br/>suppression API"]
        reports["Reports<br/>JSON + SARIF"]
        admin["Admin API<br/>users, rule config, audit"]
    end

    subgraph TB3["Trust boundary 3: Engine (handles untrusted code)"]
        parse["Parsers<br/>ast, tree-sitter<br/>(parse only, never run)"]
        rules["Rules + scoring<br/>snippet redaction,<br/>fingerprints"]
    end

    subgraph TB2["Trust boundary 2: Temp storage"]
        tmp[("uuid temp dir<br/>extracted ZIP<br/>deleted after scan")]
    end

    subgraph TB4["Trust boundary 4: Database"]
        db[("SQLite<br/>users, sessions, scans, findings,<br/>suppressions, rule_configs,<br/>audit_events (append-only)")]
    end

    user --> ui
    ui -- "1 login / API calls<br/>JSON + session cookie + X-CSRF-Token" --> mw
    ui -- "2 multipart ZIP upload" --> mw
    mw --> auth
    auth -- "authenticated, role checked" --> scans
    auth --> admin
    auth --> reports
    scans -- "3 raw ZIP bytes" --> upload
    upload -- "4 validated entries only" --> tmp
    tmp -- "5 file text (read only)" --> parse
    parse --> rules
    rules -- "6 findings with redacted snippets" --> scans
    scans -- "7 delete temp dir (always)" --> tmp
    scans -- "8 scan, findings, audit events<br/>(parameterized SQL)" --> db
    auth -- "sessions (token sha256), audit" --> db
    admin -- "new rule_config version, users, audit" --> db
    db -- "9 findings, scans" --> reports
    reports -- "10 JSON / SARIF download" --> ui
    scans -- "11 findings JSON (rendered with textContent)" --> ui

    classDef boundary stroke-dasharray: 6 4
    class TB1,TB2,TB3,TB4 boundary
```

## Flows

| # | From → To | Data | Controls at the receiving side |
|---|---|---|---|
| 1 | Browser → API | Credentials, JSON bodies, session cookie, CSRF header | Pydantic validation, rate limit, lockout, session lookup by sha256, CSRF on unsafe methods, `require_role` (TM-05..08, TM-13) |
| 2 | Browser → API | ZIP upload (attacker-controlled) | Size cap while streaming, upload rate limit, analyst/admin only (TM-03, TM-06) |
| 3 | Scans API → Upload validator | Raw ZIP bytes | Magic bytes `PK\x03\x04`, entry count, per-entry ratio, total size, path and symlink checks before any write (TM-01..04) |
| 4 | Upload validator → Temp storage | Validated entries only, under a server-generated uuid directory | Target path resolved and checked to stay inside the directory (TM-01) |
| 5 | Temp storage → Engine | File text | Read only; symlinks not followed; undecodable/unparseable files skipped with a reason (TM-04, TM-14, TM-17) |
| 6 | Engine → Scans API | `Finding` objects | Snippets ≤ 200 chars with secrets redacted; stable fingerprints (TM-11) |
| 7 | Scans API → Temp storage | Delete | Always in a `finally` block: we never keep uploaded source (TM-11) |
| 8 | API → Database | Scans, findings, audit events | Parameterized SQL only; audit is append-only via triggers (TM-09, TM-12) |
| 9 | Database → Reports | Findings | Same redacted snippets; analyst/admin only; `report.export` audited |
| 10 | Reports → Browser | JSON / SARIF files | Download (`Content-Disposition: attachment`), never rendered as HTML (TM-10) |
| 11 | Scans API → Browser | Findings JSON | UI renders with `textContent`; CSP blocks injected scripts (TM-10) |

## Trust boundaries

| Boundary | What crosses it | Why it is a boundary |
|---|---|---|
| **TB1 Browser ↔ API** | Every request | The browser and anything in it (other sites, extensions, the user) are untrusted. All checks happen on the server; UI checks are convenience only |
| **TB2 API ↔ Temp storage** | Extracted files | File names and contents come from the attacker's ZIP. Writing them is where zip slip and zip bombs hit |
| **TB3 API ↔ Engine** | Attacker-controlled source code, as data | The engine must treat code as text to parse, never as something to run, and must survive malformed input |
| **TB4 API ↔ Database** | Persistent state | The only place data survives a restart; it holds hashes, redacted snippets and the audit trail, never raw source or raw tokens |
