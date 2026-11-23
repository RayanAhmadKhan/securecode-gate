// Sample API responses for UI development. Loaded ONLY when MOCK_MODE is true in api.js, and
// only for endpoints that still return 501 NOT_IMPLEMENTED. Shapes follow docs/contracts.md.
// One snippet deliberately contains HTML to show it is rendered as text, never as markup.

const SCAN_ID = "9b2d4c1e-7f3a-4e5b-8c6d-1a2b3c4d5e6f";

const SCAN = {
  id: SCAN_ID,
  owner_id: "a1b2c3d4-0000-4000-8000-000000000001",
  original_filename: "shop-backend.zip",
  sha256: "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
  size_bytes: 184320,
  file_count: 37,
  status: "completed",
  error_code: null,
  rule_config_version: 1,
  engine_version: "0.1.0",
  started_at: "2026-11-22T14:05:09Z",
  finished_at: "2026-11-22T14:05:10Z",
  duration_ms: 812,
  files_ignored: 4,
  skipped_files: [{ path: "app/legacy.py", reason: "syntax_error" }],
  summary: { critical: 1, high: 2, medium: 0, low: 0, suppressed: 0 },
};

const REJECTED_SCAN = {
  ...SCAN,
  id: "0c9a8b7d-6e5f-4a3b-9c2d-1e0f9a8b7c6d",
  original_filename: "../../evil.zip",
  file_count: 0,
  status: "rejected",
  error_code: "ZIP_PATH_TRAVERSAL",
  duration_ms: 15,
  summary: { critical: 0, high: 0, medium: 0, low: 0, suppressed: 0 },
};

const FINDINGS = [
  {
    id: "f0000000-0000-4000-8000-000000000001",
    scan_id: SCAN_ID,
    rule_id: "PY001",
    rule_name: "Use of eval/exec/compile",
    rule_version: "1.0",
    language: "python",
    file_path: "app/calc.py",
    line: 12,
    column: 11,
    end_line: 12,
    snippet: "return eval(request.args.get('expr'))",
    severity: "critical",
    confidence: "high",
    message: "eval() runs data from request.args as Python code; anyone who controls that value can execute arbitrary code on the server.",
    recommendation: "Never evaluate data as code. Use ast.literal_eval() for Python literals.",
    cwe: "CWE-95",
    evidence: { call: "eval", arg_kind: "untrusted_input", source: "request.args" },
    fingerprint: "3f6c1e0b8a9d4f2e7c5b1a0d9e8f7c6b5a4d3c2b1a0f9e8d7c6b5a4d3c2b1a0f",
    status: "open",
    suppression: null,
  },
  {
    id: "f0000000-0000-4000-8000-000000000002",
    scan_id: SCAN_ID,
    rule_id: "JS002",
    rule_name: "DOM XSS sink",
    rule_version: "1.0",
    language: "javascript",
    file_path: "static/app.js",
    line: 40,
    column: 2,
    end_line: 40,
    snippet: 'el.innerHTML = "<img src=x onerror=alert(1)>" + name;',
    severity: "high",
    confidence: "high",
    message: "innerHTML is assigned a string built by concatenation (rendered here as plain text, not HTML).",
    recommendation: "Use textContent or createElement instead of innerHTML.",
    cwe: "CWE-79",
    evidence: { sink: "innerHTML", arg_kind: "concatenation" },
    fingerprint: "7d9a1e0b8a9d4f2e7c5b1a0d9e8f7c6b5a4d3c2b1a0f9e8d7c6b5a4d3c2b1a0f",
    status: "open",
    suppression: null,
  },
  {
    id: "f0000000-0000-4000-8000-000000000003",
    scan_id: SCAN_ID,
    rule_id: "PY002",
    rule_name: "SQL built from strings",
    rule_version: "1.0",
    language: "python",
    file_path: "app/db.py",
    line: 17,
    column: 4,
    end_line: 17,
    snippet: "cur.execute(\"SELECT * FROM users WHERE name = '\" + name + \"'\")",
    severity: "high",
    confidence: "high",
    message: "execute() receives a string built by concatenation as the SQL query.",
    recommendation: 'Use a parameterized query: cur.execute("... WHERE name = ?", (name,)).',
    cwe: "CWE-89",
    evidence: { call: "execute", arg_kind: "concatenation", sql_keywords: true },
    fingerprint: "1a2b1e0b8a9d4f2e7c5b1a0d9e8f7c6b5a4d3c2b1a0f9e8d7c6b5a4d3c2b1a0f",
    status: "open",
    suppression: null,
  },
];

const RULES = {
  version: 1,
  config: {
    min_confidence: "low",
    rules: {
      PY001: { enabled: true, severity: "critical" },
      PY002: { enabled: true, severity: "high" },
      PY003: { enabled: true, severity: "high" },
    },
  },
  changed_by: "admin",
  changed_at: "2026-11-22T13:00:00Z",
  change_note: "Initial configuration",
};

const AUDIT = {
  items: [
    {
      id: 2,
      ts: "2026-11-22T14:07:31Z",
      actor_id: "6c1f7a52-2f0e-4b8e-9a5c-0d6c1b2a3e4f",
      actor_role: "viewer",
      action: "access.denied",
      target_type: "route",
      target_id: "POST /api/scans",
      outcome: "denied",
      ip: "127.0.0.1",
      details: { reason: "role" },
    },
    {
      id: 1,
      ts: "2026-11-22T14:05:09Z",
      actor_id: "a1b2c3d4-0000-4000-8000-000000000001",
      actor_role: "analyst",
      action: "login.success",
      target_type: "user",
      target_id: "a1b2c3d4-0000-4000-8000-000000000001",
      outcome: "success",
      ip: "127.0.0.1",
      details: {},
    },
  ],
};

export function mockResponse(method, path) {
  const url = new URL(path, window.location.origin);
  const parts = url.pathname.split("/").filter(Boolean); // ["api", "scans", ...]

  if (method === "GET" && url.pathname === "/api/scans") {
    return { items: [SCAN, REJECTED_SCAN] };
  }
  if (method === "POST" && url.pathname === "/api/scans") {
    return SCAN;
  }
  if (method === "GET" && parts[1] === "scans" && parts.length === 3) {
    return parts[2] === REJECTED_SCAN.id ? REJECTED_SCAN : SCAN;
  }
  if (method === "GET" && parts[1] === "scans" && parts[3] === "findings") {
    return { items: FINDINGS };
  }
  if (method === "GET" && url.pathname === "/api/admin/rules") {
    return RULES;
  }
  if (method === "GET" && url.pathname === "/api/admin/audit") {
    return AUDIT;
  }
  return undefined;
}
