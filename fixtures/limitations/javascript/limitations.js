// Known limitations (JavaScript), counted honestly by scripts/run_eval.py.
// `// expect-missed: <RULE>`  a real problem the engine does NOT detect (false negative).
// `// known-fp: <RULE>`       safe code the engine DOES report (false positive).
// Test fixture only - never executed or imported.

function viaBracket(code) {
  return window["eval"](code); // expect-missed: JS001
}

function viaAlias(code) {
  const run = eval;
  return run(code); // expect-missed: JS001
}

function viaHelper(db, name) {
  return db.query(buildQuery(name)); // expect-missed: JS004
}

function buildQuery(name) {
  return "SELECT * FROM users WHERE name = '" + name + "'";
}

function rendered(el, text) {
  // renderMarkdownSafely escapes its input, but the engine only trusts DOMPurify/sanitizeHtml
  el.innerHTML = renderMarkdownSafely(text); // known-fp: JS002
}

function renderMarkdownSafely(text) {
  return String(text).replace(/</g, "&lt;");
}

module.exports = { viaBracket, viaAlias, viaHelper, rendered };
