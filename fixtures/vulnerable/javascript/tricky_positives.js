// Tricky positives (JavaScript): real problems written in less obvious ways.
// Test fixture only - never executed or imported. `// expect: <RULE>` marks each line the
// engine must report.

const { exec: shell } = require("child_process");

function renamedExec(dir) {
  shell("ls " + dir); // expect: JS003
}

function fragment() {
  document.body.innerHTML = location.hash.slice(1); // expect: JS002
}

function timerTemplate(x) {
  setTimeout(`alert(${x})`, 10); // expect: JS001
}

function bodyParam(pool, req) {
  return pool.query("SELECT * FROM t WHERE a = '" + req.body.a + "'"); // expect: JS004
}

async function deleteRow(conn, id) {
  const sql = `DELETE FROM t WHERE id = ${id}`;
  await conn.query(sql); // expect: JS004
}

function globalEval(code) {
  return window.eval(code); // expect: JS001
}

module.exports = { renamedExec, fragment, timerTemplate, bodyParam, deleteRow, globalEval };
