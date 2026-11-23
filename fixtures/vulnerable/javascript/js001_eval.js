// JS001 positives: code built from strings.
// Test fixture only - never executed or imported. `// expect: <RULE>` marks each line the
// engine must report.

function calc(req) {
  return eval(req.query.expr); // expect: JS001
}

function run(code) {
  eval(code); // expect: JS001
}

const handler = new Function("a", "return a + " + window.location.hash); // expect: JS001

function later(name) {
  setTimeout("greet('" + name + "')", 100); // expect: JS001
}

setInterval("refresh()", 1000); // expect: JS001
