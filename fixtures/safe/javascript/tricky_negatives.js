// Tricky negatives (JavaScript): code that LOOKS like a vulnerability but is safe.
// Must produce ZERO findings. Test fixture only - never executed or imported.

const HELP = "never call eval(userInput) or new Function(body)";
// eval(location.hash.slice(1))   <- commented-out code is not code
/* el.innerHTML = req.query.name; */

function showName(el, name) {
  el.textContent = name;
  el.innerText = name;
}

function rich(el) {
  el.innerHTML = `<strong>Static</strong>`; // template literal without substitutions
}

function run(sandbox, code) {
  return sandbox.eval(code); // a method called eval on some object
}

function later(task) {
  setTimeout(() => task(), 0);
  setTimeout(task, 0);
}

function byId(pool, id) {
  return pool.query("SELECT * FROM users WHERE id = $1", [id]);
}

const COUNT_SQL = "SELECT count(*) FROM orders";
function count(db) {
  return db.query(COUNT_SQL);
}

function staticTemplate(db) {
  return db.query(`SELECT 1`);
}

function search(index, words) {
  return index.query(words.join(" ")); // join of a variable list, but .query() on a search index with no SQL text
}

const { execFile } = require("child_process");
function list(dir) {
  execFile("ls", ["-l", dir]);
}

const apiKeyHeader = "X-Api-Key";
const passwordField = "password-confirmation";
const tokenStorageKey = "app.session.token";

module.exports = { HELP, showName, rich, run, later, byId, count, staticTemplate, search, list,
  apiKeyHeader, passwordField, tokenStorageKey };
