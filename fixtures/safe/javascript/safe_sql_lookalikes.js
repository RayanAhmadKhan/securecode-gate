// Safe look-alikes for JS004 - must produce ZERO findings. Never executed or imported.

function byId(db, id) {
  return db.query("SELECT * FROM users WHERE id = ?", [id]);
}

function byEmail(pool, email) {
  return pool.query({ text: "SELECT * FROM users WHERE email = $1", values: [email] });
}

function all(db) {
  const sql = "SELECT id, name FROM users";
  return db.query(sql);
}

function search(index, term) {
  return index.query(term); // a plain variable: we don't guess
}

function mediaQuery() {
  return window.matchMedia("(max-width: 40rem)");
}
