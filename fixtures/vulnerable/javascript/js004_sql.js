// JS004 positives: SQL built from strings.
// Test fixture only - never executed or imported. `// expect: <RULE>` marks each line the
// engine must report.

function findUser(db, name) {
  return db.query("SELECT * FROM users WHERE name = '" + name + "'"); // expect: JS004
}

function findOrder(pool, req) {
  return pool.query(`SELECT * FROM orders WHERE id = ${req.params.id}`); // expect: JS004
}

function remove(conn, id) {
  const sql = "DELETE FROM items WHERE id = " + id;
  conn.query(sql); // expect: JS004
}

function search(conn, term) {
  let q = "SELECT * FROM products WHERE title LIKE '%";
  q += term;
  return conn.query(q); // expect: JS004
}
