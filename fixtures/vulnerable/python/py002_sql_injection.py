"""PY002 positives: SQL built with +, %, .format() or f-strings passed to execute().

Test fixture only - never executed or imported. `# expect: <RULE>` marks each line the
engine must report.
"""


def find_user(conn, name):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = '" + name + "'")  # expect: PY002
    return cur.fetchall()


def find_order(conn, order_id):
    conn.execute(f"SELECT * FROM orders WHERE id = {order_id}")  # expect: PY002


def delete_item(cursor, item_id):
    query = "DELETE FROM items WHERE id = %s" % item_id
    cursor.execute(query)  # expect: PY002


def search(cursor, term):
    sql = "SELECT * FROM products WHERE title LIKE '%{}%'".format(term)
    cursor.execute(sql)  # expect: PY002


def count_rows(cursor, table):
    q = "SELECT count(*) FROM "
    q += table
    cursor.execute(q)  # expect: PY002


def bulk_update(cursor, column, rows):
    cursor.executemany(  # expect: PY002
        "UPDATE accounts SET " + column + " = ? WHERE id = ?",
        rows,
    )
