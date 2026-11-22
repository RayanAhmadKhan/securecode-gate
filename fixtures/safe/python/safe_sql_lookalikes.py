"""Safe look-alikes for PY002 - must produce ZERO findings. Never executed or imported."""

QUERY_ALL_USERS = "SELECT id, name FROM users"


def by_name(conn, name):
    cur = conn.cursor()
    cur.execute("SELECT * FROM users WHERE name = ?", (name,))
    return cur.fetchall()


def by_id_pyformat(cursor, user_id):
    cursor.execute("SELECT * FROM users WHERE id = %s", (user_id,))


def by_email_named(cursor, email):
    cursor.execute("SELECT * FROM users WHERE email = :email", {"email": email})


def all_users(cursor):
    cursor.execute(QUERY_ALL_USERS)


def constant_in_variable(cursor):
    query = "SELECT count(*) FROM orders"
    cursor.execute(query)


def insert_many(cursor, rows):
    cursor.executemany("INSERT INTO items (name, qty) VALUES (?, ?)", rows)


def joined_constant(cursor):
    cursor.execute(" ".join(["SELECT 1", "FROM dual"]))


def log_login(logger, user):
    logger.info(f"user {user} logged in")  # f-string, but not passed to execute()


_COLUMNS = "id, username, role"


def constant_fstring(conn, user_id):
    # Only constants are interpolated, so the query text cannot be changed by input.
    return conn.execute(f"SELECT {_COLUMNS} FROM users WHERE id = ?", (user_id,)).fetchone()
