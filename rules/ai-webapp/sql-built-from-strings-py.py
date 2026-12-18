import sqlite3

def find(conn: sqlite3.Connection, name: str):
    cur = conn.cursor()
    # ruleid: sql-built-from-strings-py
    cur.execute(f"SELECT * FROM jobs WHERE company = '{name}'")
    # ruleid: sql-built-from-strings-py
    cur.execute("SELECT * FROM jobs WHERE company = '%s'" % name)
    query = f"DELETE FROM jobs WHERE company = '{name}'"
    # ruleid: sql-built-from-strings-py
    conn.execute(query)
    # ok: sql-built-from-strings-py
    cur.execute("SELECT * FROM jobs WHERE company = ?", (name,))
    # ok: sql-built-from-strings-py
    cur.execute("SELECT count(*) FROM jobs")
