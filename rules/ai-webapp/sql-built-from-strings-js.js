export async function onRequestGet({ request, env }) {
  const term = new URL(request.url).searchParams.get("term");

  // ruleid: sql-built-from-strings-js
  await env.DB.prepare(`SELECT * FROM notes WHERE term = '${term}'`).all();

  // ruleid: sql-built-from-strings-js
  await pool.query("SELECT * FROM users WHERE id = " + term);

  const sql = `DELETE FROM notes WHERE id = ${term}`;
  // ruleid: sql-built-from-strings-js
  await db.exec(sql);

  // ok: sql-built-from-strings-js
  await env.DB.prepare(`SELECT * FROM notes WHERE term = ?1`).bind(term).all();

  // ok: sql-built-from-strings-js
  await pool.query("SELECT * FROM users WHERE id = $1", [term]);

  for (const t of ["vp", "tu", "al"]) {
    // ok: sql-built-from-strings-js
    await db.exec(`DELETE FROM ${t} WHERE ts < ?`, cut);
  }
}

function counts(db) {
  const n = {};
  // ok: sql-built-from-strings-js
  for (const t of ["vp", "tu", "al"]) n[t] = db.exec(`SELECT COUNT(*) n FROM ${t}`).one().n;
  return n;
}

function exportRows(db, table) {
  if (!["vp", "tu", "al"].includes(table)) throw new Error("bad table");
  // ok: sql-built-from-strings-js
  return db.exec(`SELECT ts, z FROM ${table} ORDER BY ts`);
}

function unchecked(db, table) {
  // ruleid: sql-built-from-strings-js
  return db.exec(`SELECT ts, z FROM ${table} ORDER BY ts`);
}
