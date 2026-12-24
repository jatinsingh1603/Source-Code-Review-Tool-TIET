function a(db, id) {
// ruleid: javascript.sqli.query-concat
  return db.query("SELECT * FROM t WHERE id = " + id);
}


function b(db, id) {
// ruleid: javascript.sqli.query-concat
  return db.query(`SELECT * FROM t WHERE id = ${id}`);
}


function c(db, id) {
// ok: javascript.sqli.query-concat
  return db.query("SELECT * FROM t WHERE id = ?", [id]);
}


function casts(db: any, name: any) {
// ruleid: javascript.sqli.query-concat
  db.query(("SELECT * FROM u WHERE n = '" + name + "'") as string);
// ruleid: javascript.sqli.query-concat
  db.query(<string>("SELECT * FROM u WHERE n = '" + name! + "'"));
// ruleid: javascript.sqli.query-concat
  db.query(`SELECT * FROM u WHERE n = '${name}'` satisfies string);
// ok: javascript.sqli.query-concat
  db.query(("SELECT 1") as string);
}
