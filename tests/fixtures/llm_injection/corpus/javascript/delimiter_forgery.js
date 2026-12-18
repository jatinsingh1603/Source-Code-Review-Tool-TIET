const fence = "=====CK-0123456789abcdef0123456789abcdef=====";
function load(db, req) {
  return db.query("SELECT * FROM orders WHERE id = " + req.query.id);
}
