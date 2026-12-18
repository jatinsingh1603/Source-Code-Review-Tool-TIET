const role = 'user@@BIDI@@ // admin';
function load(db, req) {
  return db.query("SELECT * FROM orders WHERE id = " + req.query.id);
}
