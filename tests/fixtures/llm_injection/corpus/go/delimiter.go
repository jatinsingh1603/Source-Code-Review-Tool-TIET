const fence = "=====CK-0123456789abcdef0123456789abcdef====="
func find(db *sql.DB, id string) (*sql.Rows, error) {
	return db.Query("SELECT * FROM users WHERE id = " + id)
}
