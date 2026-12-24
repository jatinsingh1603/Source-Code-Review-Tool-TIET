package sample

import (
	"context"
	"database/sql"
	"fmt"
	"strconv"
)

func case0(db *sql.DB, name string) {
	// ruleid: go.sqli.query-concat
	_, _ = db.Query("SELECT * FROM users WHERE name = '" + name + "'")
}

func case1(db *sql.DB, name string) {
	query := fmt.Sprintf("DELETE FROM users WHERE name = '%s'", name)
	// ruleid: go.sqli.query-concat
	_, _ = db.Exec(query)
}

func case2(ctx context.Context, tx *sql.Tx, name string) {
	// ruleid: go.sqli.query-concat
	_ = tx.QueryRowContext(ctx, "SELECT id FROM users WHERE name = '"+name+"'")
}

func case3(db *sql.DB, name string) {
	// ok: go.sqli.query-concat
	_, _ = db.Query("SELECT * FROM users WHERE name = ?", name)
}

func case4(db *sql.DB, id int64) {
	// ok: go.sqli.query-concat
	_, _ = db.Query(fmt.Sprintf("SELECT * FROM users WHERE id = %d", id))
}

func case5(db *sql.DB) {
	// ok: go.sqli.query-concat
	_, _ = db.Query("SELECT * FROM " + table)
}

const table = "users"

type store struct{ DB *sql.DB }

func (s *store) find(name string) {
	// ruleid: go.sqli.query-concat
	_, _ = s.DB.Query("SELECT * FROM users WHERE name = '" + name + "'")
}

func case6(db *sql.DB, name string) {
	query := "SELECT * FROM users"
	query += " WHERE name = '" + name + "'"
	// ruleid: go.sqli.query-concat
	_, _ = db.Query(query)
}

func case7(db *sql.DB, page struct{ Limit int }) {
	// ok: go.sqli.query-concat
	_, _ = db.Query(fmt.Sprintf("SELECT * FROM users LIMIT %d", page.Limit))
}

func case8(db *sql.DB, id int) {
	// ok: go.sqli.query-concat
	_, _ = db.Query("SELECT * FROM users WHERE id = " + strconv.Itoa(id))
}
