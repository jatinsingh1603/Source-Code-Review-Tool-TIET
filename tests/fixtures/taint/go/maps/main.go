// What a loop over a map or a slice gives: any value, and the keys where the client chooses them.
package main

import (
	"database/sql"
	"net/http"
)

type store struct{ db *sql.DB }

func (s *store) list(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	literal := map[string]string{"name": name}
	for _, value := range literal {
		s.db.Exec("DELETE FROM users WHERE name = '" + value + "'") // taint: http_param.sql
	}
	for column, value := range literal {
		s.db.Exec("DELETE FROM users WHERE "+column+" = $1", value)
	}
	for i, value := range []string{"a", name} {
		s.db.Exec("DELETE FROM users WHERE name = '"+value+"'", i) // taint: http_param.sql
	}
	fixed := map[string]string{"name": "x"}
	for _, value := range fixed {
		s.db.Exec("DELETE FROM users WHERE name = '" + value + "'")
	}
}

func (s *store) filter(w http.ResponseWriter, r *http.Request) {
	r.ParseForm()
	for column := range r.Form {
		s.db.Exec("DELETE FROM users WHERE " + column + " = 1") // taint: http_param.sql
	}
	for column, values := range r.URL.Query() {
		s.db.Exec("DELETE FROM users WHERE "+column+" = $1", values[0]) // taint: http_param.sql
		s.db.Exec("DELETE FROM users WHERE name = $1", values[0])
	}
}

func main() {
	s := &store{}
	http.HandleFunc("/list", s.list)
	http.HandleFunc("/filter", s.filter)
}
