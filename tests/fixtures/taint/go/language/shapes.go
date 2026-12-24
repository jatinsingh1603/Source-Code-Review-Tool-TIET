package shapes

import (
	"database/sql"
	"errors"
	"net/http"
	"slices"
	"strings"
)

var db *sql.DB

var columns = []string{"name", "created"}

type job struct {
	query string
	size  int64
}

func (j job) run() {
	db.Exec(j.query) // taint: http_param.sql
}

func parts(r *http.Request) (string, error) {
	value := r.FormValue("q")
	if value == "" {
		return "", errors.New("empty")
	}
	return "SELECT " + value, nil
}

func literal(r *http.Request) {
	j := job{query: r.FormValue("q"), size: 1}
	j.run()
	safe := &job{query: "SELECT 1"}
	db.Exec(safe.query)
}

func results(r *http.Request) {
	q, err := parts(r)
	if err != nil {
		return
	}
	db.Exec(q) // taint: http_param.sql
}

func loops(r *http.Request) {
	var b strings.Builder
	for i, v := range r.Form["v"] {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(v)
	}
	db.Exec("SELECT * FROM t WHERE id IN (" + b.String() + ")") // taint: http_param.sql
	var all []string
	for n := 0; n < 3; n++ {
		all = append(all, r.FormValue("w"))
	}
	db.Exec("SELECT " + strings.Join(all, ",")) // taint: http_param.sql
}

func choice(r *http.Request, kind any) {
	sort := r.FormValue("sort")
	if !slices.Contains(columns, sort) {
		return
	}
	switch v := kind.(type) {
	case string:
		db.Exec("SELECT '" + v + "'")
	default:
		sort = r.FormValue("other")
	}
	ch := make(chan string, 1)
	ch <- r.FormValue("x")
	select {
	case got := <-ch:
		db.Exec("SELECT " + got) // taint: http_param.sql
	default:
	}
	db.Exec("SELECT * FROM t ORDER BY " + sort) // taint: http_param.sql
}
