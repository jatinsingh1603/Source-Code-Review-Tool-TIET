package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
)

type server struct {
	db     *sql.DB
	client *http.Client
}

type order struct {
	Customer string `json:"customer"`
	Amount   int    `json:"amount"`
}

func (s *server) search(w http.ResponseWriter, r *http.Request) {
	name := r.URL.Query().Get("name")
	rows, err := s.db.Query("SELECT id FROM users WHERE name = '" + name + "'") // taint: http_param.sql
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	defer rows.Close()
	s.db.Query("SELECT id FROM users WHERE name = $1", name)
	query := fmt.Sprintf("SELECT id FROM users WHERE city = '%s'", r.FormValue("city"))
	s.db.QueryRowContext(r.Context(), query) // taint: http_param.sql
	fmt.Fprintf(w, "<p>%s</p>", name) // taint: http_param.html
	fmt.Fprintf(w, "<p>%s</p>", html.EscapeString(name))
	w.Write([]byte("<b>" + name + "</b>")) // taint: http_param.html
}

func (s *server) create(w http.ResponseWriter, r *http.Request) {
	var in order
	if err := json.NewDecoder(r.Body).Decode(&in); err != nil {
		http.Error(w, "bad request", 400)
		return
	}
	s.db.Exec("INSERT INTO orders (customer) VALUES ('" + in.Customer + "')") // taint: http_body.sql
	s.db.Exec(fmt.Sprintf("INSERT INTO totals (amount) VALUES (%d)", in.Amount))
	body, _ := io.ReadAll(r.Body)
	var other order
	json.Unmarshal(body, &other)
	exec.Command("sh", "-c", "notify "+other.Customer).Run() // taint: http_body.shell
	exec.Command("notify", other.Customer).Run()
}

func files(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("name")
	os.ReadFile(filepath.Join("/srv/files", name)) // taint: http_param.path
	os.ReadFile(filepath.Join("/srv/files", filepath.Base(name)))
	http.ServeFile(w, r, "/srv/files/"+strings.TrimSpace(name)) // taint: http_param.path
	page, err := strconv.Atoi(r.FormValue("page"))
	if err != nil {
		return
	}
	os.Open(fmt.Sprintf("/srv/files/%d", page))
}

func (s *server) proxy(w http.ResponseWriter, r *http.Request) {
	target := r.Header.Get("X-Target")
	http.Get(target)     // taint: http_header.http
	s.client.Get(target) // taint: http_header.http
	req, err := http.NewRequestWithContext(context.Background(), "GET", target, nil) // taint: http_header.http
	if err == nil {
		s.client.Do(req)
	}
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound) // taint: http_param.redirect
}

func main() {
	db, err := sql.Open("postgres", os.Getenv("DATABASE_URL"))
	if err != nil {
		panic(err)
	}
	s := &server{db: db, client: http.DefaultClient}
	http.HandleFunc("/search", s.search)
	http.HandleFunc("/inline", func(w http.ResponseWriter, r *http.Request) {
		db.Exec("DELETE FROM users WHERE name = '" + r.FormValue("name") + "'") // taint: http_param.sql
	})
}
