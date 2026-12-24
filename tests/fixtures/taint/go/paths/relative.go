package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func relA(w http.ResponseWriter, r *http.Request) {
	p := filepath.Join(root, r.FormValue("p"))
	rel, err := filepath.Rel(root, p)
	if err != nil || strings.HasPrefix(rel, "..") {
		http.Error(w, "no", 400)
		return
	}
	os.Open(p)
}

func relB(w http.ResponseWriter, r *http.Request) {
	p := filepath.Clean(filepath.Join(root, r.FormValue("p")))
	rel, err := filepath.Rel(root, p)
	if err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		os.Open(p)
	}
}

func relC(w http.ResponseWriter, r *http.Request) {
	p := filepath.Join(root, r.FormValue("p"))
	if _, err := filepath.Rel(root, p); err != nil {
		return
	}
	os.Open(p) // taint: http_param.path
}
