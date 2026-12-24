package main

import (
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

const root = "/data"

func a(w http.ResponseWriter, r *http.Request) {
	p := filepath.Join(root, r.FormValue("p"))
	if !strings.HasPrefix(p, root+"/") {
		http.Error(w, "no", 400)
		return
	}
	os.Open(p)
}

func b(w http.ResponseWriter, r *http.Request) {
	p, err := filepath.Abs(filepath.Join(root, r.FormValue("p")))
	if err != nil || !strings.HasPrefix(p, filepath.Clean(root)+string(os.PathSeparator)) {
		return
	}
	os.Open(p)
}

func c(w http.ResponseWriter, r *http.Request) {
	p := r.FormValue("p")
	if !strings.HasPrefix(p, "/data/") {
		return
	}
	os.Open(p) // taint: http_param.path
}

func d(w http.ResponseWriter, r *http.Request) {
	p := r.FormValue("p")
	if !filepath.IsLocal(p) {
		return
	}
	os.Open(filepath.Join(root, p))
}

func e(w http.ResponseWriter, r *http.Request) {
	p := filepath.Join(root, r.FormValue("p"))
	if !strings.HasPrefix(p, root) {
		return
	}
	os.Open(p) // taint: http_param.path
}
