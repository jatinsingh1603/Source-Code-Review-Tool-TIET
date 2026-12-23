package sample

import (
	"net/http"
)

func case0(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.redirect.open-redirect
	http.Redirect(w, r, r.FormValue("next"), http.StatusFound)
}

func case1(w http.ResponseWriter, r *http.Request) {
	// ok: go.redirect.open-redirect
	http.Redirect(w, r, "/home", http.StatusFound)
}
