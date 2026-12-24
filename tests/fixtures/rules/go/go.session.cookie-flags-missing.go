package sample

import (
	"net/http"
)

func case0(w http.ResponseWriter, id string) {
	// ruleid: go.session.cookie-flags-missing
	http.SetCookie(w, &http.Cookie{Name: "session_id", Value: id, Path: "/"})
}

func case1(w http.ResponseWriter, id string) {
	// ok: go.session.cookie-flags-missing
	http.SetCookie(w, &http.Cookie{Name: "session_id", Value: id, Secure: true, HttpOnly: true})
}

func case2(w http.ResponseWriter, id string) {
	// ruleid: go.session.cookie-flags-missing
	http.SetCookie(w, &http.Cookie{Name: "session_id", Value: id, HttpOnly: true})
}

func case3(w http.ResponseWriter) {
	// ok: go.session.cookie-flags-missing
	http.SetCookie(w, &http.Cookie{Name: "theme", Value: "dark"})
}
