package sample

import (
	"net/http"
)

func case0(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.session.cookie-flags
	http.SetCookie(w, &http.Cookie{Name: "session", HttpOnly: false})
}

func case1(w http.ResponseWriter, r *http.Request) {
	// ok: go.session.cookie-flags
	http.SetCookie(w, &http.Cookie{Name: "session", HttpOnly: true, Secure: true})
}
