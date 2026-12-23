package sample

import (
	"net/http"
)

func case0(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.ssrf.request-derived-url
	_, _ = http.Get(r.FormValue("url"))
}

func case1(host string) {
	// ruleid: go.ssrf.request-derived-url
	_, _ = http.NewRequest("GET", "https://"+host+"/status", nil)
}

func case2() {
	// ok: go.ssrf.request-derived-url
	_, _ = http.Get("https://api.example.com/status")
}
