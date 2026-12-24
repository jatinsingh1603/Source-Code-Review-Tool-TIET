package sample

import (
	"net/http"
	"os"
	"path/filepath"
)

func case0(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.path.file-access
	http.ServeFile(w, r, filepath.Join("/srv/files", r.URL.Query().Get("name")))
}

func case1(name string) {
	// ruleid: go.path.file-access
	_, _ = os.ReadFile("/srv/files/" + name)
}

func case2() {
	// ok: go.path.file-access
	_, _ = os.ReadFile("/etc/app.conf")
}

func case3(root *os.Root) {
	// ok: go.path.file-access
	_, _ = os.Open("/srv/files/index.html")
}

func case4(w http.ResponseWriter, r *http.Request) {
	// ok: go.path.file-access
	_, _ = os.Open(filepath.Join("/srv/files", filepath.Base(r.FormValue("name"))))
}
