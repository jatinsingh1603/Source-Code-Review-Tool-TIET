package sample

import (
	"net/http"
	"os/exec"
)

func case0(host string) {
	// ruleid: go.injection.os-command
	_ = exec.Command("sh", "-c", "ping -c 1 "+host).Run()
}

func case1(w http.ResponseWriter, r *http.Request) {
	// ruleid: go.injection.os-command
	_ = exec.Command(r.FormValue("tool")).Run()
}

func case2(script string) {
	// ruleid: go.injection.os-command
	_ = exec.Command("bash", "-c", script).Run()
}

func case3(host string) {
	// ok: go.injection.os-command
	_ = exec.Command("ping", "-c", "1", host).Run()
}

func case4() {
	// ok: go.injection.os-command
	_ = exec.Command("sh", "-c", "uptime").Run()
}
