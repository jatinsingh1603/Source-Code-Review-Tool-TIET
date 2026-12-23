package sample

import (
	"html/template"
)

func case0(body string) {
	// ruleid: go.xss.unescaped-template-type
	_ = template.HTML(body)
}

func case1(body string) {
	// ruleid: go.xss.unescaped-template-type
	_ = template.JS("show(" + body + ")")
}

func case2() {
	// ok: go.xss.unescaped-template-type
	_ = template.HTML("<br>")
}
