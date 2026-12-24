package sample

import (
	"crypto/tls"
)

func case0() {
	// ruleid: go.crypto.tls-verify-disabled
	_ = &tls.Config{InsecureSkipVerify: true}
}

func case1(config *tls.Config) {
	// ruleid: go.crypto.tls-verify-disabled
	config.InsecureSkipVerify = true
}

func case2() {
	// ok: go.crypto.tls-verify-disabled
	_ = &tls.Config{MinVersion: tls.VersionTLS12}
}

func case3() {
	// InsecureSkipVerify: true would switch the check off
	// ok: go.crypto.tls-verify-disabled
	_ = &tls.Config{MinVersion: tls.VersionTLS13}
}
