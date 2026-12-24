package sample

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
)

func case0(data []byte) {
	// ruleid: go.crypto.weak-hash
	_ = md5.Sum(data)
}

func case1() {
	// ruleid: go.crypto.weak-hash
	_ = sha1.New()
}

func case2(data []byte) {
	// ok: go.crypto.weak-hash
	_ = sha256.Sum256(data)
}


