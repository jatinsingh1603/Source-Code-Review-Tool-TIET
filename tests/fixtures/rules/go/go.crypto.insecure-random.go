package sample

import (
	"math/rand"
)

func case0() {
	// ruleid: go.crypto.insecure-random
	_ = rand.Intn(1000000)
}

func case1() {
	// ruleid: go.crypto.insecure-random
	_ = rand.Int63()
}

func case2(buffer []byte) {
	// ok: go.crypto.insecure-random
	_, _ = rand.Read(buffer)
}
