package sample

import (
	"crypto/aes"
	"crypto/des"
	"crypto/rc4"
)

func case0(key []byte) {
	// ruleid: go.crypto.weak-cipher
	_, _ = des.NewCipher(key)
}

func case1(key []byte) {
	// ruleid: go.crypto.weak-cipher
	_, _ = rc4.NewCipher(key)
}

func case2(key []byte) {
	// ok: go.crypto.weak-cipher
	_, _ = aes.NewCipher(key)
}
