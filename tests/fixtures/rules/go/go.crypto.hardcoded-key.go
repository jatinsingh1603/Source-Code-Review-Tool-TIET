package sample

import (
	"crypto/aes"
	"github.com/golang-jwt/jwt/v5"
)

func case0() {
	// ruleid: go.crypto.hardcoded-key
	_, _ = aes.NewCipher([]byte("sample-key-text!"))
}

func case1(token *jwt.Token) {
	// ruleid: go.crypto.hardcoded-key
	_, _ = token.SignedString([]byte("sample-key-text!"))
}

func case2(key []byte) {
	// ok: go.crypto.hardcoded-key
	_, _ = aes.NewCipher(key)
}
