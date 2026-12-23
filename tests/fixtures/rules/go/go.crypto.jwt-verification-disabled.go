package sample

import (
	"github.com/golang-jwt/jwt/v5"
)

func case0(parser *jwt.Parser, token string) {
	// ruleid: go.crypto.jwt-verification-disabled
	_, _, _ = parser.ParseUnverified(token, jwt.MapClaims{})
}

func case1() {
	// ruleid: go.crypto.jwt-verification-disabled
	key := jwt.UnsafeAllowNoneSignatureType
}

func case2(parser *jwt.Parser, token string, key jwt.Keyfunc) {
	// ok: go.crypto.jwt-verification-disabled
	_, _ = parser.Parse(token, key)
}
