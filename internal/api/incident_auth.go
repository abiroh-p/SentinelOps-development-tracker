package api

import (
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"strings"
)

type tokenAuth struct {
	digest [32]byte
}

func newTokenAuth(token string) (*tokenAuth, error) {
	decoded, err := hex.DecodeString(token)

	if err != nil || len(decoded) != 32 {
		return nil, fmt.Errorf(
			"admin token must contain 32 random bytes encoded as hexadecimal",
		)
	}

	return &tokenAuth{
		digest: sha256.Sum256([]byte(token)),
	}, nil
}

func (a *tokenAuth) Protect(
	next http.Handler,
) http.Handler {

	return http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {

			w.Header().Set("Cache-Control", "no-store")

			headers := r.Header.Values("Authorization")

			if len(headers) != 1 {
				unauthorized(w)
				return
			}

			parts := strings.Fields(headers[0])

			if len(parts) != 2 ||
				!strings.EqualFold(parts[0], "Bearer") {

				unauthorized(w)
				return
			}

			provided := sha256.Sum256([]byte(parts[1]))

			if subtle.ConstantTimeCompare(
				a.digest[:],
				provided[:],
			) != 1 {

				unauthorized(w)
				return
			}

			next.ServeHTTP(w, r)
		},
	)
}

func unauthorized(w http.ResponseWriter) {
	w.Header().Set(
		"WWW-Authenticate",
		`Bearer realm="sentinelops"`,
	)

	writeIncidentJSON(
		w,
		http.StatusUnauthorized,
		map[string]string{
			"error": "authentication required",
		},
	)
}
