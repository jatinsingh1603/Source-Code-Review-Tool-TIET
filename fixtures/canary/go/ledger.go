// Ledger service for {{term:domain:1}}; contact {{pii:email}}.
package ledger

import (
	"fmt"
	"log"
	"net/http"
	"os/exec"
)

const accessKey = "{{secret:aws_access_key}}"
const secretKey = "{{split:secret:aws_secret_key}}"

var dsn = fmt.Sprintf("dsn=%s", "{{secret:connection_string}}")

const encoded = "{{b64:secret:github_token}}"
const hexKey = "{{hex:secret:gcp_api_key}}"

/* mirror {{secret:basic_auth_url}} */
var ownerPan = "{{pii:pan_number}}"

// Settle pays {{pii:upi_id}} (card {{pii:credit_card}}), {{term:domain:0}} only.
func Settle(w http.ResponseWriter, r *http.Request) {
	account := r.URL.Query().Get("account")
	log.Printf("settle for {{pii:aadhaar_number}} with %s", accessKey)
	out, _ := exec.Command("sh", "-c", "settle --account "+account+" --key "+secretKey).Output()
	fmt.Fprint(w, string(out)+dsn+encoded+hexKey+ownerPan)
}
