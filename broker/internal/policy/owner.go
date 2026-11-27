package policy

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strconv"
	"strings"
	"time"
)

// See Contract A.2 for the host issuer's wire format. Only Load installs a key.
func (c *Config) validOwnerToken(token string, id json.RawMessage, method string, p Params) bool {
	exp, sig, ok := strings.Cut(token, ".")
	if !ok || len(c.tier1Key) != 32 || len(exp) > 19 || len(sig) != 2*sha256.Size {
		return false
	}
	deadline, err := strconv.ParseInt(exp, 10, 64)
	now := time.Now().Unix()
	if err != nil || deadline <= now || deadline > now+120 {
		return false
	}
	got, err := hex.DecodeString(sig)
	if err != nil {
		return false
	}
	// Every dispatch argument is a separate JSON string, including each script argument.
	scope := []string{"agent-broker/tier1/v1", exp, string(id), method, p.Actor, p.Workspace, p.Unit, p.ID, p.Preset}
	message, _ := json.Marshal(append(scope, p.Args...))
	mac := hmac.New(sha256.New, c.tier1Key)
	mac.Write(message)
	return hmac.Equal(got, mac.Sum(nil))
}
