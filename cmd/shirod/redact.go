package main

import (
	"encoding/json"
	"net/url"
	"strings"
)

// logPath cuts a path to a sane length for the log.
func logPath(p string) string {
	if len(p) > 256 {
		return p[:256] + "…"
	}
	return p
}

// redactQuery renders query values with anything token-shaped hidden.
func redactQuery(vals url.Values) string {
	var b strings.Builder
	first := true
	for k, vs := range vals {
		for _, v := range vs {
			if !first {
				b.WriteByte('&')
			}
			first = false
			b.WriteString(k)
			b.WriteByte('=')
			if looksSecret(k, v) {
				b.WriteString("<redacted>")
			} else {
				b.WriteString(v)
			}
		}
	}
	return b.String()
}

// redactBody hides bodies that carry tokens or credentials and bounds length.
func redactBody(body []byte) string {
	s := string(body)
	if len(s) > 512 {
		s = s[:512] + "…"
	}
	lower := strings.ToLower(s)
	for _, kw := range []string{"token", "ticket", "auth", "password", "secret", "sign", "sid", "x-pass"} {
		if strings.Contains(lower, kw) {
			return "<withheld: carries credentials>"
		}
	}
	return s
}

// redactCommandArgs returns a safe log summary of an mpman command's args:
// top-level JSON keys only, never values, so tokens, SIDs, display names,
// invite codes, and chat messages are never written to logs.
func redactCommandArgs(raw json.RawMessage) string {
	if len(raw) == 0 {
		return "{}"
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil {
		return "<non-object>"
	}
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, k)
	}
	if len(keys) == 0 {
		return "{}"
	}
	// Stable, bounded key list.
	sortStrings(keys)
	if len(keys) > 12 {
		keys = append(keys[:12], "…")
	}
	return "keys=[" + strings.Join(keys, ",") + "]"
}

func sortStrings(ss []string) {
	for i := 1; i < len(ss); i++ {
		for j := i; j > 0 && ss[j] < ss[j-1]; j-- {
			ss[j], ss[j-1] = ss[j-1], ss[j]
		}
	}
}

func looksSecret(k, v string) bool {
	kl := strings.ToLower(k)
	for _, kw := range []string{"token", "ticket", "auth", "secret", "password", "pass", "code", "sign", "sid"} {
		if strings.Contains(kl, kw) {
			return true
		}
	}
	return len(v) > 64
}
