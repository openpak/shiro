package main

import (
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"strings"
)

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// logURL renders a request URL for the log: the path scrubbed and cut, the
// query parameters with secret values hidden.
func logURL(u *url.URL) string {
	if u == nil {
		return "-"
	}
	if u.RawQuery == "" {
		return logPath(u.Path)
	}
	vals, _ := url.ParseQuery(u.RawQuery)
	return logPath(u.Path) + "?" + redactQuery(vals)
}

// clientIP extracts the caller's IP address for user/publicIP, preferring
// reverse-proxy headers (Traefik) before falling back to RemoteAddr.
func clientIP(r *http.Request) string {
	if xff := r.Header.Get("X-Forwarded-For"); xff != "" {
		first := strings.TrimSpace(strings.Split(xff, ",")[0])
		if ip := parseHostIP(first); ip != "" {
			return ip
		}
	}
	if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" {
		if ip := parseHostIP(xri); ip != "" {
			return ip
		}
	}
	if ip := parseHostIP(r.RemoteAddr); ip != "" {
		return ip
	}
	return "127.0.0.1"
}

func parseHostIP(addr string) string {
	if host, _, err := net.SplitHostPort(addr); err == nil {
		addr = host
	}
	addr = strings.Trim(addr, "[]")
	if ip := net.ParseIP(addr); ip != nil {
		return ip.String()
	}
	return ""
}
