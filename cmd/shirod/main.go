// Command shirod serves Shiro Games' mpman master backend for Northgard on
// Nintendo Switch (0100A9E00D97A000, update v1.2.0).
//
// Northgard on Switch is compiled via HashLink/C directly into main.nso and
// connects over TLS to master.shirogames.com:60442 (configured in RomFS
// /server.json) using mpman.net.WSConnection (HTTP/1.1 WebSocket upgrade with
// X-Ident / X-Pass headers and JSON RPC envelopes). Switch authentication
// acquires the NSA ID token via nn::account and submits {token, sign} in
// user/login, which shirod verifies through nx-baas /internal/switch/identity.
//
// Plain HTTP/WS inside the pod network; Traefik terminates the guest's TLS for
// master.shirogames.com:60442 and forwards to shirod:22670.
package main

import (
	"flag"
	"io"
	"log"
	"net/http"
	"os"
	"strings"
	"time"
)

var (
	addr       = flag.String("addr", ":22670", "HTTP/WS listen address (Traefik terminates TLS in front)")
	healthAddr = flag.String("health-addr", ":22671", "health listen address")
)

func main() {
	listeners := newHTTPGroup()
	defer listeners.stop()
	flag.Parse()
	s := newServer(newIdentityClient())

	mux := http.NewServeMux()
	mux.HandleFunc("/", s.route)
	{
		h := http.NewServeMux()
		h.HandleFunc("/health", func(w http.ResponseWriter, _ *http.Request) {
			writeJSON(w, http.StatusOK, map[string]any{"status": "ok"})
		})
		log.Printf("[shiro] health on %s", *healthAddr)
		listeners.listen(&http.Server{Addr: *healthAddr, Handler: h})
	}

	log.Printf("[shiro] serving Shiro mpman backend on %s", *addr)
	listeners.listen(&http.Server{Addr: *addr, Handler: mux})
	listeners.wait()
}

type server struct {
	ids             identityClient
	handshakeSecret string
	sessions        *sessionStore
	lobbies         *lobbyStore
	ranking         *rankingStore
	gameServers     *gameServerStore
	clock           func() time.Time
}

func newServer(ids identityClient) *server {
	return &server{
		ids:             ids,
		handshakeSecret: os.Getenv("SHIRO_HANDSHAKE_SECRET"),
		sessions:        newSessionStore(os.Getenv("SHIRO_SESSION_SECRET")),
		lobbies:         newLobbyStore(),
		ranking:         newRankingStore(),
		gameServers:     newGameServerStore(),
		clock:           time.Now,
	}
}

func (s *server) now() time.Time {
	if s.clock != nil {
		return s.clock()
	}
	return time.Now()
}

// route upgrades mpman WebSocket connections on GET / and logs any other
// unexpected plain-HTTP requests redacted.
func (s *server) route(w http.ResponseWriter, r *http.Request) {
	if isWebSocketUpgrade(r) {
		ws, err := upgradeWebSocket(w, r, s.handshakeSecret)
		if err != nil {
			log.Printf("[shiro] ws upgrade failed: %v", err)
			return
		}
		s.serveMPClient(r.Context(), ws)
		return
	}

	host := r.Host
	if i := strings.IndexByte(host, ':'); i >= 0 {
		host = host[:i]
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	log.Printf("[shiro] !! unhandled %s %s%s body=%s", r.Method, host, logURL(r.URL), redactBody(body))
	writeJSON(w, http.StatusNotFound, map[string]any{"error": "not found"})
}
