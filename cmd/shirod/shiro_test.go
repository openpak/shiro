package main

import (
	"bufio"
	"crypto/sha1"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

// stubNXBAAS emulates nx-baas POST /internal/switch/identity for unit tests.
func stubNXBAAS(t *testing.T, expectedKey string, handler func(tok string) (int, map[string]any)) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost || r.URL.Path != "/internal/switch/identity" {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Internal-Key") != expectedKey {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		var body struct {
			IDToken string `json:"id_token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			http.Error(w, "bad json", http.StatusBadRequest)
			return
		}
		status, reply := handler(body.IDToken)
		writeJSON(w, status, reply)
	}))
}

type testWSClient struct {
	t      *testing.T
	conn   net.Conn
	rw     *bufio.ReadWriter
	masked bool
	seq    int
}

func dialTestWS(t *testing.T, baseURL, ident, secret string, masked bool) *testWSClient {
	t.Helper()
	u, err := url.Parse(baseURL)
	if err != nil {
		t.Fatalf("parse url: %v", err)
	}
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		t.Fatalf("dial %s: %v", u.Host, err)
	}
	rawKey := []byte("0123456789abcdef")
	wsKey := base64.StdEncoding.EncodeToString(rawKey)
	passSum := sha1.Sum([]byte(hex.EncodeToString(rawKey) + secret))
	xPass := hex.EncodeToString(passSum[:])

	req := fmt.Sprintf("GET / HTTP/1.1\r\nHost: %s\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\nX-Ident: %s\r\nX-Pass: %s\r\n\r\n",
		u.Host, wsKey, ident, xPass)
	if _, err := io.WriteString(conn, req); err != nil {
		conn.Close()
		t.Fatalf("write handshake: %v", err)
	}
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	statusLine, err := rw.ReadString('\n')
	if err != nil {
		conn.Close()
		t.Fatalf("read status: %v", err)
	}
	if !strings.Contains(statusLine, "101") {
		conn.Close()
		t.Fatalf("expected 101 Switching Protocols, got %q", statusLine)
	}
	headers := map[string]string{}
	for {
		line, err := rw.ReadString('\n')
		if err != nil {
			conn.Close()
			t.Fatalf("read header: %v", err)
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			break
		}
		if k, v, ok := strings.Cut(line, ":"); ok {
			headers[strings.ToLower(strings.TrimSpace(k))] = strings.TrimSpace(v)
		}
	}
	wantAccept := computeWebSocketAccept(wsKey)
	if got := headers["sec-websocket-accept"]; got != wantAccept {
		conn.Close()
		t.Fatalf("Sec-WebSocket-Accept mismatch: got %q want %q", got, wantAccept)
	}
	return &testWSClient{t: t, conn: conn, rw: rw, masked: masked}
}

func (c *testWSClient) close() {
	_ = c.conn.Close()
}

func (c *testWSClient) writeFrame(opcode byte, payload []byte) {
	c.t.Helper()
	var hdr [14]byte
	hdr[0] = 0x80 | (opcode & 0x0f)
	n := len(payload)
	var hlen int
	switch {
	case n <= 125:
		hdr[1] = byte(n)
		hlen = 2
	case n < 65536:
		hdr[1] = 126
		binary.BigEndian.PutUint16(hdr[2:4], uint16(n))
		hlen = 4
	default:
		hdr[1] = 127
		binary.BigEndian.PutUint64(hdr[2:10], uint64(n))
		hlen = 10
	}
	body := append([]byte(nil), payload...)
	if c.masked {
		hdr[1] |= 0x80
		mask := [4]byte{0x12, 0x34, 0x56, 0x78}
		copy(hdr[hlen:hlen+4], mask[:])
		hlen += 4
		for i := range body {
			body[i] ^= mask[i&3]
		}
	}
	if _, err := c.rw.Write(hdr[:hlen]); err != nil {
		c.t.Fatalf("write frame hdr: %v", err)
	}
	if len(body) > 0 {
		if _, err := c.rw.Write(body); err != nil {
			c.t.Fatalf("write frame body: %v", err)
		}
	}
	if err := c.rw.Flush(); err != nil {
		c.t.Fatalf("flush frame: %v", err)
	}
}

func (c *testWSClient) readFrame() (byte, []byte) {
	c.t.Helper()
	_ = c.conn.SetReadDeadline(time.Now().Add(3 * time.Second))
	var hdr [2]byte
	if _, err := io.ReadFull(c.rw, hdr[:]); err != nil {
		c.t.Fatalf("read frame hdr: %v", err)
	}
	if (hdr[0]&0x80) == 0 || (hdr[0]&0x70) != 0 {
		c.t.Fatalf("unexpected FIN/RSV byte: 0x%02x", hdr[0])
	}
	if (hdr[1] & 0x80) != 0 {
		c.t.Fatalf("server->client frame must not be masked")
	}
	length := uint64(hdr[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err := io.ReadFull(c.rw, ext[:]); err != nil {
			c.t.Fatalf("read len16: %v", err)
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err := io.ReadFull(c.rw, ext[:]); err != nil {
			c.t.Fatalf("read len64: %v", err)
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	payload := make([]byte, length)
	if length > 0 {
		if _, err := io.ReadFull(c.rw, payload); err != nil {
			c.t.Fatalf("read payload: %v", err)
		}
	}
	return hdr[0] & 0x0f, payload
}

func (c *testWSClient) call(cmd string, args any) mpMessage {
	c.t.Helper()
	c.seq++
	id := c.seq
	raw, err := json.Marshal(map[string]any{
		"uid":  id,
		"cmd":  cmd,
		"args": args,
	})
	if err != nil {
		c.t.Fatalf("marshal cmd %s: %v", cmd, err)
	}
	c.writeFrame(wsOpText, raw)
	for {
		op, payload := c.readFrame()
		if op != wsOpText {
			c.t.Fatalf("expected text frame, got op %d", op)
		}
		var resp mpMessage
		if err := json.Unmarshal(payload, &resp); err != nil {
			c.t.Fatalf("unmarshal response: %v", err)
		}
		if resp.UID == -id {
			return resp
		}
		// Skip unrelated server pushes while waiting for RPC reply.
	}
}

func (c *testWSClient) readPush() mpMessage {
	c.t.Helper()
	op, payload := c.readFrame()
	if op != wsOpText {
		c.t.Fatalf("expected text push frame, got op %d", op)
	}
	var msg mpMessage
	if err := json.Unmarshal(payload, &msg); err != nil {
		c.t.Fatalf("unmarshal push: %v", err)
	}
	if msg.UID <= 0 {
		c.t.Fatalf("expected push with positive uid, got %+v", msg)
	}
	return msg
}

func makeSwitchLoginToken(uid, rawToken, name string) map[string]string {
	sum := sha1.Sum([]byte(uid + rawToken + "chk" + name))
	return map[string]string{
		"token": rawToken,
		"sign":  base64.StdEncoding.EncodeToString(sum[:]),
	}
}

func TestScrambleUnscrambleAndSessionRoundtrip(t *testing.T) {
	sig := "AbCdEfGhIjKlMnOpQrStUvWxYz0"
	for _, tok := range []uint16{0, 1, 0x0042, 0x1234, 0x7fff, 0xabcd, 0xffff} {
		scr := scrambleToken(tok, sig)
		got := unscrambleToken(scr, sig)
		if got != tok {
			t.Fatalf("roundtrip failed for 0x%04x: scrambled=0x%04x unscrambled=0x%04x", tok, scr, got)
		}
	}
	now := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	tok := currentToken(now, 0)
	sid := makeSession(tok, "test-secret-northgard", "n1122334455667788", "Viking")
	if !strings.HasPrefix(sid, "X") {
		t.Fatalf("session must start with 'X', got %q", sid)
	}
	parsedTok, _, ok := parseSessionToken(sid)
	if !ok || parsedTok != tok {
		t.Fatalf("parseSessionToken(%q) = (%d, %v), want (%d, true)", sid, parsedTok, ok, tok)
	}
}

func TestHandshakeAuthAndPingPong(t *testing.T) {
	s := newServer(identityClient{})
	s.handshakeSecret = "test-handshake-secret"
	ts := httptest.NewServer(http.HandlerFunc(s.route))
	defer ts.Close()

	// Wrong X-Pass must be rejected with 401.
	u, _ := url.Parse(ts.URL)
	conn, err := net.DialTimeout("tcp", u.Host, 3*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	wsKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef"))
	_, _ = io.WriteString(conn, "GET / HTTP/1.1\r\nHost: "+u.Host+"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: "+wsKey+"\r\nX-Ident: northgard\r\nX-Pass: deadbeef\r\n\r\n")
	line, _ := bufio.NewReader(conn).ReadString('\n')
	conn.Close()
	if !strings.Contains(line, "401") {
		t.Fatalf("expected 401 for bad X-Pass, got %q", line)
	}

	// Valid X-Pass with unmasked client frames (Northgard Switch behavior) + Ping/Pong.
	ws := dialTestWS(t, ts.URL, "northgard", "test-handshake-secret", false)
	defer ws.close()
	ws.writeFrame(wsOpPing, []byte("hb"))
	op, payload := ws.readFrame()
	if op != wsOpPong || string(payload) != "hb" {
		t.Fatalf("expected pong 'hb', got op=%d payload=%q", op, payload)
	}

	// Also verify standard masked client frames work identically.
	wsMasked := dialTestWS(t, ts.URL, "northgard", "test-handshake-secret", true)
	defer wsMasked.close()
	resp := wsMasked.call("ping", "hello")
	if resp.Cmd != "" || string(resp.Args) != `"hello"` {
		t.Fatalf("unexpected ping reply: %+v", resp)
	}
}

func TestLoginSessionTimeAndPublicIP(t *testing.T) {
	baas := stubNXBAAS(t, "internal-k", func(tok string) (int, map[string]any) {
		switch tok {
		case "valid-nsa-jwt":
			return http.StatusOK, map[string]any{
				"pid":          uint64(1800000042),
				"baas_user_id": "0011223344556677",
				"nickname":     "Skald",
			}
		case "banned-nsa-jwt":
			return http.StatusForbidden, map[string]any{"error": "banned"}
		default:
			return http.StatusUnauthorized, map[string]any{"error": "invalid"}
		}
	})
	defer baas.Close()

	fixedNow := time.Date(2026, 12, 23, 12, 0, 0, 0, time.UTC)
	s := newServer(identityClient{
		nxInternalURL: baas.URL,
		nxInternalKey: "internal-k",
		httpClient:    baas.Client(),
	})
	s.clock = func() time.Time { return fixedNow }
	ts := httptest.NewServer(http.HandlerFunc(s.route))
	defer ts.Close()

	ws := dialTestWS(t, ts.URL, "northgard", "", false)
	defer ws.close()

	// Unauthenticated lobby call must return NOTAUTH.
	unauth := ws.call("lobby/list", map[string]any{})
	if unauth.Cmd != "err" || string(unauth.Args) != `"NOTAUTH"` {
		t.Fatalf("expected NOTAUTH error, got %+v", unauth)
	}

	// Bad Switch signature rejected.
	badSig := ws.call("user/login", map[string]any{
		"uid":     "n0011223344556677",
		"name":    "Skald",
		"version": 2,
		"token":   map[string]string{"token": "valid-nsa-jwt", "sign": "wrong"},
	})
	if badSig.Cmd != "err" {
		t.Fatalf("expected error for bad sign, got %+v", badSig)
	}

	// Banned account rejected.
	banned := ws.call("user/login", map[string]any{
		"uid":     "n0011223344556677",
		"name":    "Skald",
		"version": 2,
		"token":   makeSwitchLoginToken("n0011223344556677", "banned-nsa-jwt", "Skald"),
	})
	if banned.Cmd != "err" {
		t.Fatalf("expected error for banned account, got %+v", banned)
	}

	// Valid login succeeds and mints a valid 'X' session ID.
	okResp := ws.call("user/login", map[string]any{
		"uid":     "n0011223344556677",
		"name":    "Skald",
		"version": 2,
		"token":   makeSwitchLoginToken("n0011223344556677", "valid-nsa-jwt", "Skald"),
	})
	if okResp.Cmd != "" {
		t.Fatalf("login failed: %+v", okResp)
	}
	var loginOut struct {
		SID     string `json:"sid"`
		Version int    `json:"version"`
		Time    int64  `json:"time"`
	}
	if err := json.Unmarshal(okResp.Args, &loginOut); err != nil {
		t.Fatalf("decode login reply: %v", err)
	}
	if !strings.HasPrefix(loginOut.SID, "X") || loginOut.Version != 2 || loginOut.Time != fixedNow.Unix() {
		t.Fatalf("unexpected login reply: %+v", loginOut)
	}

	// user/time and user/publicIP.
	timeResp := ws.call("user/time", map[string]any{})
	var gotTime float64
	if err := json.Unmarshal(timeResp.Args, &gotTime); err != nil || int64(gotTime) != fixedNow.Unix() {
		t.Fatalf("unexpected user/time reply: %+v", timeResp)
	}
	ipResp := ws.call("user/publicIP", map[string]any{})
	var gotIP string
	if err := json.Unmarshal(ipResp.Args, &gotIP); err != nil || net.ParseIP(gotIP) == nil {
		t.Fatalf("unexpected user/publicIP reply: %+v", ipResp)
	}

	// Reconnect and resume via user/session using the minted SID.
	ws2 := dialTestWS(t, ts.URL, "northgard", "", false)
	defer ws2.close()
	sessResp := ws2.call("user/session", map[string]any{
		"uid":     "n0011223344556677",
		"sid":     loginOut.SID,
		"name":    "Skald",
		"version": 2,
	})
	var sessOut struct {
		Version int     `json:"version"`
		Accept  bool    `json:"accept"`
		Time    float64 `json:"time"`
	}
	if err := json.Unmarshal(sessResp.Args, &sessOut); err != nil {
		t.Fatalf("decode session reply: %v", err)
	}
	if !sessOut.Accept || sessOut.Version != 2 {
		t.Fatalf("expected session accepted, got %+v", sessOut)
	}

	// Unknown SID returns accept: false so client falls back to user/login.
	badSess := ws2.call("user/session", map[string]any{
		"uid":     "n0011223344556677",
		"sid":     "X0000invalid",
		"name":    "Skald",
		"version": 2,
	})
	var badSessOut struct {
		Accept bool `json:"accept"`
	}
	if err := json.Unmarshal(badSess.Args, &badSessOut); err != nil || badSessOut.Accept {
		t.Fatalf("expected accept=false for bad sid, got %+v", badSess)
	}
}

func TestLoginFailsClosedWhenIdentityUnconfigured(t *testing.T) {
	s := newServer(identityClient{}) // empty nxInternalKey
	ts := httptest.NewServer(http.HandlerFunc(s.route))
	defer ts.Close()

	ws := dialTestWS(t, ts.URL, "northgard", "", false)
	defer ws.close()

	resp := ws.call("user/login", map[string]any{
		"uid":     "n1",
		"name":    "P1",
		"version": 2,
		"token":   makeSwitchLoginToken("n1", "any-token", "P1"),
	})
	if resp.Cmd != "err" {
		t.Fatalf("expected fail-closed error when NX_INTERNAL_KEY unset, got %+v", resp)
	}
}

func TestMultiClientLobbyLifecycleAndDisconnectCleanup(t *testing.T) {
	baas := stubNXBAAS(t, "k", func(tok string) (int, map[string]any) {
		return http.StatusOK, map[string]any{
			"pid":          uint64(1),
			"baas_user_id": tok,
			"nickname":     "Player-" + tok,
		}
	})
	defer baas.Close()

	s := newServer(identityClient{
		nxInternalURL: baas.URL,
		nxInternalKey: "k",
		httpClient:    baas.Client(),
	})
	ts := httptest.NewServer(http.HandlerFunc(s.route))
	defer ts.Close()

	login := func(uid, name string) *testWSClient {
		c := dialTestWS(t, ts.URL, "northgard", "", false)
		resp := c.call("user/login", map[string]any{
			"uid":     uid,
			"name":    name,
			"version": 2,
			"token":   makeSwitchLoginToken(uid, uid, name),
		})
		if resp.Cmd != "" {
			t.Fatalf("login %s failed: %+v", uid, resp)
		}
		return c
	}

	host := login("n100", "HostViking")
	defer host.close()
	guest := login("n200", "GuestViking")
	defer guest.close()

	// Create lobby (ID must start with 'L' for UserID.PF_CHARS validation).
	createResp := host.call("lobby/create", map[string]any{
		"props": map[string]any{
			"data":       map[string]any{"version": `"1.2.0"`, "mode": `"ffa"`},
			"isPrivate":  false,
			"maxPlayers": 4,
			"myData":     `{"clan":"wolf"}`,
		},
	})
	if createResp.Cmd != "" {
		t.Fatalf("lobby/create failed: %+v", createResp)
	}
	var lobbyID string
	if err := json.Unmarshal(createResp.Args, &lobbyID); err != nil || !strings.HasPrefix(lobbyID, "L") {
		t.Fatalf("expected L-prefixed lobby ID, got %q (%v)", lobbyID, err)
	}

	// List lobbies with matching and non-matching filters.
	listResp := guest.call("lobby/list", map[string]any{
		"filters":  map[string]any{"version": `"1.2.0"`},
		"distance": 3,
	})
	var listed []lobbyView
	if err := json.Unmarshal(listResp.Args, &listed); err != nil || len(listed) != 1 || listed[0].ID != lobbyID {
		t.Fatalf("expected 1 matching lobby, got %+v (%v)", listed, err)
	}
	missResp := guest.call("lobby/list", map[string]any{
		"filters": map[string]any{"version": `"9.9.9"`},
	})
	var missed []lobbyView
	if err := json.Unmarshal(missResp.Args, &missed); err != nil || len(missed) != 0 {
		t.Fatalf("expected 0 lobbies for mismatched filter, got %+v", missed)
	}

	// Short code generation & resolution.
	scResp := host.call("lobby/makeShortCode", map[string]any{"id": lobbyID})
	var scOut struct {
		ShortCode string `json:"shortCode"`
	}
	if err := json.Unmarshal(scResp.Args, &scOut); err != nil || scOut.ShortCode == "" {
		t.Fatalf("makeShortCode failed: %+v", scResp)
	}
	resResp := guest.call("lobby/resolveShortCode", map[string]any{
		"shortCode": strings.ToLower(scOut.ShortCode),
		"filters":   map[string]any{"version": `"1.2.0"`},
	})
	var resolved lobbyView
	if err := json.Unmarshal(resResp.Args, &resolved); err != nil || resolved.ID != lobbyID {
		t.Fatalf("resolveShortCode failed: %+v", resResp)
	}

	// Guest joins; host receives lobby/join push.
	joinResp := guest.call("lobby/join", map[string]any{
		"id":   lobbyID,
		"data": `{"clan":"stag"}`,
	})
	var joined lobbyView
	if err := json.Unmarshal(joinResp.Args, &joined); err != nil || len(joined.Users) != 2 {
		t.Fatalf("lobby/join failed: %+v", joinResp)
	}
	joinPush := host.readPush()
	if joinPush.Cmd != "lobby/join" {
		t.Fatalf("expected lobby/join push on host, got %+v", joinPush)
	}

	// Non-owner setData must fail.
	denyData := guest.call("lobby/setData", map[string]any{
		"id":   lobbyID,
		"data": map[string]any{"started": "true"},
	})
	if denyData.Cmd != "err" {
		t.Fatalf("expected non-owner lobby/setData error, got %+v", denyData)
	}

	// Owner setData succeeds and notifies guest.
	setDataResp := host.call("lobby/setData", map[string]any{
		"id":   lobbyID,
		"data": map[string]any{"version": `"1.2.0"`, "started": "true"},
	})
	if setDataResp.Cmd != "" {
		t.Fatalf("owner lobby/setData failed: %+v", setDataResp)
	}
	if p := guest.readPush(); p.Cmd != "lobby/setData" {
		t.Fatalf("expected lobby/setData push, got %+v", p)
	}
	_ = host.readPush() // host also gets broadcast

	// setUserData and chat broadcast.
	if r := guest.call("lobby/setUserData", map[string]any{"id": lobbyID, "data": `{"ready":true}`}); r.Cmd != "" {
		t.Fatalf("lobby/setUserData failed: %+v", r)
	}
	if p := host.readPush(); p.Cmd != "lobby/setUserData" {
		t.Fatalf("expected lobby/setUserData push, got %+v", p)
	}
	_ = guest.readPush()

	if r := host.call("lobby/chat", map[string]any{"id": lobbyID, "msg": `"glhf"`}); r.Cmd != "" {
		t.Fatalf("lobby/chat failed: %+v", r)
	}
	if p := guest.readPush(); p.Cmd != "lobby/chat" {
		t.Fatalf("expected lobby/chat push, got %+v", p)
	}
	_ = host.readPush()

	// Host disconnects -> guest receives lobby/leave and lobby/transfer!
	host.close()
	p1 := guest.readPush()
	p2 := guest.readPush()
	cmds := map[string]bool{p1.Cmd: true, p2.Cmd: true}
	if !cmds["lobby/leave"] || !cmds["lobby/transfer"] {
		t.Fatalf("expected lobby/leave and lobby/transfer on owner disconnect, got %q and %q", p1.Cmd, p2.Cmd)
	}

	// Guest leaves -> lobby deleted.
	if r := guest.call("lobby/leave", map[string]any{"id": lobbyID}); r.Cmd != "" {
		t.Fatalf("lobby/leave failed: %+v", r)
	}
	infoResp := guest.call("lobby/infoInvite", map[string]any{"invite": lobbyID})
	if string(infoResp.Args) != "null" {
		t.Fatalf("expected empty lobby to be deleted (null), got %+v", infoResp)
	}
}

func TestRankingAndGameServerCommands(t *testing.T) {
	baas := stubNXBAAS(t, "k", func(tok string) (int, map[string]any) {
		return http.StatusOK, map[string]any{"pid": uint64(7), "baas_user_id": tok, "nickname": "Jarl"}
	})
	defer baas.Close()

	s := newServer(identityClient{
		nxInternalURL: baas.URL,
		nxInternalKey: "k",
		httpClient:    baas.Client(),
	})
	ts := httptest.NewServer(http.HandlerFunc(s.route))
	defer ts.Close()

	ws := dialTestWS(t, ts.URL, "northgard", "", false)
	defer ws.close()
	if r := ws.call("user/login", map[string]any{
		"uid":     "n77",
		"name":    "Jarl",
		"version": 2,
		"token":   makeSwitchLoginToken("n77", "tok77", "Jarl"),
	}); r.Cmd != "" {
		t.Fatalf("login failed: %+v", r)
	}

	// Unranked user returns null.
	if r := ws.call("ranking/getUser", map[string]any{"game": "northgard", "rank": "gp", "uid": "n77", "v2": true}); string(r.Args) != "null" {
		t.Fatalf("expected null for unranked user, got %+v", r)
	}
	// Update two players and verify ordering & position.
	if r := ws.call("ranking/updateUser", map[string]any{"game": "northgard", "rank": "gp", "uid": "n77", "score": 320, "props": map[string]any{"wins": 3}}); r.Cmd != "" {
		t.Fatalf("ranking/updateUser failed: %+v", r)
	}
	if r := ws.call("ranking/updateUser", map[string]any{"game": "northgard", "rank": "gp", "uid": "n88", "score": 450}); r.Cmd != "" {
		t.Fatalf("ranking/updateUser 2 failed: %+v", r)
	}
	gResp := ws.call("ranking/createGame", map[string]any{"game": "northgard", "rank": "gp", "props": map[string]any{}})
	var gid int64
	if err := json.Unmarshal(gResp.Args, &gid); err != nil || gid < 1 {
		t.Fatalf("ranking/createGame failed: %+v", gResp)
	}
	rankResp := ws.call("ranking/getRank", map[string]any{"game": "northgard", "rank": "gp", "start": 0, "count": 10, "v2": true})
	var board []rankingEntry
	if err := json.Unmarshal(rankResp.Args, &board); err != nil || len(board) != 2 || board[0].UID != "n88" || board[1].UID != "n77" {
		t.Fatalf("unexpected leaderboard: %+v", board)
	}
	posResp := ws.call("ranking/getUserPos2", map[string]any{"game": "northgard", "rank": "gp", "uid": "n77"})
	var posOut struct {
		Pos   int `json:"pos"`
		Total int `json:"total"`
	}
	if err := json.Unmarshal(posResp.Args, &posOut); err != nil || posOut.Pos != 1 || posOut.Total != 2 {
		t.Fatalf("unexpected user pos: %+v", posOut)
	}

	// gameserver/register + instance/get.
	if r := ws.call("gameserver/register", map[string]any{
		"serverID": "W-eu-01",
		"pid":      1234,
		"game":     "northgard",
		"version":  "1.2.0",
		"zone":     "eu",
		"host":     "gs1.openpak.org",
		"port":     60450,
		"ssl":      true,
		"inGame":   false,
	}); r.Cmd != "" {
		t.Fatalf("gameserver/register failed: %+v", r)
	}
	instResp := ws.call("instance/get", map[string]any{
		"game":          "northgard",
		"version":       "1.2.0",
		"zone":          "eu",
		"clientVersion": 1,
	})
	var inst gameServerRecord
	if err := json.Unmarshal(instResp.Args, &inst); err != nil || inst.ServerID != "W-eu-01" || inst.Port != 60450 {
		t.Fatalf("instance/get failed: %+v", instResp)
	}

	// Inventory + code/redeem return clean structured responses.
	if r := ws.call("inventory/get", map[string]any{"timestamp": 0, "checksum": ""}); r.Cmd != "" {
		t.Fatalf("inventory/get failed: %+v", r)
	}
	if r := ws.call("inventory/query", map[string]any{"queries": []any{}}); r.Cmd != "" {
		t.Fatalf("inventory/query failed: %+v", r)
	}
	if r := ws.call("code/redeem", map[string]any{"code": "TEST"}); r.Cmd != "" {
		t.Fatalf("code/redeem failed: %+v", r)
	}
}

func TestRedactionNeverLeaksSecrets(t *testing.T) {
	u, _ := url.Parse("/api?token=secret-jwt&sid=X1234abc&sign=mysig&mode=ffa")
	logged := logURL(u)
	for _, secret := range []string{"secret-jwt", "X1234abc", "mysig"} {
		if strings.Contains(logged, secret) {
			t.Fatalf("logURL leaked secret %q in %q", secret, logged)
		}
	}
	if !strings.Contains(logged, "mode=ffa") {
		t.Fatalf("logURL should preserve non-secret params: %q", logged)
	}

	bodySummary := redactBody([]byte(`{"uid":"n1","token":{"token":"secret-jwt","sign":"mysig"}}`))
	if strings.Contains(bodySummary, "secret-jwt") || strings.Contains(bodySummary, "mysig") {
		t.Fatalf("redactBody leaked credentials: %q", bodySummary)
	}

	argSummary := redactCommandArgs(json.RawMessage(`{"uid":"n1","token":"secret-jwt","sid":"X1234"}`))
	if strings.Contains(argSummary, "secret-jwt") || strings.Contains(argSummary, "X1234") || strings.Contains(argSummary, "n1") {
		t.Fatalf("redactCommandArgs leaked values: %q", argSummary)
	}
	if argSummary != "keys=[sid,token,uid]" {
		t.Fatalf("unexpected redactCommandArgs output: %q", argSummary)
	}
}
