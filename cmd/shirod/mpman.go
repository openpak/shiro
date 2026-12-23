package main

import (
	"context"
	"crypto/rand"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// tokenPeriodMs matches mpman._UserID.UserID_Impl_.TOKEN_PERIOD_SEC * 1000
// (16 hours = 57,600,000 ms, verified at 0x5ee954 in shiro.elf).
const tokenPeriodMs = 57600000.0

// mpMessage is the JSON envelope exchanged over mpman.net.WSConnection.
// Requests carry uid > 0 and a non-empty cmd; responses carry uid = -request.uid
// (with cmd omitted on success and cmd = "err" on error).
type mpMessage struct {
	UID  int             `json:"uid"`
	Cmd  string          `json:"cmd,omitempty"`
	Args json.RawMessage `json:"args,omitempty"`
}

type mpResponse struct {
	UID  int    `json:"uid"`
	Cmd  string `json:"cmd,omitempty"`
	Args any    `json:"args"`
}

type mpClient struct {
	ws         *wsConn
	srv        *server
	uid        string
	name       string
	sid        string
	baasUserID string
	game       string
	authed     bool
	pushSeq    atomic.Int64
}

func (c *mpClient) sendPush(cmd string, args any) {
	seq := int(c.pushSeq.Add(1))
	raw, err := json.Marshal(mpResponse{
		UID:  seq,
		Cmd:  cmd,
		Args: args,
	})
	if err != nil {
		return
	}
	_ = c.ws.writeText(raw)
}

func (c *mpClient) sendResult(reqUID int, result any) error {
	raw, err := json.Marshal(mpResponse{
		UID:  -reqUID,
		Args: result,
	})
	if err != nil {
		return err
	}
	return c.ws.writeText(raw)
}

func (c *mpClient) sendError(reqUID int, msg string) error {
	raw, err := json.Marshal(mpResponse{
		UID:  -reqUID,
		Cmd:  "err",
		Args: msg,
	})
	if err != nil {
		return err
	}
	return c.ws.writeText(raw)
}

// sessionRecord stores an active authenticated session issued by user/login.
type sessionRecord struct {
	sid        string
	uid        string
	name       string
	baasUserID string
	game       string
	issuedAt   time.Time
}

type sessionStore struct {
	mu       sync.Mutex
	secret   string
	sessions map[string]sessionRecord
}

func newSessionStore(secret string) *sessionStore {
	if secret == "" {
		var b [32]byte
		_, _ = rand.Read(b[:])
		secret = hex.EncodeToString(b[:])
	}
	return &sessionStore{
		secret:   secret,
		sessions: make(map[string]sessionRecord),
	}
}

// currentToken computes mpman's 16-bit time-bucket token (0x5ee930).
func currentToken(now time.Time, delta int) uint16 {
	ms := float64(now.UnixMilli())
	bucket := int(math.Mod(ms/tokenPeriodMs, 65536.0))
	return uint16((bucket + delta) & 0xffff)
}

// scrambleToken implements mpman._UserID.UserID_Impl_.scrambleToken (0x5ee810).
func scrambleToken(tok uint16, sign string) uint16 {
	v1 := uint32(tok) ^ 0x1d85
	v2 := v1 ^ (v1 >> 9)
	v7 := ((v2 & 0xf) << 12) | (v2 >> 8) | ((v2 << 4) & 0xf00)
	var sum uint32
	if len(sign) > 0 {
		sum += uint32(sign[0])
	}
	if len(sign) > 1 {
		sum += uint32(sign[1]) * 63
	}
	if len(sign) > 2 {
		sum += uint32(sign[2]) * 127
	}
	if len(sign) > 3 {
		sum += uint32(sign[3]) * 255
	}
	return uint16((v7 ^ (v7 >> 8) ^ (sum & 0xffff) ^ 0xdafc) & 0xffff)
}

// unscrambleToken implements mpman._UserID.UserID_Impl_.unscrambleToken (0x5ee2a0).
func unscrambleToken(scrambled uint16, sign string) uint16 {
	var sum uint32
	if len(sign) > 0 {
		sum += uint32(sign[0])
	}
	if len(sign) > 1 {
		sum += uint32(sign[1]) * 63
	}
	if len(sign) > 2 {
		sum += uint32(sign[2]) * 127
	}
	if len(sign) > 3 {
		sum += uint32(sign[3]) * 255
	}
	v13 := uint32(scrambled) ^ (sum & 0xffff) ^ 0x1d85
	v14 := v13 ^ (v13 >> 8) ^ 0xc7be
	v15 := ((v14 & 0xff) << 8) | (v14 >> 12) | ((v14 >> 4) & 0xf0)
	return uint16((v15 ^ (v15 >> 9) ^ 0x1d85) & 0xffff)
}

// makeSession builds an mpman Session UserID ("X" + 4 lowercase hex + unpadded
// base64 SHA-1), matching UserID.makeSession (0x5ee9b0 + 0x5ee694).
func makeSession(tok uint16, key, uid, name string) string {
	sum := sha1.Sum([]byte(key + uid + strconv.Itoa(int(tok)) + name))
	sig := base64.RawStdEncoding.EncodeToString(sum[:])
	scr := scrambleToken(tok, sig)
	return fmt.Sprintf("X%04x%s", scr, sig)
}

// parseSessionToken extracts the unscrambled 16-bit period token from an 'X' SID.
func parseSessionToken(sid string) (uint16, string, bool) {
	if len(sid) < 6 || sid[0] != 'X' {
		return 0, "", false
	}
	v, err := strconv.ParseUint(sid[1:5], 16, 16)
	if err != nil {
		return 0, "", false
	}
	sig := sid[5:]
	return unscrambleToken(uint16(v), sig), sig, true
}

func (st *sessionStore) issue(now time.Time, game, uid, name, baasUserID string) string {
	st.mu.Lock()
	defer st.mu.Unlock()
	if game == "" {
		game = "northgard"
	}
	tok := currentToken(now, 0)
	sid := makeSession(tok, st.secret+game, uid, name)
	st.sessions[sid] = sessionRecord{
		sid:        sid,
		uid:        uid,
		name:       name,
		baasUserID: baasUserID,
		game:       game,
		issuedAt:   now,
	}
	return sid
}

func (st *sessionStore) validate(now time.Time, game, sid, uid, name string) (sessionRecord, bool) {
	st.mu.Lock()
	defer st.mu.Unlock()
	if game == "" {
		game = "northgard"
	}
	tok, _, ok := parseSessionToken(sid)
	if !ok {
		return sessionRecord{}, false
	}
	if rec, exists := st.sessions[sid]; exists {
		if rec.uid != uid {
			return sessionRecord{}, false
		}
		if tok == currentToken(now, 0) || tok == currentToken(now, -1) {
			return rec, true
		}
		delete(st.sessions, sid)
		return sessionRecord{}, false
	}
	// Stateless fallback for valid signed SIDs across server restarts within
	// the current or previous 16-hour token window.
	for _, delta := range []int{0, -1} {
		if tok != currentToken(now, delta) {
			continue
		}
		expected := makeSession(tok, st.secret+game, uid, name)
		if subtle.ConstantTimeCompare([]byte(sid), []byte(expected)) == 1 {
			return sessionRecord{
				sid:      sid,
				uid:      uid,
				name:     name,
				game:     game,
				issuedAt: now,
			}, true
		}
	}
	return sessionRecord{}, false
}

// verifySwitchTokenSign checks Northgard Switch's client signature:
// base64(sha1(uid + rawToken + "chk" + name)) (verified at 0x5f5f90).
func verifySwitchTokenSign(uid, rawToken, name, sign string) bool {
	if sign == "" {
		return true
	}
	sum := sha1.Sum([]byte(uid + rawToken + "chk" + name))
	wantStd := base64.StdEncoding.EncodeToString(sum[:])
	wantRaw := base64.RawStdEncoding.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(sign), []byte(wantStd)) == 1 ||
		subtle.ConstantTimeCompare([]byte(sign), []byte(wantRaw)) == 1
}

// serveMPClient runs the read/dispatch loop for a connected mpman WebSocket.
func (s *server) serveMPClient(ctx context.Context, ws *wsConn) {
	game := ws.ident
	if game == "" {
		game = "northgard"
	}
	client := &mpClient{
		ws:   ws,
		srv:  s,
		game: game,
	}
	defer func() {
		ws.close()
		if client.uid != "" {
			notifs := s.lobbies.leaveAll(client.uid)
			deliverNotifications(notifs)
		}
	}()

	for {
		op, payload, err := ws.readFrame()
		if err != nil {
			if !errors.Is(err, io.EOF) && !ws.isClosed() {
				log.Printf("[shiro] ws read ended: %v", err)
			}
			return
		}
		switch op {
		case wsOpPing:
			_ = ws.writePong(payload)
		case wsOpPong:
			// keepalive ack
		case wsOpClose:
			_ = ws.writeFrame(wsOpClose, nil)
			return
		case wsOpBinary:
			// Control-plane master connection only accepts JSON text commands.
			_ = ws.writeFrame(wsOpClose, nil)
			return
		case wsOpText:
			var msg mpMessage
			if err := json.Unmarshal(payload, &msg); err != nil {
				log.Printf("[shiro] ws invalid json frame (len=%d)", len(payload))
				continue
			}
			if msg.UID <= 0 {
				// Reply to a server-initiated push; nothing to dispatch.
				continue
			}
			s.handleMPCommand(ctx, client, msg)
		default:
			_ = ws.writeFrame(wsOpClose, nil)
			return
		}
	}
}

func deliverNotifications(notifs []lobbyNotification) {
	for _, n := range notifs {
		if n.peer != nil {
			n.peer.sendPush(n.cmd, n.args)
		}
	}
}

func (s *server) handleMPCommand(ctx context.Context, c *mpClient, msg mpMessage) {
	now := s.now()
	switch msg.Cmd {
	case "ping":
		var v any
		if len(msg.Args) > 0 {
			_ = json.Unmarshal(msg.Args, &v)
		}
		_ = c.sendResult(msg.UID, v)

	case "wait":
		_ = c.sendResult(msg.UID, true)

	case "log":
		_ = c.sendResult(msg.UID, nil)

	case "user/time":
		_ = c.sendResult(msg.UID, float64(now.UnixNano())/1e9)

	case "user/publicIP":
		_ = c.sendResult(msg.UID, c.ws.remoteIP)

	case "user/login":
		s.handleUserLogin(ctx, c, msg, now)

	case "user/session":
		s.handleUserSession(c, msg, now)

	case "lobby/create":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleLobbyCreate(c, msg)

	case "lobby/list":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleLobbyList(c, msg)

	case "lobby/join":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleLobbyJoin(c, msg)

	case "lobby/leave":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleLobbyLeave(c, msg)

	case "lobby/setData":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleLobbySetData(c, msg)

	case "lobby/setUserData":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleLobbySetUserData(c, msg)

	case "lobby/chat":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleLobbyChat(c, msg)

	case "lobby/transfer":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleLobbyTransfer(c, msg)

	case "lobby/makeShortCode":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleLobbyMakeShortCode(c, msg)

	case "lobby/resolveShortCode":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleLobbyResolveShortCode(c, msg)

	case "lobby/infoInvite":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleLobbyInfoInvite(c, msg)

	case "ranking/getUser":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleRankingGetUser(c, msg)

	case "ranking/updateUser":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleRankingUpdateUser(c, msg)

	case "ranking/createGame":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleRankingCreateGame(c, msg)

	case "ranking/getRank":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleRankingGetRank(c, msg)

	case "ranking/getUserPos2":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleRankingGetUserPos2(c, msg)

	case "gameserver/register":
		s.handleGameServerRegister(c, msg)

	case "instance/get":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		s.handleInstanceGet(c, msg)

	case "inventory/get":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		_ = c.sendResult(msg.UID, map[string]any{
			"code":        0,
			"lastVersion": 0,
			"changed":     []any{},
			"checksum":    "",
			"reset":       false,
		})

	case "inventory/query":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		_ = c.sendResult(msg.UID, map[string]any{
			"code":     0,
			"changed":  []any{},
			"checksum": "",
		})

	case "code/redeem":
		if !c.authed {
			_ = c.sendError(msg.UID, "NOTAUTH")
			return
		}
		_ = c.sendResult(msg.UID, map[string]any{
			"code":    1,
			"changed": []any{},
		})

	default:
		log.Printf("[shiro] !! unhandled mpman cmd=%q %s", msg.Cmd, redactCommandArgs(msg.Args))
		_ = c.sendError(msg.UID, "Unknown command "+msg.Cmd)
	}
}

func (s *server) handleUserLogin(ctx context.Context, c *mpClient, msg mpMessage, now time.Time) {
	var req struct {
		UID     string          `json:"uid"`
		Name    string          `json:"name"`
		Version int             `json:"version"`
		Token   json.RawMessage `json:"token"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid login args")
		return
	}
	if strings.TrimSpace(req.UID) == "" {
		_ = c.sendError(msg.UID, "missing uid")
		return
	}

	var rawToken, sign string
	var tokObj struct {
		Token string `json:"token"`
		Sign  string `json:"sign"`
	}
	if err := json.Unmarshal(req.Token, &tokObj); err == nil && tokObj.Token != "" {
		rawToken = tokObj.Token
		sign = tokObj.Sign
	} else {
		_ = json.Unmarshal(req.Token, &rawToken)
	}

	if !verifySwitchTokenSign(req.UID, rawToken, req.Name, sign) {
		_ = c.sendError(msg.UID, "invalid token signature")
		return
	}

	pl, err := s.ids.Verify(ctx, rawToken)
	if err != nil {
		log.Printf("[shiro] user/login rejected: %v", err)
		if errors.Is(err, errAccountBanned) {
			_ = c.sendError(msg.UID, "account banned")
			return
		}
		_ = c.sendError(msg.UID, "Login Failure")
		return
	}

	name := req.Name
	if name == "" {
		name = pl.Nickname
	}
	sid := s.sessions.issue(now, c.game, req.UID, name, pl.BaasUserID)
	c.uid = req.UID
	c.name = name
	c.sid = sid
	c.baasUserID = pl.BaasUserID
	c.authed = true

	_ = c.sendResult(msg.UID, map[string]any{
		"sid":     sid,
		"version": 2,
		"time":    now.Unix(),
	})
}

func (s *server) handleUserSession(c *mpClient, msg mpMessage, now time.Time) {
	var req struct {
		UID     string `json:"uid"`
		SID     string `json:"sid"`
		Name    string `json:"name"`
		Version int    `json:"version"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid session args")
		return
	}
	rec, ok := s.sessions.validate(now, c.game, req.SID, req.UID, req.Name)
	if !ok {
		_ = c.sendResult(msg.UID, map[string]any{
			"version": 2,
			"accept":  false,
			"time":    float64(now.Unix()),
		})
		return
	}
	c.uid = rec.uid
	c.name = req.Name
	if c.name == "" {
		c.name = rec.name
	}
	c.sid = rec.sid
	c.baasUserID = rec.baasUserID
	c.authed = true

	_ = c.sendResult(msg.UID, map[string]any{
		"version": 2,
		"accept":  true,
		"time":    float64(now.Unix()),
	})
}

func (s *server) handleLobbyCreate(c *mpClient, msg mpMessage) {
	var req struct {
		Props struct {
			Data       map[string]any `json:"data"`
			IsPrivate  bool           `json:"isPrivate"`
			MaxPlayers int            `json:"maxPlayers"`
			MyData     string         `json:"myData"`
		} `json:"props"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid lobby/create args")
		return
	}
	id := s.lobbies.create(c, req.Props.Data, req.Props.IsPrivate, req.Props.MaxPlayers, req.Props.MyData)
	_ = c.sendResult(msg.UID, id)
}

func (s *server) handleLobbyList(c *mpClient, msg mpMessage) {
	var req struct {
		Filters  map[string]any `json:"filters"`
		Distance int            `json:"distance"`
	}
	if len(msg.Args) > 0 {
		_ = json.Unmarshal(msg.Args, &req)
	}
	_ = c.sendResult(msg.UID, s.lobbies.list(req.Filters))
}

func (s *server) handleLobbyJoin(c *mpClient, msg mpMessage) {
	var req struct {
		ID   string `json:"id"`
		Data string `json:"data"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid lobby/join args")
		return
	}
	view, notifs, err := s.lobbies.join(req.ID, c, req.Data)
	if err != nil {
		_ = c.sendError(msg.UID, err.Error())
		return
	}
	_ = c.sendResult(msg.UID, view)
	deliverNotifications(notifs)
}

func (s *server) handleLobbyLeave(c *mpClient, msg mpMessage) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid lobby/leave args")
		return
	}
	notifs := s.lobbies.leave(req.ID, c.uid)
	_ = c.sendResult(msg.UID, true)
	deliverNotifications(notifs)
}

func (s *server) handleLobbySetData(c *mpClient, msg mpMessage) {
	var req struct {
		ID   string         `json:"id"`
		Data map[string]any `json:"data"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid lobby/setData args")
		return
	}
	notifs, err := s.lobbies.setData(req.ID, c.uid, req.Data)
	if err != nil {
		_ = c.sendError(msg.UID, err.Error())
		return
	}
	_ = c.sendResult(msg.UID, true)
	deliverNotifications(notifs)
}

func (s *server) handleLobbySetUserData(c *mpClient, msg mpMessage) {
	var req struct {
		ID   string `json:"id"`
		Data string `json:"data"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid lobby/setUserData args")
		return
	}
	notifs, err := s.lobbies.setUserData(req.ID, c.uid, req.Data)
	if err != nil {
		_ = c.sendError(msg.UID, err.Error())
		return
	}
	_ = c.sendResult(msg.UID, true)
	deliverNotifications(notifs)
}

func (s *server) handleLobbyChat(c *mpClient, msg mpMessage) {
	var req struct {
		ID  string `json:"id"`
		Msg string `json:"msg"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid lobby/chat args")
		return
	}
	notifs, err := s.lobbies.chat(req.ID, c.uid, req.Msg)
	if err != nil {
		_ = c.sendError(msg.UID, err.Error())
		return
	}
	_ = c.sendResult(msg.UID, true)
	deliverNotifications(notifs)
}

func (s *server) handleLobbyTransfer(c *mpClient, msg mpMessage) {
	var req struct {
		ID  string `json:"id"`
		UID string `json:"uid"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid lobby/transfer args")
		return
	}
	notifs, err := s.lobbies.transfer(req.ID, c.uid, req.UID)
	if err != nil {
		_ = c.sendError(msg.UID, err.Error())
		return
	}
	_ = c.sendResult(msg.UID, true)
	deliverNotifications(notifs)
}

func (s *server) handleLobbyMakeShortCode(c *mpClient, msg mpMessage) {
	var req struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid lobby/makeShortCode args")
		return
	}
	code, err := s.lobbies.makeShortCode(req.ID, c.uid)
	if err != nil {
		_ = c.sendError(msg.UID, err.Error())
		return
	}
	_ = c.sendResult(msg.UID, map[string]string{"shortCode": code})
}

func (s *server) handleLobbyResolveShortCode(c *mpClient, msg mpMessage) {
	var req struct {
		ShortCode string         `json:"shortCode"`
		Filters   map[string]any `json:"filters"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid lobby/resolveShortCode args")
		return
	}
	view, err := s.lobbies.resolveShortCode(req.ShortCode, req.Filters)
	if err != nil {
		_ = c.sendError(msg.UID, err.Error())
		return
	}
	_ = c.sendResult(msg.UID, view)
}

func (s *server) handleLobbyInfoInvite(c *mpClient, msg mpMessage) {
	var req struct {
		Invite string `json:"invite"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid lobby/infoInvite args")
		return
	}
	view, ok := s.lobbies.infoInvite(req.Invite)
	if !ok {
		_ = c.sendResult(msg.UID, nil)
		return
	}
	_ = c.sendResult(msg.UID, view)
}

func (s *server) handleRankingGetUser(c *mpClient, msg mpMessage) {
	var req struct {
		Game string `json:"game"`
		Rank string `json:"rank"`
		UID  string `json:"uid"`
		V2   bool   `json:"v2"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid ranking/getUser args")
		return
	}
	game := req.Game
	if game == "" {
		game = c.game
	}
	entry := s.ranking.getUser(game, req.Rank, req.UID)
	_ = c.sendResult(msg.UID, entry)
}

func (s *server) handleRankingUpdateUser(c *mpClient, msg mpMessage) {
	var req struct {
		Game      string `json:"game"`
		Rank      string `json:"rank"`
		UID       string `json:"uid"`
		Score     int    `json:"score"`
		Props     any    `json:"props"`
		RankProps any    `json:"rankProps"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid ranking/updateUser args")
		return
	}
	game := req.Game
	if game == "" {
		game = c.game
	}
	name := ""
	if req.UID == c.uid {
		name = c.name
	}
	s.ranking.updateUser(game, req.Rank, req.UID, name, req.Score, req.Props, req.RankProps)
	_ = c.sendResult(msg.UID, true)
}

func (s *server) handleRankingCreateGame(c *mpClient, msg mpMessage) {
	_ = c.sendResult(msg.UID, s.ranking.createGame())
}

func (s *server) handleRankingGetRank(c *mpClient, msg mpMessage) {
	var req struct {
		Game    string `json:"game"`
		Rank    string `json:"rank"`
		Start   int    `json:"start"`
		Count   int    `json:"count"`
		Subrank int    `json:"subrank"`
		V2      bool   `json:"v2"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid ranking/getRank args")
		return
	}
	game := req.Game
	if game == "" {
		game = c.game
	}
	_ = c.sendResult(msg.UID, s.ranking.getRank(game, req.Rank, req.Start, req.Count))
}

func (s *server) handleRankingGetUserPos2(c *mpClient, msg mpMessage) {
	var req struct {
		Game string `json:"game"`
		Rank string `json:"rank"`
		UID  string `json:"uid"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid ranking/getUserPos2 args")
		return
	}
	game := req.Game
	if game == "" {
		game = c.game
	}
	pos, total, ok := s.ranking.getUserPos(game, req.Rank, req.UID)
	if !ok {
		_ = c.sendResult(msg.UID, nil)
		return
	}
	_ = c.sendResult(msg.UID, map[string]int{
		"pos":   pos,
		"total": total,
	})
}

func (s *server) handleGameServerRegister(c *mpClient, msg mpMessage) {
	var req gameServerRecord
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid gameserver/register args")
		return
	}
	if req.ServerID == "" {
		_ = c.sendError(msg.UID, "missing serverID")
		return
	}
	if req.Game == "" {
		req.Game = c.game
	}
	s.gameServers.register(req)
	_ = c.sendResult(msg.UID, true)
}

func (s *server) handleInstanceGet(c *mpClient, msg mpMessage) {
	var req struct {
		Game          string `json:"game"`
		Version       string `json:"version"`
		Zone          string `json:"zone"`
		StartParams   any    `json:"startParams"`
		ClientVersion int    `json:"clientVersion"`
	}
	if err := json.Unmarshal(msg.Args, &req); err != nil {
		_ = c.sendError(msg.UID, "invalid instance/get args")
		return
	}
	game := req.Game
	if game == "" {
		game = c.game
	}
	rec, ok := s.gameServers.allocate(game, req.Zone, req.Version)
	if !ok {
		_ = c.sendError(msg.UID, "No available game server")
		return
	}
	_ = c.sendResult(msg.UID, rec)
}
