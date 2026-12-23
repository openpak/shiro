package main

import (
	"bufio"
	"crypto/sha1"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

const (
	wsAcceptGUID      = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
	wsMaxFramePayload = 10 * 1024 * 1024 // matches client MAX_BUFFER_SIZE (0xa00000)

	wsOpText   = 0x1
	wsOpBinary = 0x2
	wsOpClose  = 0x8
	wsOpPing   = 0x9
	wsOpPong   = 0xA
)

var (
	errWSClosed       = errors.New("websocket closed")
	errWSInvalidFrame = errors.New("invalid websocket frame")
	errWSTooLarge     = errors.New("websocket frame exceeds maximum size")
)

// wsConn is a minimal RFC 6455 WebSocket connection tailored to Shiro's
// mpman.net.WSConnection transport.
//
// Crucially, Northgard's Switch client (mpman.net.WSConnection.sendCommand)
// emits unmasked client->server frames (MASK bit = 0) and requires unfragmented
// (FIN=1, RSV=0) unmasked server->client frames. This implementation accepts
// both masked and unmasked client->server frames so standard WebSocket clients
// and Northgard Switch clients both interoperate cleanly.
type wsConn struct {
	conn     net.Conn
	rw       *bufio.ReadWriter
	writeMu  sync.Mutex
	closeMu  sync.Mutex
	closed   bool
	ident    string
	remoteIP string
}

func isWebSocketUpgrade(r *http.Request) bool {
	if r.Method != http.MethodGet {
		return false
	}
	upgrade := strings.ToLower(strings.TrimSpace(r.Header.Get("Upgrade")))
	if upgrade != "websocket" {
		return false
	}
	return strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key")) != ""
}

// verifyHandshakePass checks the optional mpman X-Pass header:
// hex(sha1(hex(base64_decode(Sec-WebSocket-Key)) + secret)).
func verifyHandshakePass(wsKey, xPass, secret string) bool {
	if secret == "" {
		return true
	}
	rawKey, err := base64.StdEncoding.DecodeString(strings.TrimSpace(wsKey))
	if err != nil || len(rawKey) == 0 {
		return false
	}
	sum := sha1.Sum([]byte(hex.EncodeToString(rawKey) + secret))
	expected := hex.EncodeToString(sum[:])
	return subtle.ConstantTimeCompare([]byte(strings.ToLower(strings.TrimSpace(xPass))), []byte(expected)) == 1
}

// computeWebSocketAccept implements RFC 6455 §1.3 Sec-WebSocket-Accept.
func computeWebSocketAccept(wsKey string) string {
	sum := sha1.Sum([]byte(strings.TrimSpace(wsKey) + wsAcceptGUID))
	return base64.StdEncoding.EncodeToString(sum[:])
}

func upgradeWebSocket(w http.ResponseWriter, r *http.Request, handshakeSecret string) (*wsConn, error) {
	wsKey := strings.TrimSpace(r.Header.Get("Sec-WebSocket-Key"))
	if wsKey == "" {
		http.Error(w, "missing Sec-WebSocket-Key", http.StatusBadRequest)
		return nil, errors.New("missing Sec-WebSocket-Key")
	}
	if handshakeSecret != "" {
		xPass := r.Header.Get("X-Pass")
		if !verifyHandshakePass(wsKey, xPass, handshakeSecret) {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return nil, errors.New("invalid X-Pass")
		}
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "websocket hijack unsupported", http.StatusInternalServerError)
		return nil, errors.New("hijack unsupported")
	}
	conn, rw, err := hj.Hijack()
	if err != nil {
		return nil, err
	}
	// Clear any HTTP server read/write deadlines before entering WS frame loop.
	_ = conn.SetDeadline(time.Time{})

	accept := computeWebSocketAccept(wsKey)
	resp := "HTTP/1.1 101 Switching Protocols\r\n" +
		"Upgrade: websocket\r\n" +
		"Connection: Upgrade\r\n" +
		"Sec-WebSocket-Accept: " + accept + "\r\n\r\n"
	if _, err := rw.WriteString(resp); err != nil {
		_ = conn.Close()
		return nil, err
	}
	if err := rw.Flush(); err != nil {
		_ = conn.Close()
		return nil, err
	}
	return &wsConn{
		conn:     conn,
		rw:       rw,
		ident:    strings.TrimSpace(r.Header.Get("X-Ident")),
		remoteIP: clientIP(r),
	}, nil
}

// readFrame reads a single unfragmented WebSocket frame. Both masked and
// unmasked client frames are accepted.
func (c *wsConn) readFrame() (opcode byte, payload []byte, err error) {
	var hdr [2]byte
	if _, err = io.ReadFull(c.rw, hdr[:]); err != nil {
		return 0, nil, err
	}
	fin := (hdr[0] & 0x80) != 0
	rsv := hdr[0] & 0x70
	opcode = hdr[0] & 0x0f
	if !fin || rsv != 0 {
		return 0, nil, errWSInvalidFrame
	}

	masked := (hdr[1] & 0x80) != 0
	length := uint64(hdr[1] & 0x7f)
	switch length {
	case 126:
		var ext [2]byte
		if _, err = io.ReadFull(c.rw, ext[:]); err != nil {
			return 0, nil, err
		}
		length = uint64(binary.BigEndian.Uint16(ext[:]))
	case 127:
		var ext [8]byte
		if _, err = io.ReadFull(c.rw, ext[:]); err != nil {
			return 0, nil, err
		}
		length = binary.BigEndian.Uint64(ext[:])
	}
	if length > wsMaxFramePayload {
		return 0, nil, errWSTooLarge
	}

	var maskKey [4]byte
	if masked {
		if _, err = io.ReadFull(c.rw, maskKey[:]); err != nil {
			return 0, nil, err
		}
	}
	payload = make([]byte, length)
	if length > 0 {
		if _, err = io.ReadFull(c.rw, payload); err != nil {
			return 0, nil, err
		}
		if masked {
			for i := range payload {
				payload[i] ^= maskKey[i&3]
			}
		}
	}
	return opcode, payload, nil
}

// writeFrame sends a single unfragmented, unmasked server->client frame.
func (c *wsConn) writeFrame(opcode byte, payload []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	if c.isClosed() {
		return errWSClosed
	}

	var hdr [10]byte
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
	if _, err := c.rw.Write(hdr[:hlen]); err != nil {
		return err
	}
	if n > 0 {
		if _, err := c.rw.Write(payload); err != nil {
			return err
		}
	}
	if err := c.rw.Flush(); err != nil {
		return fmt.Errorf("ws flush: %w", err)
	}
	return nil
}

func (c *wsConn) writeText(payload []byte) error {
	return c.writeFrame(wsOpText, payload)
}

func (c *wsConn) writePong(payload []byte) error {
	return c.writeFrame(wsOpPong, payload)
}

func (c *wsConn) isClosed() bool {
	c.closeMu.Lock()
	defer c.closeMu.Unlock()
	return c.closed
}

func (c *wsConn) close() {
	c.closeMu.Lock()
	if c.closed {
		c.closeMu.Unlock()
		return
	}
	c.closed = true
	c.closeMu.Unlock()
	_ = c.conn.Close()
}
