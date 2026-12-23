package main

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"maps"
	"strings"
	"sync"
)

var (
	errLobbyNotFound  = errors.New("lobby not found")
	errLobbyFull      = errors.New("lobby full")
	errLobbyNotOwner  = errors.New("not lobby owner")
	errMemberNotFound = errors.New("member not in lobby")
)

// lobbyProps matches mpman.client.MPLobby props JSON structure.
type lobbyProps struct {
	Data       map[string]any `json:"data"`
	IsPrivate  bool           `json:"isPrivate"`
	MaxPlayers int            `json:"maxPlayers"`
}

// lobbyUser matches mpman.client.MPLobby member JSON structure.
type lobbyUser struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Data string `json:"data"`
}

// lobbyView is the wire representation returned by lobby/list, lobby/join,
// lobby/resolveShortCode, and lobby/infoInvite.
type lobbyView struct {
	ID    string      `json:"id"`
	Owner string      `json:"owner"`
	Props lobbyProps  `json:"props"`
	Users []lobbyUser `json:"users"`
}

type lobbyEntry struct {
	id         string
	owner      string
	isPrivate  bool
	maxPlayers int
	data       map[string]any
	shortCode  string
	members    []*lobbyMember
}

type lobbyMember struct {
	uid  string
	name string
	data string
	peer *mpClient
}

type lobbyNotification struct {
	peer *mpClient
	cmd  string
	args any
}

type lobbyStore struct {
	mu         sync.Mutex
	lobbies    map[string]*lobbyEntry
	shortCodes map[string]string // uppercase shortCode -> lobby ID
}

func newLobbyStore() *lobbyStore {
	return &lobbyStore{
		lobbies:    make(map[string]*lobbyEntry),
		shortCodes: make(map[string]string),
	}
}

// newLobbyID generates an mpman Lobby UserID prefixed with 'L'
// (PlatformID.Lobby in mpman._UserID.UserID_Impl_.PF_CHARS).
func newLobbyID() string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return "L" + hex.EncodeToString(b[:])
}

func newShortCode() string {
	const alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	var b [6]byte
	_, _ = rand.Read(b[:])
	out := make([]byte, len(b))
	for i, v := range b {
		out[i] = alphabet[int(v)%len(alphabet)]
	}
	return string(out)
}

func (e *lobbyEntry) view() lobbyView {
	dataCopy := make(map[string]any, len(e.data))
	maps.Copy(dataCopy, e.data)
	users := make([]lobbyUser, 0, len(e.members))
	for _, m := range e.members {
		users = append(users, lobbyUser{
			ID:   m.uid,
			Name: m.name,
			Data: m.data,
		})
	}
	return lobbyView{
		ID:    e.id,
		Owner: e.owner,
		Props: lobbyProps{
			Data:       dataCopy,
			IsPrivate:  e.isPrivate,
			MaxPlayers: e.maxPlayers,
		},
		Users: users,
	}
}

func (e *lobbyEntry) findMember(uid string) (int, *lobbyMember) {
	for i, m := range e.members {
		if m.uid == uid {
			return i, m
		}
	}
	return -1, nil
}

func (s *lobbyStore) create(owner *mpClient, data map[string]any, isPrivate bool, maxPlayers int, myData string) string {
	s.mu.Lock()
	defer s.mu.Unlock()

	if maxPlayers <= 0 {
		maxPlayers = 6
	}
	id := newLobbyID()
	for _, exists := s.lobbies[id]; exists; _, exists = s.lobbies[id] {
		id = newLobbyID()
	}
	dataCopy := make(map[string]any, len(data))
	maps.Copy(dataCopy, data)

	s.lobbies[id] = &lobbyEntry{
		id:         id,
		owner:      owner.uid,
		isPrivate:  isPrivate,
		maxPlayers: maxPlayers,
		data:       dataCopy,
		members: []*lobbyMember{{
			uid:  owner.uid,
			name: owner.name,
			data: myData,
			peer: owner,
		}},
	}
	return id
}

func (s *lobbyStore) list(filters map[string]any) []lobbyView {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make([]lobbyView, 0)
	for _, e := range s.lobbies {
		if e.isPrivate {
			continue
		}
		if !matchesLobbyFilters(e.data, filters) {
			continue
		}
		out = append(out, e.view())
	}
	return out
}

func matchesLobbyFilters(data, filters map[string]any) bool {
	for k, want := range filters {
		got, ok := data[k]
		if !ok {
			return false
		}
		if got != want {
			return false
		}
	}
	return true
}

func (s *lobbyStore) join(id string, peer *mpClient, userData string) (lobbyView, []lobbyNotification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.lobbies[id]
	if !ok {
		return lobbyView{}, nil, errLobbyNotFound
	}
	if _, existing := e.findMember(peer.uid); existing != nil {
		existing.name = peer.name
		existing.data = userData
		existing.peer = peer
		return e.view(), nil, nil
	}
	if e.maxPlayers > 0 && len(e.members) >= e.maxPlayers {
		return lobbyView{}, nil, errLobbyFull
	}
	notifs := make([]lobbyNotification, 0, len(e.members))
	for _, m := range e.members {
		if m.peer != nil && m.peer != peer {
			notifs = append(notifs, lobbyNotification{
				peer: m.peer,
				cmd:  "lobby/join",
				args: map[string]any{
					"id":   e.id,
					"uid":  peer.uid,
					"name": peer.name,
					"data": userData,
				},
			})
		}
	}
	e.members = append(e.members, &lobbyMember{
		uid:  peer.uid,
		name: peer.name,
		data: userData,
		peer: peer,
	})
	return e.view(), notifs, nil
}

func (s *lobbyStore) leave(id string, uid string) []lobbyNotification {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.removeMemberLocked(id, uid)
}

func (s *lobbyStore) leaveAll(uid string) []lobbyNotification {
	s.mu.Lock()
	defer s.mu.Unlock()

	var ids []string
	for id, e := range s.lobbies {
		if _, m := e.findMember(uid); m != nil {
			ids = append(ids, id)
		}
	}
	var all []lobbyNotification
	for _, id := range ids {
		all = append(all, s.removeMemberLocked(id, uid)...)
	}
	return all
}

func (s *lobbyStore) removeMemberLocked(id, uid string) []lobbyNotification {
	e, ok := s.lobbies[id]
	if !ok {
		return nil
	}
	idx, _ := e.findMember(uid)
	if idx < 0 {
		return nil
	}
	e.members = append(e.members[:idx], e.members[idx+1:]...)
	if len(e.members) == 0 {
		if e.shortCode != "" {
			delete(s.shortCodes, e.shortCode)
		}
		delete(s.lobbies, id)
		return nil
	}

	var notifs []lobbyNotification
	for _, m := range e.members {
		if m.peer != nil {
			notifs = append(notifs, lobbyNotification{
				peer: m.peer,
				cmd:  "lobby/leave",
				args: map[string]any{
					"id":  e.id,
					"uid": uid,
				},
			})
		}
	}
	if e.owner == uid {
		e.owner = e.members[0].uid
		for _, m := range e.members {
			if m.peer != nil {
				notifs = append(notifs, lobbyNotification{
					peer: m.peer,
					cmd:  "lobby/transfer",
					args: map[string]any{
						"id":  e.id,
						"uid": e.owner,
					},
				})
			}
		}
	}
	return notifs
}

func (s *lobbyStore) setData(id, uid string, data map[string]any) ([]lobbyNotification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.lobbies[id]
	if !ok {
		return nil, errLobbyNotFound
	}
	if e.owner != uid {
		return nil, errLobbyNotOwner
	}
	e.data = make(map[string]any, len(data))
	maps.Copy(e.data, data)

	notifs := make([]lobbyNotification, 0, len(e.members))
	for _, m := range e.members {
		if m.peer != nil {
			dataCopy := make(map[string]any, len(e.data))
			maps.Copy(dataCopy, e.data)
			notifs = append(notifs, lobbyNotification{
				peer: m.peer,
				cmd:  "lobby/setData",
				args: map[string]any{
					"id":   e.id,
					"data": dataCopy,
				},
			})
		}
	}
	return notifs, nil
}

func (s *lobbyStore) setUserData(id, uid, userData string) ([]lobbyNotification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.lobbies[id]
	if !ok {
		return nil, errLobbyNotFound
	}
	_, member := e.findMember(uid)
	if member == nil {
		return nil, errMemberNotFound
	}
	member.data = userData

	notifs := make([]lobbyNotification, 0, len(e.members))
	for _, m := range e.members {
		if m.peer != nil {
			notifs = append(notifs, lobbyNotification{
				peer: m.peer,
				cmd:  "lobby/setUserData",
				args: map[string]any{
					"id":   e.id,
					"uid":  uid,
					"data": userData,
				},
			})
		}
	}
	return notifs, nil
}

func (s *lobbyStore) chat(id, uid, msg string) ([]lobbyNotification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.lobbies[id]
	if !ok {
		return nil, errLobbyNotFound
	}
	if _, member := e.findMember(uid); member == nil {
		return nil, errMemberNotFound
	}
	notifs := make([]lobbyNotification, 0, len(e.members))
	for _, m := range e.members {
		if m.peer != nil {
			notifs = append(notifs, lobbyNotification{
				peer: m.peer,
				cmd:  "lobby/chat",
				args: map[string]any{
					"id":  e.id,
					"uid": uid,
					"msg": msg,
				},
			})
		}
	}
	return notifs, nil
}

func (s *lobbyStore) transfer(id, callerUID, targetUID string) ([]lobbyNotification, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.lobbies[id]
	if !ok {
		return nil, errLobbyNotFound
	}
	if e.owner != callerUID {
		return nil, errLobbyNotOwner
	}
	if _, member := e.findMember(targetUID); member == nil {
		return nil, errMemberNotFound
	}
	e.owner = targetUID
	notifs := make([]lobbyNotification, 0, len(e.members))
	for _, m := range e.members {
		if m.peer != nil {
			notifs = append(notifs, lobbyNotification{
				peer: m.peer,
				cmd:  "lobby/transfer",
				args: map[string]any{
					"id":  e.id,
					"uid": targetUID,
				},
			})
		}
	}
	return notifs, nil
}

func (s *lobbyStore) makeShortCode(id, uid string) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	e, ok := s.lobbies[id]
	if !ok {
		return "", errLobbyNotFound
	}
	if _, member := e.findMember(uid); member == nil {
		return "", errMemberNotFound
	}
	if e.shortCode != "" {
		return e.shortCode, nil
	}
	code := newShortCode()
	for _, exists := s.shortCodes[code]; exists; _, exists = s.shortCodes[code] {
		code = newShortCode()
	}
	e.shortCode = code
	s.shortCodes[code] = e.id
	return code, nil
}

func (s *lobbyStore) resolveShortCode(code string, filters map[string]any) (lobbyView, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	id, ok := s.shortCodes[strings.ToUpper(strings.TrimSpace(code))]
	if !ok {
		return lobbyView{}, errLobbyNotFound
	}
	e, ok := s.lobbies[id]
	if !ok {
		return lobbyView{}, errLobbyNotFound
	}
	if !matchesLobbyFilters(e.data, filters) {
		return lobbyView{}, errLobbyNotFound
	}
	return e.view(), nil
}

func (s *lobbyStore) infoInvite(invite string) (lobbyView, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if e, ok := s.lobbies[invite]; ok {
		return e.view(), true
	}
	if id, ok := s.shortCodes[strings.ToUpper(strings.TrimSpace(invite))]; ok {
		if e, ok := s.lobbies[id]; ok {
			return e.view(), true
		}
	}
	return lobbyView{}, false
}
