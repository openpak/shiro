package main

import (
	"sort"
	"sync"
	"sync/atomic"
	"time"
)

// rankingEntry holds a player's ranked GP/ELO record within a (game, rank)
// ladder.
type rankingEntry struct {
	UID       string `json:"uid"`
	Name      string `json:"name"`
	Score     int    `json:"score"`
	Subrank   int    `json:"subrank"`
	Props     any    `json:"props,omitempty"`
	RankProps any    `json:"rankProps,omitempty"`
	UpdatedAt int64  `json:"updatedAt"`
}

type rankingKey struct {
	game string
	rank string
}

type rankingStore struct {
	mu      sync.Mutex
	ladders map[rankingKey]map[string]*rankingEntry
	nextGID atomic.Int64
}

func newRankingStore() *rankingStore {
	return &rankingStore{
		ladders: make(map[rankingKey]map[string]*rankingEntry),
	}
}

func (r *rankingStore) getUser(game, rank, uid string) *rankingEntry {
	r.mu.Lock()
	defer r.mu.Unlock()

	m := r.ladders[rankingKey{game: game, rank: rank}]
	if m == nil {
		return nil
	}
	e, ok := m[uid]
	if !ok {
		return nil
	}
	cp := *e
	return &cp
}

func (r *rankingStore) updateUser(game, rank, uid, name string, score int, props, rankProps any) {
	r.mu.Lock()
	defer r.mu.Unlock()

	key := rankingKey{game: game, rank: rank}
	m := r.ladders[key]
	if m == nil {
		m = make(map[string]*rankingEntry)
		r.ladders[key] = m
	}
	e, ok := m[uid]
	if !ok {
		e = &rankingEntry{UID: uid}
		m[uid] = e
	}
	if name != "" {
		e.Name = name
	}
	e.Score = score
	if props != nil {
		e.Props = props
	}
	if rankProps != nil {
		e.RankProps = rankProps
	}
	e.UpdatedAt = time.Now().Unix()
}

func (r *rankingStore) createGame() int64 {
	return r.nextGID.Add(1)
}

func (r *rankingStore) sortedLocked(game, rank string) []rankingEntry {
	m := r.ladders[rankingKey{game: game, rank: rank}]
	if len(m) == 0 {
		return nil
	}
	entries := make([]rankingEntry, 0, len(m))
	for _, e := range m {
		entries = append(entries, *e)
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].Score != entries[j].Score {
			return entries[i].Score > entries[j].Score
		}
		return entries[i].UID < entries[j].UID
	})
	return entries
}

func (r *rankingStore) getRank(game, rank string, start, count int) []rankingEntry {
	r.mu.Lock()
	defer r.mu.Unlock()

	all := r.sortedLocked(game, rank)
	if start < 0 {
		start = 0
	}
	if start >= len(all) {
		return []rankingEntry{}
	}
	if count <= 0 || count > 100 {
		count = 20
	}
	end := start + count
	if end > len(all) {
		end = len(all)
	}
	return all[start:end]
}

func (r *rankingStore) getUserPos(game, rank, uid string) (pos int, total int, ok bool) {
	r.mu.Lock()
	defer r.mu.Unlock()

	all := r.sortedLocked(game, rank)
	for i, e := range all {
		if e.UID == uid {
			return i, len(all), true
		}
	}
	return -1, len(all), false
}

// gameServerRecord tracks a registered dedicated game server (gameserver/register)
// so instance/get can match lobbies to available servers.
type gameServerRecord struct {
	ServerID string `json:"serverID"`
	PID      int    `json:"pid"`
	Game     string `json:"game"`
	Version  string `json:"version"`
	Zone     string `json:"zone"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	SSL      bool   `json:"ssl"`
	InGame   bool   `json:"inGame"`
}

type gameServerStore struct {
	mu      sync.Mutex
	servers map[string]*gameServerRecord
}

func newGameServerStore() *gameServerStore {
	return &gameServerStore{
		servers: make(map[string]*gameServerRecord),
	}
}

func (g *gameServerStore) register(rec gameServerRecord) {
	g.mu.Lock()
	defer g.mu.Unlock()
	cp := rec
	g.servers[rec.ServerID] = &cp
}

func (g *gameServerStore) allocate(game, zone, version string) (*gameServerRecord, bool) {
	g.mu.Lock()
	defer g.mu.Unlock()

	for _, rec := range g.servers {
		if rec.InGame {
			continue
		}
		if game != "" && rec.Game != "" && rec.Game != game {
			continue
		}
		if zone != "" && rec.Zone != "" && rec.Zone != zone {
			continue
		}
		if version != "" && rec.Version != "" && rec.Version != version {
			continue
		}
		cp := *rec
		return &cp, true
	}
	return nil, false
}
