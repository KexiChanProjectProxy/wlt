package main

import (
	"sort"
	"time"
)

var egressCategories = []string{"singbox", "direct", "wg", "campus", "unknown"}

func dayCST(t time.Time) string { return t.In(time.FixedZone("CST", 8*3600)).Format("2006-01-02") }

type egressDay map[string]map[string]aggCounter
type egressOffset struct {
	MAC      string    `json:"mac,omitempty"`
	Category string    `json:"category,omitempty"`
	Up       uint64    `json:"up"`
	Down     uint64    `json:"down"`
	ClosedAt time.Time `json:"closed_at,omitempty"`
}
type egressHistory struct {
	ReplayFloor time.Time               `json:"replay_floor,omitempty"`
	StartedAt   time.Time               `json:"started_at"`
	Days        map[string]egressDay    `json:"days"`
	Connections map[string]egressOffset `json:"connections"`
}
type egressConnection struct {
	ID, MAC, Category   string
	Up, Down            uint64
	CreatedAt, ClosedAt time.Time
}

func newEgressHistory(now time.Time) *egressHistory {
	return &egressHistory{StartedAt: now, Days: map[string]egressDay{}, Connections: map[string]egressOffset{}}
}
func (h *egressHistory) add(mac, category string, up, down uint64, at time.Time) {
	if mac == "" || up+down == 0 {
		return
	}
	date := dayCST(at)
	if h.Days == nil {
		h.Days = map[string]egressDay{}
	}
	if h.Days[date] == nil {
		h.Days[date] = egressDay{}
	}
	if h.Days[date][mac] == nil {
		h.Days[date][mac] = map[string]aggCounter{}
	}
	c := h.Days[date][mac][category]
	c.Up += up
	c.Down += down
	h.Days[date][mac][category] = c
}
func (h *egressHistory) observe(c egressConnection, now time.Time) {
	if c.ID == "" || c.MAC == "" {
		return
	}
	if h.Connections == nil {
		h.Connections = map[string]egressOffset{}
	}
	old, seen := h.Connections[c.ID]
	if !seen && !c.ClosedAt.IsZero() && !c.ClosedAt.After(h.ReplayFloor) {
		return
	}
	if !seen && ((!c.ClosedAt.IsZero() && c.ClosedAt.Before(now.Add(-24*time.Hour))) || c.CreatedAt.Before(h.StartedAt)) {
		h.Connections[c.ID] = egressOffset{Up: c.Up, Down: c.Down, ClosedAt: c.ClosedAt, MAC: c.MAC, Category: c.Category}
		return
	}
	if old.MAC != "" {
		c.MAC = old.MAC
		c.Category = old.Category
	} else {
		old.MAC = c.MAC
		old.Category = c.Category
	}
	up, down := uint64(0), uint64(0)
	// A connection UUID has monotonic totals. Replayed older snapshots are ignored.
	if c.Up > old.Up {
		up = c.Up - old.Up
		old.Up = c.Up
	}
	if c.Down > old.Down {
		down = c.Down - old.Down
		old.Down = c.Down
	}
	if !c.ClosedAt.IsZero() {
		old.ClosedAt = c.ClosedAt
	}
	h.Connections[c.ID] = old
	at := now
	if !c.ClosedAt.IsZero() && c.ClosedAt.Before(now) {
		at = c.ClosedAt
	}
	h.add(c.MAC, c.Category, up, down, at)
}
func (h *egressHistory) prune(now time.Time) {
	cutoff := dayCST(now.AddDate(0, 0, -89))
	for date := range h.Days {
		if date < cutoff {
			delete(h.Days, date)
		}
	}
	for id, o := range h.Connections {
		if !o.ClosedAt.IsZero() && o.ClosedAt.Before(now.Add(-24*time.Hour)) {
			delete(h.Connections, id)
		}
	}
	closed := make([]string, 0)
	for id, o := range h.Connections {
		if !o.ClosedAt.IsZero() {
			closed = append(closed, id)
		}
	}
	sort.Slice(closed, func(i, j int) bool {
		return h.Connections[closed[i]].ClosedAt.Before(h.Connections[closed[j]].ClosedAt)
	})
	if len(closed) > 1024 {
		for _, id := range closed[:len(closed)-1024] {
			o := h.Connections[id]
			if o.ClosedAt.After(h.ReplayFloor) {
				h.ReplayFloor = o.ClosedAt
			}
			delete(h.Connections, id)
		}
	}

}

type egressDaily struct {
	Date       string                        `json:"date"`
	Categories map[string]trafficWindowStats `json:"categories"`
}

func (h *egressHistory) series(mac string, now time.Time) []egressDaily {
	out := make([]egressDaily, 0, 90)
	for i := 89; i >= 0; i-- {
		date := dayCST(now.AddDate(0, 0, -i))
		if date < dayCST(h.StartedAt) {
			continue
		}
		cats := map[string]trafficWindowStats{}
		for _, k := range egressCategories {
			cats[k] = trafficWindowStats{}
		}
		for m, counts := range h.Days[date] {
			if mac != "" && m != mac {
				continue
			}
			for k, c := range counts {
				v := cats[k]
				v.Upload += c.Up
				v.Download += c.Down
				v.Total = v.Upload + v.Download
				cats[k] = v
			}
		}
		out = append(out, egressDaily{date, cats})
	}
	return out
}
