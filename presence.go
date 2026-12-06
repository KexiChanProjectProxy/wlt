package main

import (
	"sync"
	"time"
)

type presenceEvidence struct {
	Neighbor               string
	ObservedAt, ActivityAt time.Time
	ReachableAt            time.Time
}
type devicePresence struct {
	State        string    `json:"presence"`
	Online       *bool     `json:"online"`
	LastActivity time.Time `json:"last_activity"`
	ObservedAt   time.Time `json:"presence_observed_at"`
}
type presenceTracker struct {
	mu      sync.Mutex
	devices map[string]presenceEvidence
}

func newPresenceTracker() *presenceTracker {
	return &presenceTracker{devices: map[string]presenceEvidence{}}
}
func (p *presenceTracker) observeNeighbor(mac, state string, at time.Time) {
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.devices[mac]
	e.Neighbor = state
	if state == "reachable" {
		e.ReachableAt = at
	}
	e.ObservedAt = at
	p.devices[mac] = e
}
func (p *presenceTracker) observeActivity(mac string, at time.Time) {
	if mac == "" || at.IsZero() || at.After(time.Now().Add(time.Minute)) {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	e := p.devices[mac]
	if at.After(e.ActivityAt) {
		e.ActivityAt = at
	}
	p.devices[mac] = e
}
func (p *presenceTracker) status(mac string, now time.Time) devicePresence {
	p.mu.Lock()
	e := p.devices[mac]
	p.mu.Unlock()
	out := devicePresence{State: "unknown", LastActivity: e.ActivityAt, ObservedAt: e.ObservedAt}
	recent := !e.ActivityAt.IsZero() && now.Sub(e.ActivityAt) < 2*time.Minute
	fresh := !e.ObservedAt.IsZero() && now.Sub(e.ObservedAt) < 90*time.Second
	if recent || (!e.ReachableAt.IsZero() && now.Sub(e.ReachableAt) < 90*time.Second) {
		v := true
		out.State = "online"
		out.Online = &v
	} else if fresh && e.Neighbor == "failed" {
		v := false
		out.State = "offline"
		out.Online = &v
	}
	return out
}
