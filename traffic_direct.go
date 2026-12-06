package main

import (
	"strings"
	"time"
)

// Cumulative router FORWARD counters cover direct traffic which bypasses
// sing-box. These are packet/IP bytes, distinct from proxy application bytes.
func (a *trafficAgg) pollDirect() {
	if a.cfg.TrafficDirectURL == "" {
		return
	}
	var snapshot struct {
		Timestamp int64 `json:"timestamp"`
		Counters  []struct {
			Key       string `json:"key"`
			MAC       string `json:"mac"`
			Direction string `json:"direction"`
			Bytes     uint64 `json:"bytes"`
			StartedAt int64  `json:"started_at"`
		} `json:"counters"`
	}
	if a.getJSON(a.cfg.TrafficDirectURL, &snapshot) != nil {
		return
	}
	now := time.Now()
	if snapshot.Timestamp <= 0 || now.Sub(time.Unix(snapshot.Timestamp, 0)) > 90*time.Second {
		return
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	a.directLast = time.Unix(snapshot.Timestamp, 0)
	seenKeys := map[string]bool{}
	for _, c := range snapshot.Counters {
		seenKeys[c.Key] = true
		mac := strings.ToLower(c.MAC)
		old, seen := a.directOffsets[c.Key]
		a.directOffsets[c.Key] = c.Bytes
		if !seen && time.Unix(c.StartedAt, 0).Before(a.history.StartedAt) {
			continue
		}
		delta := c.Bytes
		if c.Bytes >= old {
			delta = c.Bytes - old
		}
		if delta == 0 {
			continue
		}
		up, down := uint64(0), uint64(0)
		if c.Direction == "up" {
			up = delta
		} else if c.Direction == "down" {
			down = delta
		} else {
			continue
		}
		a.history.add(mac, "direct", up, down, a.directLast)
		a.presence.observeActivity(mac, a.directLast)
	}
	for key := range a.directOffsets {
		if !seenKeys[key] {
			delete(a.directOffsets, key)
		}
	}
}
