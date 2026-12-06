package main

import (
	"testing"
	"time"
)

func TestPresenceDoesNotTreatLeaseAsOnline(t *testing.T) {
	p := newPresenceTracker()
	now := time.Now().Add(-5 * time.Minute)
	p.observeNeighbor("aa", "dhcp", now)
	if p.status("aa", now).State != "unknown" {
		t.Fatal("lease is not liveness")
	}
	p.observeNeighbor("aa", "reachable", now)
	if p.status("aa", now).State != "online" {
		t.Fatal("reachable is online")
	}
	if p.status("aa", now.Add(4*time.Minute)).State != "unknown" {
		t.Fatal("stale source is unknown")
	}
	p.observeNeighbor("aa", "failed", now.Add(4*time.Minute))
	if p.status("aa", now.Add(4*time.Minute)).State != "offline" {
		t.Fatal("explicit failed evidence")
	}
	p.observeActivity("aa", now.Add(4*time.Minute))
	if p.status("aa", now.Add(4*time.Minute)).State != "online" {
		t.Fatal("traffic overrides failure")
	}
}
