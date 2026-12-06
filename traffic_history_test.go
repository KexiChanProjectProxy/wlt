package main

import (
	"encoding/json"
	"testing"
	"time"
)

func TestEgressReplayRolloverAndRestore(t *testing.T) {
	start := time.Date(2026, 12, 6, 15, 59, 55, 0, time.UTC)
	h := newEgressHistory(start)
	c := egressConnection{ID: "one", MAC: "aa", Category: "singbox", CreatedAt: start.Add(time.Second), Up: 100, Down: 200}
	h.observe(c, start.Add(2*time.Second))
	h.observe(c, start.Add(3*time.Second))
	c.Up = 130
	c.Down = 260
	h.observe(c, start.Add(6*time.Second))
	b, _ := json.Marshal(h)
	var restored egressHistory
	if err := json.Unmarshal(b, &restored); err != nil {
		t.Fatal(err)
	}
	restored.observe(c, start.Add(7*time.Second))
	if got := restored.Days["2026-12-06"]["aa"]["singbox"]; got.Up != 100 || got.Down != 200 {
		t.Fatalf("first day %+v", got)
	}
	if got := restored.Days["2026-12-07"]["aa"]["singbox"]; got.Up != 30 || got.Down != 60 {
		t.Fatalf("new day %+v", got)
	}
}
func TestEgressPreexistingBaselineAndRetention(t *testing.T) {
	now := time.Now()
	h := newEgressHistory(now)
	c := egressConnection{ID: "old", MAC: "aa", Category: "direct", CreatedAt: now.Add(-time.Hour), Up: 100, Down: 200}
	h.observe(c, now)
	c.Down += 50
	h.observe(c, now.Add(time.Second))
	if h.Days[dayCST(now)]["aa"]["direct"].Down != 50 {
		t.Fatal("counted pre-cutover bytes")
	}
	h.add("aa", "wg", 2, 3, now.AddDate(0, 0, -91))
	h.prune(now)
	if len(h.Days) != 1 {
		t.Fatalf("retention %v", h.Days)
	}
}
