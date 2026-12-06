package main

import (
	"google.golang.org/protobuf/encoding/protowire"
	"net"
	"testing"
	"time"
)

func pbString(b []byte, n protowire.Number, s string) []byte {
	return protowire.AppendString(protowire.AppendTag(b, n, protowire.BytesType), s)
}
func pbNumber(b []byte, n protowire.Number, v uint64) []byte {
	return protowire.AppendVarint(protowire.AppendTag(b, n, protowire.VarintType), v)
}
func TestNativeCompletedShortConnectionAndReplay(t *testing.T) {
	now := time.Now()
	a := NewTrafficAgg(testConfig(t), NewState())
	a.ip2mac["192.0.2.1"] = "aa"
	c := pbString(nil, 1, "short")
	c = pbString(c, 6, "192.0.2.1:1234")
	c = pbNumber(c, 12, uint64(now.Add(time.Second).UnixMilli()))
	c = pbNumber(c, 13, uint64(now.Add(2*time.Second).UnixMilli()))
	c = pbNumber(c, 16, 123)
	c = pbNumber(c, 17, 987)
	c = pbString(c, 19, "proxy")
	c = pbString(c, 20, "anytls")
	event := pbNumber(nil, 1, 2)
	event = pbString(event, 2, "short")
	event = protowire.AppendBytes(protowire.AppendTag(event, 3, protowire.BytesType), c)
	frame := protowire.AppendBytes(protowire.AppendTag(nil, 1, protowire.BytesType), event)
	frame = pbNumber(frame, 99, 4)
	events, _, err := decodeNativeEvents(frame)
	if err != nil {
		t.Fatal(err)
	}
	conns := map[string]*nativeConnection{}
	a.applyNativeEvents(events, conns, now.Add(3*time.Second))
	a.applyNativeEvents(events, conns, now.Add(4*time.Second))
	got := a.history.Days[dayCST(now)]["aa"]["singbox"]
	if got.Up != 123 || got.Down != 987 {
		t.Fatalf("short connection lost/duplicated %+v", got)
	}
	if _, _, err := decodeNativeEvents([]byte{0x0a, 0xff}); err == nil {
		t.Fatal("accepted truncated frame")
	}
}
func TestActualOutboundClassification(t *testing.T) {
	if classifyEgress("gravity", "direct", map[string]string{"gravity": "campus"}) != "campus" {
		t.Fatal("campus")
	}
	if classifyEgress("direct", "direct", nil) != "direct" {
		t.Fatal("direct was counted as proxy")
	}
	if classifyEgress("mystery", "loadbalance", nil) != "unknown" {
		t.Fatal("unknown must not fabricate proxy category")
	}
}

func TestReplayDoesNotMarkOfflineDeviceOnline(t *testing.T) {
	now := time.Now()
	a := NewTrafficAgg(testConfig(t), NewState())
	a.ip2mac["192.0.2.1"] = "aa"
	c := &nativeConnection{ID: "history", Source: "192.0.2.1:1", CreatedAt: now.Add(-time.Hour), ClosedAt: now.Add(-10 * time.Minute), Up: 100, Down: 200, OutboundType: "anytls"}
	a.applyNativeEvents([]nativeEvent{{ID: c.ID, Connection: c}}, map[string]*nativeConnection{}, now)
	if a.presence.status("aa", now).State == "online" {
		t.Fatal("historical replay is not current traffic")
	}
}
func TestLateMACAndCloseWithoutFullMetadata(t *testing.T) {
	now := time.Now()
	a := NewTrafficAgg(testConfig(t), NewState())
	a.sourceMACLookup = nil
	c := &nativeConnection{ID: "late", Source: "192.0.2.1:1", CreatedAt: now.Add(time.Second), OutboundType: "anytls"}
	conns := map[string]*nativeConnection{}
	a.applyNativeEvents([]nativeEvent{{ID: c.ID, Connection: c}}, conns, now.Add(time.Second))
	a.ip2mac["192.0.2.1"] = "aa"
	a.applyNativeEvents([]nativeEvent{{Type: 1, ID: c.ID, Up: 12, Down: 34}}, conns, now.Add(2*time.Second))
	if got := a.history.Days[dayCST(now)]["aa"]["singbox"]; got.Up != 12 || got.Down != 34 {
		t.Fatalf("late MAC lost accounting %+v", got)
	}
	a.applyNativeEvents([]nativeEvent{{Type: 2, ID: c.ID, ClosedAt: now.Add(3 * time.Second)}}, conns, now.Add(3*time.Second))
	if a.history.Connections[c.ID].ClosedAt.IsZero() {
		t.Fatal("closed offset leaked")
	}
}
func TestInitialRecentlyClosedBaselineIsNotCurrentActivity(t *testing.T) {
	now := time.Now()
	a := NewTrafficAgg(testConfig(t), NewState())
	a.ip2mac["192.0.2.1"] = "aa"
	c := &nativeConnection{ID: "old", Source: "192.0.2.1:1", CreatedAt: now.Add(-time.Hour), ClosedAt: now.Add(-time.Second), Up: 100, Down: 200, OutboundType: "anytls"}
	a.applyNativeEvents([]nativeEvent{{ID: c.ID, Connection: c}}, map[string]*nativeConnection{}, now)
	if a.presence.status("aa", now).State == "online" {
		t.Fatal("closed baseline is not evidence of recent traffic")
	}
}

func TestFreshNeighborWinsOverStaleIPMapping(t *testing.T) {
	now := time.Now()
	a := NewTrafficAgg(testConfig(t), NewState())
	a.ip2mac["192.0.2.1"] = "old"
	a.sourceMACLookup = func(net.IP) (net.HardwareAddr, error) { return net.ParseMAC("02:00:00:00:00:22") }
	c := &nativeConnection{ID: "new-owner", Source: "192.0.2.1:1", CreatedAt: now.Add(time.Second), Up: 12, Down: 34, OutboundType: "anytls"}
	a.applyNativeEvents([]nativeEvent{{ID: c.ID, Connection: c}}, map[string]*nativeConnection{}, now.Add(time.Second))
	if got := a.history.Days[dayCST(now)]["02:00:00:00:00:22"]["singbox"]; got.Up != 12 || got.Down != 34 {
		t.Fatalf("new owner %+v", got)
	}
}
