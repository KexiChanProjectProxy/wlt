package main

import (
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestParseRouterNeighbors(t *testing.T) {
	got, err := parseRouterNeighbors(strings.NewReader("12:34:56:78:9a:bc\t192.168.31.2\n12:34:56:78:9a:bc\tfd00:1::2\n"))
	if err != nil || len(got) != 1 || len(got["12:34:56:78:9a:bc"]) != 2 {
		t.Fatalf("%v %v", got, err)
	}
	for _, s := range []string{"invalid 192.168.31.2", "ff:ff:ff:ff:ff:ff 192.168.31.2", "12:34:56:78:9a:bc invalid", "12:34:56:78:9a:bc 127.0.0.1"} {
		if _, err := parseRouterNeighbors(strings.NewReader(s)); err == nil {
			t.Fatalf("accepted %q", s)
		}
	}
}

func TestRouterReassignmentPreservesPolicies(t *testing.T) {
	cfg := testConfig(t)
	state := NewState()
	state.Set(&DeviceState{MAC: "12:34:56:78:9a:bc", IPv4s: []string{"192.168.31.2", "192.168.31.3"}, Policy: cfg.DefaultPolicy})
	s := NewServer(cfg, state, &nftStub{})
	s.removeReassignedAddresses(map[string]map[string]bool{"12:34:56:78:9a:bd": {"192.168.31.2": true}})
	old := state.Get("12:34:56:78:9a:bc")
	if old.Policy != cfg.DefaultPolicy || len(old.IPv4s) != 1 || old.IPv4s[0] != "192.168.31.3" {
		t.Fatalf("%+v", old)
	}
}

func TestRouterFeedHTTPAndFailure(t *testing.T) {
	feed := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { fmt.Fprintln(w, "12:34:56:78:9a:bc 192.168.31.2") }))
	defer feed.Close()
	cfg := testConfig(t)
	cfg.DiscoveryRouterURL = feed.URL
	s := NewServer(cfg, NewState(), &nftStub{})
	got, err := s.routerNeighbors()
	if err != nil || !got["12:34:56:78:9a:bc"]["192.168.31.2"] {
		t.Fatalf("%v %v", got, err)
	}
	feed.Close()
	if _, err = s.routerNeighbors(); err == nil {
		t.Fatal("missing router must fail, not synthesize devices")
	}
}

func TestPersonalPageUsesReassignedRouterAddress(t *testing.T) {
	restoreServerGlobals(t)
	lookupMACFunc = func(net.IP) (net.HardwareAddr, error) { return nil, fmt.Errorf("not in sidecar neighbor table") }
	lookupAllIPsFunc = func(net.HardwareAddr) ([]net.IP, []net.IP, error) { return nil, nil, nil }
	cfg := testConfig(t)
	state := NewState()
	state.Set(&DeviceState{MAC: "12:34:56:78:9a:bc", IPv4s: []string{"192.168.31.2"}, Policy: "direct"})
	state.Set(&DeviceState{MAC: "12:34:56:78:9a:bd", IPv4s: []string{"192.168.31.2"}, Policy: "proxy"})
	s := NewServer(cfg, state, &nftStub{})
	s.removeReassignedAddresses(map[string]map[string]bool{"12:34:56:78:9a:bd": {"192.168.31.2": true}})
	req := httptest.NewRequest(http.MethodGet, "/api/device", nil)
	req.RemoteAddr = "192.168.31.2:12345"
	rr := httptest.NewRecorder()
	s.ServeHTTP(rr, req)
	got := decodeDeviceResponse(t, rr)
	if rr.Code != http.StatusOK || got.MAC != "12:34:56:78:9a:bd" || got.Policy != "proxy" {
		t.Fatalf("status %d %+v", rr.Code, got)
	}
}
