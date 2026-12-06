package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEgressAggregationAndAccessControl(t *testing.T) {
	cfg := testAdminConfig(t)
	a := NewTrafficAgg(cfg, NewState())
	now := time.Now()
	a.history.add("aa", "singbox", 10, 20, now)
	a.history.add("bb", "direct", 30, 40, now)
	r := httptest.NewRecorder()
	a.ServeHTTP(r, httptest.NewRequest(http.MethodGet, "/api/v1/egress?mac=aa", nil))
	var out egressResponse
	if err := json.Unmarshal(r.Body.Bytes(), &out); err != nil {
		t.Fatal(err)
	}
	if got := out.Days[len(out.Days)-1].Categories; got["singbox"].Total != 30 || got["direct"].Total != 0 {
		t.Fatalf("leaked another device: %+v", got)
	}
	r = httptest.NewRecorder()
	a.ServeHTTP(r, httptest.NewRequest(http.MethodGet, "/api/v1/egress", nil))
	json.Unmarshal(r.Body.Bytes(), &out)
	if out.Days[len(out.Days)-1].Categories["direct"].Total != 70 {
		t.Fatal("network aggregate")
	}
	s := NewServer(cfg, NewState(), &nftStub{})
	for path, expected := range map[string]int{"/api/admin/egress": 401, "/api/egress?mac=bb": 400, "/api/egress?ip=192.0.2.1": 400} {
		r := httptest.NewRecorder()
		s.ServeHTTP(r, httptest.NewRequest(http.MethodGet, path, nil))
		if r.Code != expected {
			t.Fatalf("%s status=%d", path, r.Code)
		}
	}
}
