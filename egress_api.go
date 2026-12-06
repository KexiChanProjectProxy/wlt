package main

import (
	"net/http"
	"net/url"
	"strings"
	"time"
)

type egressResponse struct {
	Available       bool              `json:"available"`
	StartedAt       time.Time         `json:"started_at"`
	Days            []egressDaily     `json:"days"`
	EventsAvailable bool              `json:"events_available"`
	EventsError     string            `json:"events_error,omitempty"`
	DirectAvailable bool              `json:"direct_available"`
	Units           map[string]string `json:"units"`
}

func (a *trafficAgg) serveEgress(w http.ResponseWriter, r *http.Request) {
	a.mu.Lock()
	out := egressResponse{Available: true, StartedAt: a.history.StartedAt, Days: a.history.series(strings.ToLower(r.URL.Query().Get("mac")), time.Now()), EventsAvailable: a.eventsOK, EventsError: a.eventsError, DirectAvailable: !a.directLast.IsZero() && time.Since(a.directLast) < 90*time.Second, Units: map[string]string{"singbox": "application_bytes", "campus": "application_bytes", "direct": "application_and_router_ip_bytes", "wg": "ip_bytes", "unknown": "application_bytes"}}
	a.mu.Unlock()
	writeJSON(w, http.StatusOK, out)
}
func (s *Server) handleEgress(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if hasSelector(r.URL.Query().Get("mac"), r.URL.Query().Get("ip")) {
		writeError(w, http.StatusBadRequest, publicDeviceSelectorError)
		return
	}
	s.mu.Lock()
	target, err := s.resolveGetTarget(r)
	s.mu.Unlock()
	if err != nil || target == nil || target.mac == nil {
		writeError(w, http.StatusNotFound, "device not found")
		return
	}
	var out egressResponse
	if err := s.trafficGet(r.Context(), "/api/v1/egress", url.Values{"mac": {target.mac.String()}}, &out); err != nil {
		writeJSON(w, http.StatusOK, egressResponse{Days: []egressDaily{}})
		return
	}
	writeJSON(w, http.StatusOK, out)
}
func (s *Server) handleAdminEgress(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	if r.URL.Query().Get("mac") != "" {
		writeError(w, http.StatusBadRequest, "use IP selector")
		return
	}
	q := url.Values{}
	if ip := r.URL.Query().Get("ip"); ip != "" {
		s.mu.Lock()
		target, err := s.parseSelector("", ip)
		s.mu.Unlock()
		if err != nil || target == nil || target.mac == nil {
			writeError(w, http.StatusNotFound, "device not found")
			return
		}
		q.Set("mac", target.mac.String())
	}
	var out egressResponse
	if err := s.trafficGet(r.Context(), "/api/v1/egress", q, &out); err != nil {
		writeJSON(w, http.StatusOK, egressResponse{Days: []egressDaily{}})
		return
	}
	writeJSON(w, http.StatusOK, out)
}
