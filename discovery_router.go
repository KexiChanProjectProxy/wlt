package main

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// The gateway has the complete ARP/NDP table when this daemon is a sidecar.
// Its read-only feed contains one MAC and IP per line, never policy changes.
func parseRouterNeighbors(r io.Reader) (map[string]map[string]bool, error) {
	found := make(map[string]map[string]bool)
	scan := bufio.NewScanner(io.LimitReader(r, 1<<20))
	rows := 0
	for scan.Scan() {
		fields := strings.Fields(scan.Text())
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		rows++
		if (len(fields) != 2 && len(fields) != 3) || rows > 4096 {
			return nil, fmt.Errorf("invalid router neighbor row")
		}
		mac, err := net.ParseMAC(fields[0])
		ip := net.ParseIP(fields[1])
		if err != nil || len(mac) != 6 || mac[0]&1 != 0 || mac.String() == "00:00:00:00:00:00" || ip == nil || ip.IsLoopback() || ip.IsMulticast() || ip.IsUnspecified() || ip.IsLinkLocalUnicast() {
			return nil, fmt.Errorf("invalid router neighbor address")
		}
		key := strings.ToLower(mac.String())
		if found[key] == nil {
			found[key] = make(map[string]bool)
		}
		found[key][ip.String()] = true
	}
	if err := scan.Err(); err != nil {
		return nil, err
	}
	return found, nil
}

func (s *Server) routerNeighbors() (map[string]map[string]bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.cfg.DiscoveryRouterURL, nil)
	if err != nil {
		return nil, err
	}
	// Use the configured LAN source directly, independent of process proxy vars.
	client := http.Client{Transport: &http.Transport{Proxy: nil}, Timeout: 5 * time.Second}
	defer client.CloseIdleConnections()
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("router discovery HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	found, err := parseRouterNeighbors(strings.NewReader(string(body)))
	if err != nil {
		return nil, err
	}
	scan := bufio.NewScanner(strings.NewReader(string(body)))
	observed := time.Time{}
	states := map[string][]string{}
	for scan.Scan() {
		f := strings.Fields(scan.Text())
		if len(f) == 3 && f[0] == "#" && f[1] == "timestamp" {
			stamp, e := strconv.ParseInt(f[2], 10, 64)
			if e != nil {
				return nil, e
			}
			observed = time.Unix(stamp, 0)
			continue
		}
		if len(f) == 3 && f[0] != "#" {
			states[strings.ToLower(f[0])] = append(states[strings.ToLower(f[0])], f[2])
		}
	}
	if !observed.IsZero() {
		if time.Since(observed) > 90*time.Second || time.Until(observed) > time.Minute {
			return nil, fmt.Errorf("stale gateway discovery snapshot")
		}
		for mac, values := range states {
			state := "failed"
			for _, v := range values {
				if v == "reachable" {
					state = "reachable"
					break
				}
				if v != "failed" {
					state = "unknown"
				}
			}
			s.presence.observeNeighbor(mac, state, observed)
		}
	}
	return found, nil
}

// DHCP reassignment must not leave the same address attached to an old MAC;
// otherwise state fallback can display or change the previous device's policy.
func (s *Server) removeReassignedAddresses(found map[string]map[string]bool) {
	owners := map[string]string{}
	for mac, ips := range found {
		for ip := range ips {
			if owner, ok := owners[ip]; ok && owner != mac {
				owners[ip] = ""
			} else if !ok {
				owners[ip] = mac
			}
		}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for _, existing := range s.state.All() {
		next := *existing
		filter := func(ips []string) []string {
			out := make([]string, 0, len(ips))
			for _, ip := range ips {
				if owner, ok := owners[ip]; ok && owner != "" && owner != existing.MAC {
					changed = true
					continue
				}
				out = append(out, ip)
			}
			return out
		}
		next.IPv4s = filter(existing.IPv4s)
		next.IPv6s = filter(existing.IPv6s)
		s.state.Set(&next)
	}
	if changed {
		if err := s.state.Save(s.cfg.StatePath); err != nil {
			log.Printf("discovery: save reassigned addresses: %v", err)
		}
	}
}
