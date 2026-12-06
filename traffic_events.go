package main

import (
	"bytes"
	"context"
	"encoding/binary"
	"fmt"
	"google.golang.org/protobuf/encoding/protowire"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"time"
)

// Minimal reader for the native 1.14 StartedService connection event protocol.
// Unknown protobuf fields are skipped; framing/truncation fails the stream so
// reconnect obtains cumulative active/closed totals rather than guessing bytes.
type nativeConnection struct {
	ID, Source, Outbound, OutboundType string
	Up, Down                           uint64
	CreatedAt, ClosedAt                time.Time
	MAC, Category                      string
}
type nativeEvent struct {
	Type       uint64
	ID         string
	Connection *nativeConnection
	Up, Down   uint64
	ClosedAt   time.Time
}
type protoField struct {
	Number protowire.Number
	Bytes  []byte
	Varint uint64
}

func readProto(b []byte) ([]protoField, error) {
	var out []protoField
	for len(b) > 0 {
		n, t, k := protowire.ConsumeTag(b)
		if k < 0 {
			return nil, protowire.ParseError(k)
		}
		b = b[k:]
		f := protoField{Number: n}
		switch t {
		case protowire.BytesType:
			v, k := protowire.ConsumeBytes(b)
			if k < 0 {
				return nil, protowire.ParseError(k)
			}
			f.Bytes = v
			b = b[k:]
		case protowire.VarintType:
			v, k := protowire.ConsumeVarint(b)
			if k < 0 {
				return nil, protowire.ParseError(k)
			}
			f.Varint = v
			b = b[k:]
		default:
			k := protowire.ConsumeFieldValue(n, t, b)
			if k < 0 {
				return nil, protowire.ParseError(k)
			}
			b = b[k:]
		}
		out = append(out, f)
	}
	return out, nil
}
func decodeNativeConnection(b []byte) (*nativeConnection, error) {
	fields, err := readProto(b)
	if err != nil {
		return nil, err
	}
	c := &nativeConnection{}
	for _, f := range fields {
		switch f.Number {
		case 1:
			c.ID = string(f.Bytes)
		case 6:
			c.Source = string(f.Bytes)
		case 12:
			if f.Varint > 0 {
				c.CreatedAt = time.UnixMilli(int64(f.Varint))
			}
		case 13:
			if f.Varint > 0 {
				c.ClosedAt = time.UnixMilli(int64(f.Varint))
			}
		case 16:
			c.Up = f.Varint
		case 17:
			c.Down = f.Varint
		case 19:
			c.Outbound = string(f.Bytes)
		case 20:
			c.OutboundType = string(f.Bytes)
		}
	}
	return c, nil
}
func decodeNativeEvents(b []byte) (events []nativeEvent, reset bool, err error) {
	fields, err := readProto(b)
	if err != nil {
		return nil, false, err
	}
	for _, field := range fields {
		if field.Number == 2 {
			reset = field.Varint != 0
		}
		if field.Number != 1 {
			continue
		}
		fs, e := readProto(field.Bytes)
		if e != nil {
			return nil, false, e
		}
		v := nativeEvent{}
		for _, f := range fs {
			switch f.Number {
			case 1:
				v.Type = f.Varint
			case 2:
				v.ID = string(f.Bytes)
			case 3:
				v.Connection, e = decodeNativeConnection(f.Bytes)
				if e != nil {
					return nil, false, e
				}
			case 4:
				v.Up = f.Varint
			case 5:
				v.Down = f.Varint
			case 6:
				if f.Varint > 0 {
					v.ClosedAt = time.UnixMilli(int64(f.Varint))
				}
			}
		}
		events = append(events, v)
	}
	return
}
func classifyEgress(tag, kind string, mapping map[string]string) string {
	if category := mapping[tag]; category != "" {
		return category
	}
	switch kind {
	case "direct":
		return "direct"
	case "anytls", "hysteria2", "hysteria", "shadowsocks", "socks", "http", "trojan", "vless", "vmess", "tuic", "naive", "ssh", "tor":
		return "singbox"
	case "wireguard":
		return "wg"
	}
	return "unknown"
}
func (a *trafficAgg) applyNativeEvents(events []nativeEvent, conns map[string]*nativeConnection, now time.Time) {
	a.mu.Lock()
	defer a.mu.Unlock()
	for _, e := range events {
		c := conns[e.ID]
		if e.Connection != nil {
			next := e.Connection
			if c != nil {
				next.MAC = c.MAC
				next.Category = c.Category
			}
			c = next
			c.Category = classifyEgress(c.Outbound, c.OutboundType, a.cfg.TrafficOutboundCategories)
			conns[e.ID] = c
		} else if c != nil {
			c.Up += e.Up
			c.Down += e.Down
		}
		if c == nil {
			continue
		}
		if c.MAC == "" {
			ip, _, err := net.SplitHostPort(c.Source)
			if err == nil {
				if a.sourceMACLookup != nil {
					if mac, e := a.sourceMACLookup(net.ParseIP(ip)); e == nil {
						c.MAC = strings.ToLower(mac.String())
					}
				}
				if c.MAC == "" {
					c.MAC = a.ip2mac[ip]
				}
			}
		}
		if !e.ClosedAt.IsZero() {
			c.ClosedAt = e.ClosedAt
		}
		if c.MAC == "" {
			if e.Type == 2 {
				delete(conns, e.ID)
			}
			continue
		}
		old, hadOffset := a.history.Connections[c.ID]
		if old.MAC != "" {
			c.MAC = old.MAC
			c.Category = old.Category
		}
		a.history.observe(egressConnection{ID: c.ID, MAC: c.MAC, Category: c.Category, Up: c.Up, Down: c.Down, CreatedAt: c.CreatedAt, ClosedAt: c.ClosedAt}, now)
		if (e.Type == 1 || e.Type == 2) && (hadOffset || !c.CreatedAt.Before(a.history.StartedAt)) && (c.Up > old.Up || c.Down > old.Down) {
			activityAt := now
			if e.Type == 0 {
				activityAt = c.CreatedAt
			}
			if !c.ClosedAt.IsZero() {
				activityAt = c.ClosedAt
			}
			a.presence.observeActivity(c.MAC, activityAt)
		}
		if e.Type == 2 || !c.ClosedAt.IsZero() {
			delete(conns, e.ID)
		}
	}
}
func (a *trafficAgg) consumeEvents(ctx context.Context) error {
	payload := protowire.AppendTag(nil, 1, protowire.VarintType)
	payload = protowire.AppendVarint(payload, uint64(time.Second))
	frame := make([]byte, 5)
	binary.BigEndian.PutUint32(frame[1:], uint32(len(payload)))
	frame = append(frame, payload...)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(a.cfg.TrafficEventsURL, "/")+"/daemon.StartedService/SubscribeConnections", bytes.NewReader(frame))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/grpc-web+proto")
	req.Header.Set("X-Grpc-Web", "1")
	if a.cfg.TrafficEventsSecret != "" {
		req.Header.Set("Authorization", "Bearer "+a.cfg.TrafficEventsSecret)
	}
	transport := &http.Transport{Proxy: nil, ResponseHeaderTimeout: 8 * time.Second}
	defer transport.CloseIdleConnections()
	client := http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return fmt.Errorf("events HTTP %d", resp.StatusCode)
	}
	connections := map[string]*nativeConnection{}
	for {
		header := make([]byte, 5)
		if _, err := io.ReadFull(resp.Body, header); err != nil {
			return err
		}
		size := binary.BigEndian.Uint32(header[1:])
		if size > 16<<20 {
			return fmt.Errorf("event frame too large")
		}
		body := make([]byte, size)
		if _, err := io.ReadFull(resp.Body, body); err != nil {
			return err
		}
		if header[0]&0x80 != 0 {
			return fmt.Errorf("event stream ended: %s", strings.TrimSpace(string(body)))
		}
		if header[0] != 0 {
			return fmt.Errorf("unsupported compressed event frame")
		}
		events, reset, err := decodeNativeEvents(body)
		if err != nil {
			return err
		}
		if reset {
			connections = map[string]*nativeConnection{}
		}
		a.applyNativeEvents(events, connections, time.Now())
		a.mu.Lock()
		if reset {
			for id, offset := range a.history.Connections {
				if offset.ClosedAt.IsZero() && connections[id] == nil {
					offset.ClosedAt = time.Now()
					a.history.Connections[id] = offset
				}
			}
		}
		a.eventsOK = true
		a.eventsError = ""
		a.mu.Unlock()
	}
}
func (a *trafficAgg) eventsLoop(ctx context.Context) {
	for {
		err := a.consumeEvents(ctx)
		a.mu.Lock()
		a.eventsOK = false
		if err != nil {
			a.eventsError = err.Error()
		}
		a.mu.Unlock()
		if ctx.Err() != nil {
			return
		}
		log.Printf("traffic events disconnected: %v", err)
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}
