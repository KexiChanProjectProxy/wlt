package main

import (
	"encoding/json"
	"fmt"
	"os"
)

type Policy struct {
	Name        string `json:"name"`
	Mark        uint32 `json:"mark"`
	Description string `json:"description"`
}

type Config struct {
	TrafficEventsURL          string            `json:"traffic_events_url"`
	TrafficEventsSecret       string            `json:"traffic_events_secret,omitempty"`
	TrafficOutboundCategories map[string]string `json:"traffic_outbound_categories"`
	TrafficDirectURL          string            `json:"traffic_direct_url"`

	Listen        string   `json:"listen"`
	TableName     string   `json:"table_name"`
	ChainName     string   `json:"chain_name"`
	LanInterfaces []string `json:"lan_interfaces"`
	CreateTable   bool     `json:"create_table"`
	ChainPriority int32    `json:"chain_priority"`
	CleanupOnExit bool     `json:"cleanup_on_exit"`
	StatePath     string   `json:"state_path"`
	AdminPSK      string   `json:"admin_psk"`
	DefaultPolicy string   `json:"default_policy"`
	Policies      []Policy `json:"policies"`
	TrafficAPIURL string   `json:"traffic_api_url"`

	// Built-in traffic aggregator and passive discovery.  The aggregator
	// listens on loopback only and keeps the old traffic-count API shape so
	// the embedded UI does not need a second process.
	TrafficListen            string   `json:"traffic_listen"`
	TrafficRouterURL         string   `json:"traffic_router_url"`
	TrafficClashURL          string   `json:"traffic_clash_url"`
	TrafficStatePath         string   `json:"traffic_state_path"`
	TrafficLanInterface      string   `json:"traffic_lan_interface"`
	TrafficWGInterface       string   `json:"traffic_wg_interface"`
	TrafficWG4CIDRs          []string `json:"traffic_wg4_cidrs"`
	TrafficWG6CIDRs          []string `json:"traffic_wg6_cidrs"`
	TrafficAccountTable      string   `json:"traffic_account_table"`
	DiscoveryRouterURL       string   `json:"discovery_router_url"`
	DiscoveryIntervalSeconds int      `json:"discovery_interval_seconds"`
}

func LoadConfig(path string) (*Config, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open config: %w", err)
	}
	defer f.Close()

	var cfg Config
	if err := json.NewDecoder(f).Decode(&cfg); err != nil {
		return nil, fmt.Errorf("decode config: %w", err)
	}
	cfg.applyDefaults()

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return &cfg, nil
}

func (c *Config) applyDefaults() {
	if c.TrafficListen == "" {
		c.TrafficListen = "127.0.0.1:8081"
	}
	if c.TrafficAPIURL == "" {
		c.TrafficAPIURL = "http://127.0.0.1:8081"
	}
	if c.TrafficRouterURL == "" {
		c.TrafficRouterURL = "http://192.168.31.1:18081"
	}
	if c.TrafficClashURL == "" {
		c.TrafficClashURL = "http://127.0.0.1:9090"
	}
	if c.TrafficStatePath == "" {
		c.TrafficStatePath = "/var/lib/wlt/traffic-state.json"
	}
	if c.TrafficAccountTable == "" {
		c.TrafficAccountTable = "wlt_acct"
	}
	if c.DiscoveryIntervalSeconds <= 0 {
		c.DiscoveryIntervalSeconds = 60
	}
}

func (c *Config) Validate() error {
	for _, category := range c.TrafficOutboundCategories {
		if category != "singbox" && category != "direct" && category != "wg" && category != "campus" && category != "unknown" {
			return fmt.Errorf("invalid traffic outbound category: %q", category)
		}
	}
	if c.Listen == "" {
		return fmt.Errorf("listen address is required")
	}
	if c.TableName == "" {
		return fmt.Errorf("table_name is required")
	}
	if c.ChainName == "" {
		return fmt.Errorf("chain_name is required")
	}

	if len(c.LanInterfaces) == 0 {
		return fmt.Errorf("lan_interfaces must be non-empty")
	}

	if len(c.Policies) == 0 {
		return fmt.Errorf("at least one policy is required")
	}

	names := make(map[string]bool)
	marks := make(map[uint32]bool)
	for _, p := range c.Policies {
		if p.Name == "" {
			return fmt.Errorf("policy name is required")
		}
		if names[p.Name] {
			return fmt.Errorf("duplicate policy name: %s", p.Name)
		}
		names[p.Name] = true

		if p.Mark == 0 {
			return fmt.Errorf("policy mark must be non-zero for policy %q", p.Name)
		}
		if marks[p.Mark] {
			return fmt.Errorf("duplicate policy mark: %d", p.Mark)
		}
		marks[p.Mark] = true
	}

	if !names[c.DefaultPolicy] {
		return fmt.Errorf("default_policy %q not found in policies", c.DefaultPolicy)
	}

	return nil
}

func (c *Config) PolicyByName(name string) *Policy {
	for i := range c.Policies {
		if c.Policies[i].Name == name {
			return &c.Policies[i]
		}
	}
	return nil
}
