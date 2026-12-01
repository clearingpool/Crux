package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

type Config struct {
	ExcludeImage []string `json:"exclude_image"`
	Rules        []Rule   `json:"rules"`
}
type Rule struct {
	Name            string   `json:"name"`
	PathPrefix      []string `json:"path_prefix,omitempty"`
	ParentComm      []string `json:"parent_comm,omitempty"`
	TargetComm      []string `json:"target_comm,omitempty"`
	CmdlineContains []string `json:"cmdline_contains,omitempty"`
	Action          string   `json:"action"`
}

func LoadConfig() (*Config, error) {
	path := "/etc/crux/config.json"

	var data []byte
	var err error
	data, err = os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("config.json not found: %v", err)
	}

	var cfg Config
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("json parse error: %v", err)
	}
	for i, r := range cfg.Rules {
		if r.Action != "kill" && r.Action != "log" {
			return nil, fmt.Errorf("rule %d (%s): invalid action %q (must be 'kill' or 'log')", i, r.Name, r.Action)
		}
	}

	return &cfg, nil
}
