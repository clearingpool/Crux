package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
)

type Config struct {
	Mode         string   `json:"mode"`
	ExcludeImage []string `json:"exclude_image"`
	Rules        []Rule   `json:"rules"`
}
type Rule struct {
	Name            string   `json:"name"`
	PathPrefix      []string `json:"path_prefix,omitempty"`
	ParentImage     []string `json:"parent_image,omitempty"`
	CmdlineContains []string `json:"cmdline_contains,omitempty"`
	Action          string   `json:"action"`
}

func LoadConfig() (*Config, error) {
	paths := []string{"/etc/crux/config.json", "config.json"}

	var data []byte
	var err error

	for _, p := range paths {
		data, err = os.ReadFile(p)
		if err == nil {
			break
		}
	}

	if err != nil {
		return nil, fmt.Errorf("config.json not found: %v", err)
	}

	var cfg Config
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&cfg); err != nil {
		return nil, fmt.Errorf("json parse error: %v", err)
	}

	return &cfg, nil
}
