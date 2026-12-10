// Package config holds the wire types shared by the control plane and the edge,
// so the edge never has to import control-plane code.
package config

import "time"

type App struct {
	Hostname  string `json:"hostname"`
	OriginURL string `json:"origin_url,omitempty"` // Phase 1: direct origin
	TunnelID  string `json:"tunnel_id,omitempty"`  // Phase 2: routed via tunnel
}

type Snapshot struct {
	Version  int64     `json:"version"`
	IssuedAt time.Time `json:"issued_at"`
	Apps     []App     `json:"apps"`
}
