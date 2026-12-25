// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"possessiosec.com/possessio/go/l7"
)

// L7 traffic limits (S-0029), read-only. The console reads the edge's Envoy
// configuration (-edge-config) and checks its possessio-l7 blocks against the
// profiles possessio-l7 renders, reads the posture layer the gate writes
// (-posture-root) and shows the limits in force for each posture. It never
// writes either file: when the blocks differ, it hands the admin the command
// that generates the edge again on the server.

type l7Bucket struct {
	Name      string `json:"name"`
	Burst     uint32 `json:"burst"`
	PerSecond uint32 `json:"per_second"`
}

type l7Profile struct {
	Buckets  []l7Bucket        `json:"buckets"`
	Breakers map[string]uint32 `json:"breakers"`
}

func l7ProfileView(p l7.Profile) l7Profile {
	return l7Profile{
		Buckets: []l7Bucket{
			{"listener", p.Listener.Burst, p.Listener.PerSecond},
			{"per_ip", p.PerIP.Burst, p.PerIP.PerSecond},
			{"per_cert", p.PerCert.Burst, p.PerCert.PerSecond},
			{"sensitive", p.Sensitive.Burst, p.Sensitive.PerSecond},
			{"unknown", p.Unknown.Burst, p.Unknown.PerSecond},
			{"per_device", p.PerDevice.Burst, p.PerDevice.PerSecond},
		},
		Breakers: map[string]uint32{
			"max_connections":      p.Backend.MaxConnections,
			"max_pending_requests": p.Backend.MaxPendingRequests,
			"max_requests":         p.Backend.MaxRequests,
			"max_retries":          p.Backend.MaxRetries,
		},
	}
}

// readPostureLayer returns the keys of the posture layer the gate applied (nil when unreadable).
func readPostureLayer(rootDir string) map[string]string {
	root, err := os.OpenRoot(filepath.Clean(rootDir))
	if err != nil {
		return nil
	}
	defer func() { _ = root.Close() }() // só leitura
	dir := filepath.Join("current", "envoy")
	keys := []string{l7.ParanoiaKey}
	for _, f := range []string{"max_connections", "max_pending_requests", "max_requests", "max_retries"} {
		keys = append(keys, "circuit_breakers."+l7.BackendCluster+".default."+f)
	}
	out := map[string]string{}
	for _, k := range keys {
		// Envoy's disk layer: each dot of the key is a folder.
		b, err := root.ReadFile(filepath.Join(append([]string{dir}, strings.Split(k, ".")...)...))
		if err == nil && len(b) <= 32 {
			out[k] = strings.TrimSpace(string(b))
		}
	}
	return out
}

func (s *Server) l7View(w http.ResponseWriter, r *http.Request, op string) {
	normal, paranoia := l7.Reference(l7.Normal), l7.Reference(l7.Paranoia)
	out := map[string]interface{}{
		"edge_config":  s.cfg.EdgeConfig != "",
		"posture_root": s.cfg.PostureRoot != "",
		"posture":      "unknown",
		"normal":       l7ProfileView(normal),
		"paranoia":     l7ProfileView(paranoia),
		// The edge is generated from apps.env; a block that differs was edited by hand.
		"render_command": "sudo deploy/container/apps.sh refresh /etc/possessio/apps.env",
	}
	if s.cfg.EdgeConfig != "" {
		raw, err := readCapped(s.cfg.EdgeConfig, 4<<20)
		switch {
		case err != nil:
			out["edge_status"] = "unreadable"
		default:
			blocks, err := checkEdgeBlocks(string(raw), normal, paranoia)
			if err != nil {
				out["edge_status"], out["edge_error"] = "differs", err.Error()
				break
			}
			present := map[string]bool{}
			out["edge_status"] = "matches"
			for _, b := range blocks {
				present[b.Name] = b.Present
				if b.Present && !b.Matches {
					out["edge_status"] = "differs"
				}
			}
			out["blocks"] = blocks
			// Token buckets live in pre-auth and post-auth, the breakers in backend-breakers.
			out["buckets_in_edge"] = present["pre-auth"] && present["post-auth"]
			out["breakers_in_edge"] = present["backend-breakers"]
		}
	}
	if s.cfg.PostureRoot != "" {
		if layer := readPostureLayer(s.cfg.PostureRoot); layer != nil {
			switch layer[l7.ParanoiaKey] {
			case "100":
				out["posture"] = "paranoia"
			case "0":
				out["posture"] = "normal"
			}
			applied := map[string]string{}
			for k, v := range layer {
				if k != l7.ParanoiaKey {
					applied[strings.TrimPrefix(k, "circuit_breakers."+l7.BackendCluster+".default.")] = v
				}
			}
			out["applied_breakers"] = applied
		}
	}
	if lim := readL7Limited(s.cfg.SupportSpool); lim != nil {
		// Client addresses are personal data: only an admin sees which ones; the counts are for everyone.
		if s.ops.roleOf(op) != RoleAdmin {
			lim.Top, lim.TopHidden = []l7Source{}, len(lim.Top) > 0
		}
		out["limited"] = lim
	}
	out["read_at"] = s.cfg.Now().UTC().Format(time.RFC3339)
	writeJSON(w, http.StatusOK, out)
}

// l7Block is one possessio-l7 region of the edge configuration.
type l7Block struct {
	Name    string `json:"name"`
	Present bool   `json:"present"`
	Matches bool   `json:"matches"`
}

// checkEdgeBlocks compares every possessio-l7 block of the edge configuration
// with what possessio-l7 renders for the profiles, ignoring the indentation
// (the installed edge carries the blocks at its own depth, as
// go/l7/production_test.go checks), and lists the blocks that are missing.
func checkEdgeBlocks(text string, normal, paranoia l7.Profile) ([]l7Block, error) {
	want, err := l7.Render(normal, paranoia)
	if err != nil {
		return nil, err
	}
	got := map[string]bool{}
	lines := strings.Split(text, "\n")
	for i := 0; i < len(lines); i++ {
		name, ok := strings.CutPrefix(strings.TrimSpace(lines[i]), "# possessio-l7:begin ")
		if !ok {
			continue
		}
		w, known := want[name]
		if !known {
			return nil, fmt.Errorf("unknown block %s", name)
		}
		var body []string
		j := i + 1
		for ; j < len(lines) && strings.TrimSpace(lines[j]) != "# possessio-l7:end "+name; j++ {
			body = append(body, lines[j])
		}
		if j == len(lines) {
			return nil, fmt.Errorf("block %s is not closed", name)
		}
		got[name] = dedentLines(body) == dedentLines(strings.Split(strings.TrimRight(w, "\n"), "\n"))
		i = j
	}
	if len(got) == 0 {
		return nil, errors.New("no possessio-l7 block")
	}
	out := make([]l7Block, 0, len(l7.BlockNames))
	for _, n := range l7.BlockNames {
		m, present := got[n]
		out = append(out, l7Block{Name: n, Present: present, Matches: m})
	}
	return out, nil
}

// dedentLines removes the common indentation of the non-empty lines and the trailing empty ones.
func dedentLines(lines []string) string {
	for len(lines) > 0 && strings.TrimSpace(lines[len(lines)-1]) == "" {
		lines = lines[:len(lines)-1]
	}
	min := -1
	for _, l := range lines {
		if strings.TrimSpace(l) == "" {
			continue
		}
		if n := len(l) - len(strings.TrimLeft(l, " ")); min < 0 || n < min {
			min = n
		}
	}
	out := make([]string, len(lines))
	for i, l := range lines {
		if len(l) >= min && min > 0 {
			l = l[min:]
		}
		out[i] = strings.TrimRight(l, " ")
	}
	return strings.Join(out, "\n")
}
