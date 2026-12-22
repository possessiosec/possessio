// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package enroll

import (
	"net/url"
	"testing"
)

// BK-CD77: a senha do papel possessio_enroll vem de um arquivo, fora da URL; sem arquivo vale a da URL.
func TestPgConfigPasswordFromFileOverridesURL(t *testing.T) {
	u := (&url.URL{Scheme: "postgres", User: url.UserPassword("possessio_enroll", "daurl"), Host: "postgres:5432", Path: "/possessio",
		RawQuery: "sslmode=disable"}).String()
	cfg, err := pgConfig(u, "doarquivo")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.ConnConfig.Password != "doarquivo" || cfg.ConnConfig.User != "possessio_enroll" {
		t.Fatalf("senha %q usuário %q", cfg.ConnConfig.Password, cfg.ConnConfig.User)
	}
	cfg, err = pgConfig(u, "")
	if err != nil || cfg.ConnConfig.Password != "daurl" {
		t.Fatalf("sem arquivo: %v %q", err, cfg.ConnConfig.Password)
	}
	if _, err := pgConfig("::não é url", "x"); err == nil {
		t.Fatal("URL inválida aceita")
	}
}
