// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"net/http"
	"sort"
	"strings"
)

// Aparelhos, passkeys e contas do re-onboarding (S-0061, reonboard.md BK-O59, BK-O67). A tela lê a trilha de
// auditoria do gate (AuditDirs, tipos reonboard.*), onde o motor grava device_linked (aparelho provou a passkey), device_account e
// account_linked (login bem-sucedido gravado no conjunto), account_confirmed (código do e-mail da conta),
// role_access (exceção por função) e account_refused. Tudo vem em pseudônimo: hash da credencial, id do aparelho e
// pseudônimo da conta; a console nunca vê login nem e-mail. A liberação de mais contas por um período é uma mudança
// da política assinada (policy.reonboard.grants), feita na tela pela prévia de sempre: duas assinaturas.

var deviceEventTypes = map[string]bool{"device_linked": true, "device_account": true, "account_linked": true,
	"account_confirmed": true, "role_access": true, "account_refused": true, "device_diverted": true, "device_released": true,
	"grant_under_attack": true}

type passkeyView struct {
	Passkey  string            `json:"passkey"`
	Devices  []string          `json:"devices"`
	Accounts map[string]string `json:"accounts"` // pseudônimo da conta → como entrou (grant id, "code" ou "")
	Refused  int               `json:"refused"`
	Last     string            `json:"last"`
}

const maxDeviceEntries = 2000

func (s *Server) devicesView(w http.ResponseWriter, _ *http.Request, _ string) {
	var srcs []TrailSource
	for _, d := range s.cfg.AuditDirs {
		srcs = append(srcs, TrailSource{Dir: d})
	}
	if len(srcs) == 0 {
		writeJSON(w, http.StatusOK, map[string]interface{}{"configured": false})
		return
	}
	trails, err := ReadTrails(srcs, maxDeviceEntries)
	if err != nil {
		fail(w, http.StatusInternalServerError, "trail")
		return
	}
	byPk := map[string]*passkeyView{}
	get := func(pk string) *passkeyView {
		v := byPk[pk]
		if v == nil {
			v = &passkeyView{Passkey: pk, Devices: []string{}, Accounts: map[string]string{}}
			byPk[pk] = v
		}
		return v
	}
	events := []TrailEntry{}
	broken := false
	for _, t := range trails {
		broken = broken || t.BrokenAt != 0 || t.Error != ""
		for _, e := range t.Entries {
			e.Type = strings.TrimPrefix(e.Type, "reonboard.") // na trilha o tipo leva o prefixo do componente
			if !deviceEventTypes[e.Type] {
				continue
			}
			events = append(events, e)
			pk := e.Fields["cred"]
			if pk == "" {
				continue
			}
			v := get(pk)
			if e.TS > v.Last {
				v.Last = e.TS
			}
			if dev := e.Fields["device"]; dev != "" && !contains(v.Devices, dev) {
				v.Devices = append(v.Devices, dev)
			}
			acct := e.Fields["acct"]
			switch e.Type {
			case "device_account", "account_linked":
				if acct != "" && v.Accounts[acct] == "" {
					v.Accounts[acct] = e.Fields["grant"]
				}
			case "account_confirmed":
				if acct != "" {
					v.Accounts[acct] = "code"
				}
			case "account_refused":
				v.Refused++
			}
		}
	}
	out := make([]*passkeyView, 0, len(byPk))
	for _, v := range byPk {
		sort.Strings(v.Devices)
		out = append(out, v)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Last > out[j].Last })
	sort.Slice(events, func(i, j int) bool { return events[i].TS > events[j].TS })
	if len(events) > 200 {
		events = events[:200]
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"configured": true, "broken": broken, "passkeys": out, "events": events})
}

func contains(xs []string, x string) bool {
	for _, y := range xs {
		if y == x {
			return true
		}
	}
	return false
}
