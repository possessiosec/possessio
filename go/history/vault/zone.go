// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package vault

import (
	"sort"
	"strings"

	"possessiosec.com/possessio/go/deceive/zone"
)

// ZoneRecorder liga o cofre ao servidor da zona de engano (zone.StartRecording, BK-EV01). Erro de gravação (teto,
// disco) fica contado no cofre e nunca muda a resposta ao atacante. O pedido passa por Redact dentro de Vault.Record
// (BK-EV09).
type ZoneRecorder struct{ V *Vault }

// Record implementa zone.Recorder.
func (z ZoneRecorder) Record(session string, req zone.RecordedRequest, resp zone.FakeResponse) {
	names := make([]string, 0, len(resp.Headers))
	for k := range resp.Headers {
		names = append(names, k)
	}
	sort.Strings(names)
	hs := make([][2]string, 0, len(names))
	for _, k := range names {
		hs = append(hs, [2]string{strings.ToLower(k), resp.Headers[k]})
	}
	_ = z.V.Record(session, Record{At: req.At, Method: req.Method, Target: req.Target, ReqHeaders: req.Headers, ReqBody: req.Body,
		ReqTruncated: req.Truncated, Status: resp.Status, RespHeaders: hs, RespBody: resp.Body})
}
