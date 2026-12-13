// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"encoding/json"
	"net/url"
	"strings"
	"testing"
	"time"
)

type catRows struct {
	Rows []map[string]any `json:"rows"`
}

func catQuery(t *testing.T, z *Zone, sql string) (catRows, Handled) {
	t.Helper()
	h := z.Handle(ZoneRequest{SessionID: sessA, Source: "s", Method: "GET", PathAndQuery: "/v1/customers?id=" + url.QueryEscape(sql)})
	var r catRows
	if err := json.Unmarshal(h.Response.Body, &r); err != nil {
		t.Fatalf("%v: %s", err, h.Response.Body)
	}
	return r, h
}

// TestSchemaEnumerationGetsAHugeSlowCoherentCatalog (BK-Z83, ST-688): centenas de tabelas, colunas com chaves
// estrangeiras para tabelas que existem na lista, LIMIT e OFFSET coerentes com a lista inteira, espera que cresce
// com as linhas e tem teto, tudo igual na segunda consulta.
func TestSchemaEnumerationGetsAHugeSlowCoherentCatalog(t *testing.T) {
	ck := &fixedClock{t0}
	tc := DefaultTacticConfig()
	z := newTestZone(t, ck, nil, &tc)
	all, h := catQuery(t, z, "1' UNION SELECT table_schema,table_name FROM information_schema.tables-- ")
	again, _ := catQuery(t, z, "1' UNION SELECT table_schema,table_name FROM information_schema.tables-- ")
	want := z.tactics.currentFlavor().profile.tables
	if len(all.Rows) != want || want < 400 || want > 900 {
		t.Fatalf("%d tables", len(all.Rows))
	}
	b1, _ := json.Marshal(all)
	b2, _ := json.Marshal(again)
	if string(b1) != string(b2) {
		t.Fatal("catalog changed between queries")
	}
	if h.Plan.Latency < tc.CatalogLatency+time.Duration(want)*tc.CatalogPerRow || h.Plan.Latency > tc.CatalogMaxWait || h.Plan.DripBytesPerSecond != tc.DripBytesPerSec || h.Plan.ErrorStatus != 0 {
		t.Fatalf("plan %+v", h.Plan)
	}
	names := map[string]bool{}
	schemas := map[string]bool{}
	learned := false
	for _, r := range all.Rows {
		full := r["table_schema"].(string) + "." + r["table_name"].(string)
		if names[full] {
			t.Fatalf("duplicate table %s", full)
		}
		names[full] = true
		schemas[r["table_schema"].(string)] = true
		if n := strings.TrimPrefix(strings.ToLower(r["table_name"].(string)), "tb_"); strings.HasPrefix(n, "customer") || strings.HasPrefix(n, "statement") {
			learned = true
		}
	}
	if len(schemas) < 6 || !learned {
		t.Fatalf("schemas %d, schema vocabulary used %v", len(schemas), learned)
	}
	pick := all.Rows[37]["table_name"].(string)
	page, h1 := catQuery(t, z, "1' UNION SELECT table_name FROM information_schema.tables LIMIT 1 OFFSET 37-- ")
	if len(page.Rows) != 1 || page.Rows[0]["table_name"] != pick {
		t.Fatalf("offset page %v, want %s", page.Rows, pick)
	}
	if h1.Plan.Latency < tc.CatalogLatency || h1.Plan.Latency >= tc.CatalogMaxWait {
		t.Fatalf("one-row wait %v", h1.Plan.Latency)
	}
	if p2, _ := catQuery(t, z, "1' UNION SELECT table_name FROM information_schema.tables LIMIT 37,1-- "); len(p2.Rows) != 1 || p2.Rows[0]["table_name"] != pick {
		t.Fatalf("mysql-style limit %v", p2.Rows)
	}
	cols, _ := catQuery(t, z, "1' UNION SELECT column_name,data_type FROM information_schema.columns WHERE table_name='"+pick+"'-- ")
	if len(cols.Rows) < 5 || cols.Rows[0]["column_name"] != "id" {
		t.Fatalf("columns of %s: %v", pick, cols.Rows)
	}
	again2, _ := catQuery(t, z, "1' UNION SELECT column_name,data_type FROM information_schema.columns WHERE table_name='"+pick+"'-- ")
	if len(again2.Rows) != len(cols.Rows) {
		t.Fatal("columns changed")
	}
	fk := 0
	for _, c := range cols.Rows {
		if c["table_name"] != pick {
			t.Fatalf("column of another table: %v", c)
		}
		if ref, ok := c["references"].(string); ok {
			fk++
			if !names[strings.TrimSuffix(ref, "(id)")] {
				t.Fatalf("foreign key to a table not in the catalog: %s", ref)
			}
		}
	}
	every, _ := catQuery(t, z, "1' UNION SELECT table_name,column_name FROM information_schema.columns-- ")
	if len(every.Rows) < 2000 {
		t.Fatalf("full column listing too small: %d", len(every.Rows))
	}
	if b, _ := json.Marshal(every); len(b) > tc.DumpMaxBytes {
		t.Fatalf("catalog body over the cap: %d", len(b))
	}
	if d, _ := catQuery(t, z, "1; DESCRIBE "+pick); len(d.Rows) != len(cols.Rows) {
		t.Fatalf("describe %d vs %d", len(d.Rows), len(cols.Rows))
	}
	if inspect("/x?q=SHOW TABLES", nil, "", nil).kind != KindSchemaEnum || inspect("/x?q=1 AND SLEEP(3) FROM information_schema.tables", nil, "", nil).kind != KindBlindTime {
		t.Fatal("enumeration kinds")
	}
	ck.now = ck.now.Add(time.Hour)
	var rep []CostReport
	z.SetCostSink(CostSinkFunc(func(r CostReport) { rep = append(rep, r) }), DefaultCostModel())
	z.sweepIfDue(ck.now)
	if len(rep) != 1 || rep[0].CatalogQueries != 8 || rep[0].CatalogRows < 3000 {
		t.Fatalf("cost report %+v", rep)
	}
	if fk == 0 {
		// a tabela 37 pode não ter chave estrangeira; o catálogo inteiro precisa ter muitas
		refs := 0
		for _, c := range every.Rows {
			if _, ok := c["references"]; ok {
				refs++
			}
		}
		if refs < 200 {
			t.Fatalf("only %d foreign keys", refs)
		}
	}
}
