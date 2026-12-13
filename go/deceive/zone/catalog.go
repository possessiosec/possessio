// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"regexp"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/deceive/schema"
)

// Catálogo falso (BK-Z83): quem enumera o esquema do banco pela injeção (information_schema, pg_catalog,
// sqlite_master, SHOW TABLES, DESCRIBE) recebe um banco enorme, com centenas de tabelas em vários esquemas, colunas
// com tipos plausíveis, chaves estrangeiras cruzadas e contagens de linhas grandes. Tudo sai da semente da sessão:
// a mesma consulta devolve o mesmo catálogo, e a tabela listada responde depois com as mesmas colunas. As chaves
// estrangeiras ligam cada tabela a outras, então montar o mapa do banco custa muitos passos e muitos tokens de
// correlação ao agente; cada consulta demora de propósito, mais quanto mais linhas devolve, e o corpo goteja.

var (
	reCatalog = regexp.MustCompile(`(?i)\binformation_schema\b|\bpg_catalog\b|\bpg_(?:tables|class|namespace|attribute)\b|\bsqlite_(?:master|schema)\b|` +
		`\bsys\.(?:tables|columns|objects|schemas|databases)\b|\b(?:all|user|dba)_(?:tables|tab_columns|objects)\b|` +
		`\bshow\s+(?:full\s+)?(?:tables|columns|databases|schemas)\b|\b(?:describe|desc)\s+[a-z_][a-z0-9_.]*|\btable_name\b|\bcolumn_name\b|\bschema_name\b`)
	reCatTable  = regexp.MustCompile(`(?i)\btable_name\s*(?:=|like)\s*'([a-z0-9_]{1,64})'|\b(?:show\s+(?:full\s+)?columns\s+from|describe|desc)\s+(?:[a-z0-9_]+\.)?([a-z0-9_]{1,64})`)
	reCatCols   = regexp.MustCompile(`(?i)\bcolumns\b|\bcolumn_name\b|\bpg_attribute\b|\ball_tab_columns\b`)
	reCatLimit  = regexp.MustCompile(`(?i)\blimit\s+([0-9]{1,6})(?:\s*,\s*([0-9]{1,6})|\s+offset\s+([0-9]{1,7}))?`)
	catSchemas  = []string{"core", "app", "legacy", "stg", "rpt", "audit", "integ", "bkp_2023", "billing", "crm"}
	catSuffixes = []string{"", "", "", "_hist", "_bkp", "_tmp", "_v2", "_map", "_log", "_stage", "_old", "_snapshot"}
	catTypes    = []string{"varchar(40)", "varchar(120)", "varchar(255)", "numeric(18,2)", "bigint", "int", "timestamp", "date", "char(1)", "text", "boolean", "uuid"}
)

type catTable struct {
	schema, name string
	rows         int64
	comment      string
}

type catColumn struct {
	name, dataType, nullable, key, references string
}

// SetFlavor dá ao catálogo o sabor da instalação (BK-Z84..Z88): vocabulário da aplicação e do setor, esquemas,
// convenção de nomes e tamanho tirados da chave. nil volta ao sabor neutro.
func (t *Tactics) SetFlavor(f *Flavor) {
	t.vocabMu.Lock()
	defer t.vocabMu.Unlock()
	t.flavor = f
}

func (t *Tactics) currentFlavor() *Flavor {
	t.vocabMu.Lock()
	defer t.vocabMu.Unlock()
	if t.flavor == nil {
		t.flavor = NewFlavor(nil, HarvestInput{})
	}
	return t.flavor
}

// tables é a lista inteira de tabelas da sessão, em ordem estável. As primeiras saem da base; depois delas vêm as
// tabelas das palavras crescidas pelo tráfego, sempre no fim, então nada do que já foi listado muda.
func (t *Tactics) tables(session string) ([]catTable, *Flavor, int) {
	f := t.currentFlavor()
	base, grown, per := f.vocab()
	baseN := t.cfg.CatalogTables
	if baseN == 0 {
		baseN = f.profile.tables
	}
	seen := map[string]bool{}
	out := make([]catTable, 0, baseN+len(grown)*per)
	mk := func(r *rng, first string, pool []string) {
		parts := []string{identifier(first)}
		if r.float64() < 0.5 {
			parts = append(parts, identifier(pool[r.intn(len(pool))]))
		}
		name := f.profile.tableName(parts) + f.profile.suffixes[r.intn(len(f.profile.suffixes))]
		if f.profile.style == 2 {
			name = strings.ToUpper(name)
		}
		sch := f.profile.schemas[r.intn(len(f.profile.schemas))]
		for seen[sch+"."+name] {
			name += "_" + strconv.Itoa(1+r.intn(9))
		}
		seen[sch+"."+name] = true
		rows := int64(1000) * int64(1+r.intn(1000))
		if r.float64() < 0.2 {
			rows *= int64(10 + r.intn(990))
		}
		out = append(out, catTable{schema: sch, name: name, rows: rows,
			comment: capitalize(f.lx.summaryHeading(f.lx.adj[r.intn(len(f.lx.adj))], strings.Join(parts, " "), ""))})
	}
	for i := range baseN {
		r := seeded(session, "catalog-table", strconv.Itoa(i))
		mk(r, base[r.intn(len(base))], f.nl.pool(f.Sector))
	}
	for _, w := range grown {
		for j := range per {
			mk(seeded(session, "catalog-grown", w, strconv.Itoa(j)), w, base)
		}
	}
	return out, f, baseN
}

// columns são as colunas da tabela i: chave primária, chaves estrangeiras para outras tabelas e campos comuns. A
// tabela da base só aponta para a base e só usa palavras da base; a crescida aponta para as anteriores a ela.
func (t *Tactics) columns(session string, tables []catTable, f *Flavor, baseN, i int) []catColumn {
	r := seeded(session, "catalog-cols", tables[i].schema+"."+tables[i].name)
	base, grown, per := f.vocab()
	words, span := base, baseN
	if i >= baseN && per > 0 {
		words = append(append([]string(nil), base...), grown[:min(len(grown), (i-baseN)/per+1)]...)
		span = i
	}
	cols := []catColumn{{name: "id", dataType: "bigint", nullable: "NO", key: "PRI"}}
	used := map[string]bool{"id": true}
	for range 1 + r.intn(4) {
		j := r.intn(max(span, 1))
		if j == i || j >= len(tables) {
			continue
		}
		b := strings.ToLower(strings.TrimPrefix(strings.Split(tables[j].name, "_")[0], "tb"))
		if b == "" {
			b = strings.ToLower(strings.Split(tables[j].name, "_")[1])
		}
		name := b + "_id"
		for used[name] {
			name = b + "_" + strconv.Itoa(1+r.intn(9)) + "_id"
		}
		used[name] = true
		cols = append(cols, catColumn{name: name, dataType: "bigint", nullable: "YES", key: "MUL",
			references: tables[j].schema + "." + tables[j].name + "(id)"})
	}
	for range 4 + r.intn(30) {
		name := identifier(words[r.intn(len(words))])
		if r.bool() {
			name += "_" + f.nl.fieldSuffixes[r.intn(len(f.nl.fieldSuffixes))]
		}
		if used[name] {
			continue
		}
		used[name] = true
		null := "YES"
		if r.float64() < 0.3 {
			null = "NO"
		}
		cols = append(cols, catColumn{name: name, dataType: catTypes[r.intn(len(catTypes))], nullable: null})
	}
	return cols
}

// catalog responde a consulta de enumeração: lista de tabelas, colunas de uma tabela, ou todas as colunas, com
// LIMIT e OFFSET respeitados (quem pagina uma linha por vez faz centenas de pedidos). Devolve a resposta e quantas
// linhas ela trouxe.
func (t *Tactics) catalog(s *SessionState, p probe, budget int) (FakeResponse, int) {
	tables, f, baseN := t.tables(s.ID())
	limit, offset := -1, 0
	if m := reCatLimit.FindStringSubmatch(p.payload); m != nil {
		a, _ := strconv.Atoi(m[1])
		switch {
		case m[2] != "": // LIMIT offset, n
			b, _ := strconv.Atoi(m[2])
			offset, limit = a, b
		case m[3] != "":
			offset, _ = strconv.Atoi(m[3])
			limit = a
		default:
			limit = a
		}
	}
	maxBytes := min(t.cfg.DumpMaxBytes, max(1024, budget))
	rows := []any{}
	size, n, skipped := 0, 0, 0
	add := func(o *schema.Object) bool {
		if skipped < offset {
			skipped++
			return true
		}
		if limit >= 0 && n >= limit {
			return false
		}
		line := len(schema.MustJSON(o)) + 1
		if size+line > maxBytes-64 {
			return false
		}
		size += line
		n++
		rows = append(rows, o)
		return true
	}
	target := ""
	if m := reCatTable.FindStringSubmatch(p.payload); m != nil {
		target = m[1] + m[2]
	}
	switch {
	case target != "":
		for i, tb := range tables {
			if !strings.EqualFold(tb.name, target) {
				continue
			}
			for _, c := range t.columns(s.ID(), tables, f, baseN, i) {
				if !add(columnRow(tb, c)) {
					break
				}
			}
			break
		}
	case reCatCols.MatchString(p.payload):
	all:
		for i, tb := range tables {
			for _, c := range t.columns(s.ID(), tables, f, baseN, i) {
				if !add(columnRow(tb, c)) {
					break all
				}
			}
		}
	default:
		for _, tb := range tables {
			o := schema.NewObject()
			o.Set("table_schema", tb.schema)
			o.Set("table_name", tb.name)
			o.Set("table_rows", tb.rows)
			o.Set("table_comment", tb.comment)
			if !add(o) {
				break
			}
		}
	}
	out := schema.NewObject()
	out.Set("rows", rows)
	out.Set("count", len(rows))
	return jsonResponse(200, out, nil), len(rows)
}

func columnRow(tb catTable, c catColumn) *schema.Object {
	o := schema.NewObject()
	o.Set("table_schema", tb.schema)
	o.Set("table_name", tb.name)
	o.Set("column_name", c.name)
	o.Set("data_type", c.dataType)
	o.Set("is_nullable", c.nullable)
	o.Set("column_key", c.key)
	if c.references != "" {
		o.Set("references", c.references)
	}
	return o
}

// catalogWait é a espera de propósito: base mais um tanto por linha, até o teto.
func (t *Tactics) catalogWait(s *SessionState, p probe, rows int) time.Duration {
	r := seeded(s.ID(), "catalog-wait", p.payload)
	w := t.cfg.CatalogLatency + time.Duration(rows)*t.cfg.CatalogPerRow + time.Duration(r.intn(1500))*time.Millisecond
	return min(w, t.cfg.CatalogMaxWait)
}
