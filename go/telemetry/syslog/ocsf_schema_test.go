// Copyright 2026 Under Protection. SPDX-License-Identifier: AGPL-3.0-only
package syslog

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strconv"
	"testing"
)

// This is a bounded, test-only interpretation of pinned OCSF source, not an
// implementation of the entire OCSF metaschema. See testdata/ocsf-v1.10.0/README.md.
type schemaSource struct {
	Name        string                    `json:"name"`
	Extends     string                    `json:"extends"`
	Attributes  map[string]map[string]any `json:"attributes"`
	Constraints map[string][]string       `json:"constraints"`
}
type schemaFixture struct {
	dictionary map[string]map[string]any
	types      map[string]map[string]any
	sources    map[string]schemaSource
}

func loadSchemaFixture(t *testing.T) *schemaFixture {
	t.Helper()
	const dir = "testdata/ocsf-v1.10.0/"
	var manifest struct {
		Reference string
		Version   string
		Commit    string
		Files     []struct{ Path, SHA256 string }
	}
	raw, err := os.ReadFile(dir + "manifest.json")
	if err != nil {
		t.Fatal(err)
	}
	if err = json.Unmarshal(raw, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Reference != "1.10" || manifest.Version != OCSFVersion {
		t.Fatal("exporter version differs from pinned schema")
	}
	if manifest.Commit != "2d209039d9c476ab76e83fb58b6f99374d40a994" {
		t.Fatal("unexpected upstream commit")
	}
	f := &schemaFixture{sources: map[string]schemaSource{}}
	for _, file := range manifest.Files {
		raw, err := os.ReadFile(dir + file.Path)
		if err != nil {
			t.Fatal(err)
		}
		sum := sha256.Sum256(raw)
		if hex.EncodeToString(sum[:]) != file.SHA256 {
			t.Fatalf("fixture hash changed: %s", file.Path)
		}
		if file.Path == "dictionary.json" {
			var d struct {
				Attributes map[string]map[string]any
				Types      struct{ Attributes map[string]map[string]any }
			}
			if err = json.Unmarshal(raw, &d); err != nil {
				t.Fatal(err)
			}
			f.dictionary = d.Attributes
			f.types = d.Types.Attributes
			continue
		}
		if file.Path == "NOTICE" || file.Path == "LICENSE" || file.Path == "categories.json" {
			continue
		}
		var s schemaSource
		// $include is a list, not an attribute definition; profiles are selected explicitly below.
		var doc map[string]json.RawMessage
		if err = json.Unmarshal(raw, &doc); err != nil {
			t.Fatal(err)
		}
		var attrs map[string]json.RawMessage
		_ = json.Unmarshal(doc["attributes"], &attrs)
		delete(attrs, "$include")
		doc["attributes"], _ = json.Marshal(attrs)
		clean, _ := json.Marshal(doc)
		if err = json.Unmarshal(clean, &s); err != nil {
			t.Fatal(err)
		}
		f.sources[s.Name] = s
	}
	return f
}
func mergeSchema(a, b map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range a {
		out[k] = v
	}
	for k, v := range b {
		if k == "enum" {
			old, _ := out[k].(map[string]any)
			next, _ := v.(map[string]any)
			out[k] = mergeSchema(old, next)
		} else {
			out[k] = v
		}
	}
	return out
}
func (f *schemaFixture) shape(name string) (map[string]map[string]any, map[string][]string, error) {
	s, ok := f.sources[name]
	if !ok {
		return nil, nil, fmt.Errorf("unsupported object %s", name)
	}
	attrs := map[string]map[string]any{}
	var constraints map[string][]string
	if s.Extends != "" {
		var err error
		attrs, constraints, err = f.shape(s.Extends)
		if err != nil {
			return nil, nil, err
		}
	}
	for k, v := range s.Attributes {
		attrs[k] = mergeSchema(attrs[k], v)
	}
	if s.Constraints != nil {
		constraints = s.Constraints
	}
	return attrs, constraints, nil
}
func (f *schemaFixture) validateObject(name string, value any, path string) error {
	obj, ok := value.(map[string]any)
	if !ok {
		return fmt.Errorf("%s: expected object", path)
	}
	attrs, cons, err := f.shape(name)
	if err != nil {
		return err
	}
	for k, a := range attrs {
		if a["requirement"] == "required" && obj[k] == nil {
			return fmt.Errorf("%s.%s: required", path, k)
		}
	}
	for kind, keys := range cons {
		if kind != "at_least_one" {
			return fmt.Errorf("unsupported constraint %s", kind)
		}
		found := false
		for _, k := range keys {
			found = found || obj[k] != nil
		}
		if !found {
			return fmt.Errorf("%s: at_least_one %v", path, keys)
		}
	}
	if profiles, ok := obj["metadata"].(map[string]any); ok {
		if ps, ok := profiles["profiles"].([]any); ok {
			for _, p := range ps {
				if p != "security_control" {
					return fmt.Errorf("unsupported profile %v", p)
				}
				for k, a := range f.sources["security_control"].Attributes {
					attrs[k] = mergeSchema(attrs[k], a)
				}
			}
		}
	}
	for k, v := range obj {
		if k == "unmapped" {
			if _, ok := v.(map[string]any); !ok {
				return fmt.Errorf("unmapped must be object")
			}
			continue
		}
		a := mergeSchema(f.dictionary[k], attrs[k])
		if err = f.validateValue(a, v, path+"."+k, k); err != nil {
			return err
		}
	}
	return nil
}
func (f *schemaFixture) validateValue(a map[string]any, v any, path, k string) error {
	if a["is_array"] == true {
		items, ok := v.([]any)
		if !ok {
			return fmt.Errorf("%s: expected array", path)
		}
		b := mergeSchema(a, nil)
		delete(b, "is_array")
		for _, item := range items {
			if err := f.validateValue(b, item, path+"[]", k); err != nil {
				return err
			}
		}
		return nil
	}
	typ, _ := a["type"].(string)
	for i := 0; i < 10; i++ {
		p, ok := f.types[typ]
		if !ok {
			break
		}
		next, _ := p["type"].(string)
		if next == "" {
			break
		}
		typ = next
	}
	switch typ {
	case "integer_t", "long_t":
		n, ok := v.(float64)
		if !ok || math.Trunc(n) != n {
			return fmt.Errorf("%s: expected integer", path)
		}
		if k != "class_uid" && k != "category_uid" {
			if en, ok := a["enum"].(map[string]any); ok {
				if _, ok = en[strconv.FormatInt(int64(n), 10)]; !ok {
					return fmt.Errorf("%s: enum value %v", path, n)
				}
			}
		}
	case "string_t":
		if _, ok := v.(string); !ok {
			return fmt.Errorf("%s: expected string", path)
		}
	case "boolean_t":
		if _, ok := v.(bool); !ok {
			return fmt.Errorf("%s: expected bool", path)
		}
	case "json_t":
		return nil
	default:
		if typ == "" {
			return fmt.Errorf("%s: unknown dictionary type", path)
		}
		return f.validateObject(typ, v, path)
	}
	return nil
}
func (f *schemaFixture) validateEvent(event map[string]any) error {
	id, ok := event["class_uid"].(float64)
	if !ok {
		return fmt.Errorf("class_uid: integer required")
	}
	name := map[float64]string{0: "base_event", 2004: "detection_finding", 4002: "http_activity"}[id]
	if name == "" {
		return fmt.Errorf("unsupported class")
	}
	if err := f.validateObject(name, event, "event"); err != nil {
		return err
	}
	cat := map[float64]float64{0: 0, 2004: 2, 4002: 4}[id]
	if event["category_uid"] != cat {
		return fmt.Errorf("category_uid mismatch")
	}
	if event["type_uid"] != id*100+event["activity_id"].(float64) {
		return fmt.Errorf("type_uid mismatch")
	}
	if event["metadata"].(map[string]any)["version"] != OCSFVersion {
		return fmt.Errorf("version mismatch")
	}
	return nil
}

func TestOCSFSchemaRejectsSyntheticInvalidEvents(t *testing.T) {
	fixture := loadSchemaFixture(t)
	for _, tc := range []struct {
		name   string
		mutate func(map[string]any)
	}{
		{"missing field", func(e map[string]any) { delete(e, "time") }},
		{"wrong numeric type", func(e map[string]any) { e["time"] = "yesterday" }},
		{"fractional integer", func(e map[string]any) { e["severity_id"] = 1.5 }},
		{"bad enum", func(e map[string]any) { e["severity_id"] = float64(37) }},
		{"nested wrong type", func(e map[string]any) { e["metadata"].(map[string]any)["version"] = float64(110) }},
		{"missing product", func(e map[string]any) { delete(e["metadata"].(map[string]any), "product") }},
		{"bad category", func(e map[string]any) { e["category_uid"] = float64(9) }},
		{"bad type uid", func(e map[string]any) { e["type_uid"] = float64(42) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			e := sample()
			e.Attrs = map[string]any{"method": "GET", "status": int64(200)}
			var event map[string]any
			if err := json.Unmarshal([]byte(OCSF(e)), &event); err != nil {
				t.Fatal(err)
			}
			if err := fixture.validateEvent(event); err != nil {
				t.Fatalf("valid control: %v", err)
			}
			tc.mutate(event)
			if fixture.validateEvent(event) == nil {
				t.Fatal("invalid synthetic event accepted")
			}
		})
	}
}
