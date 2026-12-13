// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"errors"
	"os"
	"path/filepath"

	"possessiosec.com/possessio/go/jsonstrict"
)

// Leitura estrita (jsonstrict: membro duplicado, sobra depois do valor e UTF-8 inválido são recusados) dos
// arquivos que decidem se uma chave em software abre: o envelope .softkms e o aceite de risco.

var errShape = errors.New("keys: JSON fora do formato")

// strictObject lê um objeto e confere que só há os membros conhecidos e que os obrigatórios estão presentes.
func strictObject(raw string, required, optional []string) (map[string]any, error) {
	m, err := jsonstrict.ParseObject(raw)
	if err != nil {
		return nil, err
	}
	known := map[string]bool{}
	for _, k := range required {
		if _, ok := m[k]; !ok {
			return nil, errShape
		}
		known[k] = true
	}
	for _, k := range optional {
		known[k] = true
	}
	for k := range m {
		if !known[k] {
			return nil, errShape
		}
	}
	return m, nil
}

func strField(m map[string]any, k string) (string, error) {
	v, ok := m[k]
	if !ok {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", errShape
	}
	return s, nil
}

// checkKeyDir exige o diretório das chaves com modo exatamente 0700: nem grupo nem outros listam, trocam ou
// acrescentam arquivos ao lado da chave.
func checkKeyDir(path string) error {
	dir := filepath.Dir(filepath.Clean(path))
	st, err := os.Stat(dir)
	if err != nil {
		return err
	}
	if !st.IsDir() || st.Mode().Perm() != 0o700 {
		return errors.New("diretório " + dir + " com modo " + st.Mode().Perm().String() + "; use 0700")
	}
	return nil
}

// syncDir grava no disco a entrada nova do diretório (o nome do arquivo), depois do link ou do rename.
func syncDir(dir string) error {
	d, err := os.Open(filepath.Clean(dir)) // diretório do próprio arquivo que acabamos de gravar
	if err != nil {
		return err
	}
	serr := d.Sync()
	cerr := d.Close()
	if serr != nil {
		return serr
	}
	return cerr
}
