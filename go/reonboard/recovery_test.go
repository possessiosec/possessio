// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package reonboard

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

// O código de recuperação é guardado como HMAC com a chave de pseudônimo, nunca como SHA-256 puro:
// quem lê o mapa não consegue testar códigos sem a chave.
func TestRecoveryKeyIsKeyedHMAC(t *testing.T) {
	k1 := bytes.Repeat([]byte{0x11}, 32)
	k2 := bytes.Repeat([]byte{0x22}, 32)
	const code = "rc-0123456789abcdef"
	plain := func(s string) string {
		h := sha256.Sum256([]byte(s))
		return base64.RawURLEncoding.EncodeToString(h[:])
	}
	got := recoveryKey(k1, code)
	if got == plain(code) || got == plain("possessio-recovery/1\x00"+code) {
		t.Fatal("chave guardada é SHA-256 puro do código")
	}
	if got != recoveryKey(k1, code) {
		t.Fatal("não determinística com a mesma chave")
	}
	if got == recoveryKey(k2, code) {
		t.Fatal("não depende da PseudonymKey")
	}
	if got == recoveryKey(k1, code+"x") {
		t.Fatal("códigos diferentes, mesma chave guardada")
	}
}

func TestIssuedRecoveryIsStoredUnderKeyedHMAC(t *testing.T) {
	w := loadWorld(t)
	code, err := w.eng.IssueRecovery(context.Background(), "alicemartins", []string{"op-1"})
	if err != nil {
		t.Fatal(err)
	}
	w.eng.mu.Lock()
	defer w.eng.mu.Unlock()
	if len(w.eng.recovery) != 1 {
		t.Fatalf("%d códigos guardados", len(w.eng.recovery))
	}
	if _, ok := w.eng.recovery[recoveryKey(w.eng.cfg.PseudonymKey, code)]; !ok {
		t.Fatal("código não guardado sob o HMAC da PseudonymKey")
	}
	h := sha256.Sum256([]byte("possessio-recovery/1\x00" + code))
	if _, ok := w.eng.recovery[base64.RawURLEncoding.EncodeToString(h[:])]; ok {
		t.Fatal("código guardado sob SHA-256 puro")
	}
}
