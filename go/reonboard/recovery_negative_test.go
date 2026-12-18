// Copyright 2026 Under Protection. SPDX-License-Identifier: AGPL-3.0-only
package reonboard

import (
	"context"
	"testing"
)

func TestIncorrectRecoveryDoesNotConsumeValidCode(t *testing.T) {
	w := loadWorld(t)
	code, err := w.eng.IssueRecovery(context.Background(), "alicemartins", []string{"op-1"})
	if err != nil {
		t.Fatal(err)
	}
	w.do("b1", "GET", OnboardPrefix, nil, "", nil)
	wrong := "A" + code[1:]
	if wrong == code {
		wrong = "B" + code[1:]
	}
	r := w.do("b1", "POST", OnboardPrefix+"/recover", form("recovery", wrong), ctForm, nil)
	if r.Status != 400 {
		t.Fatalf("incorrect code: %d %s", r.Status, r.Body)
	}
	if len(w.eng.recovery) != 1 {
		t.Fatal("incorrect code consumed recovery")
	}
	r = w.do("b1", "POST", OnboardPrefix+"/recover", form("recovery", code), ctForm, nil)
	if r.Status != 200 {
		t.Fatalf("valid code after rejection: %d %s", r.Status, r.Body)
	}
	if len(w.eng.recovery) != 0 {
		t.Fatal("valid code not consumed")
	}
}
