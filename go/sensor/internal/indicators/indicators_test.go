// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package indicators

import (
	"strings"
	"testing"
)

// NT-14 (BK-N53)
func TestNT14KnownShellFlaggedPlainPageNot(t *testing.T) {
	shells := map[string]string{
		RuleEvalDecoded:  `<?php @eval(base64_decode($_POST['x'])); ?>`,
		RuleExecRequest:  `<?php system($_GET['cmd']); ?>`,
		RuleJSPExec:      `<% Runtime.getRuntime().exec(request.getParameter("c")); %>`,
		RuleASPEval:      `<% eval Request("x") %>`,
		RuleLongEncoded:  `<?php $a="` + strings.Repeat("QUJD", 600) + `"; ?>`,
		RuleKnownMarker:  `<title>b374k shell</title>`,
		RulePregReplaceE: `<?php preg_replace("/.*/e", $_REQUEST['c'], ""); ?>`,
	}
	for rule, src := range shells {
		got := Evaluate([]byte(src))
		found := false
		for _, r := range got {
			if r == rule {
				found = true
			}
		}
		if !found {
			t.Errorf("%s not matched in %q (got %v)", rule, src[:40], got)
		}
	}
	plain := `<?php
$title = htmlspecialchars($_GET['q'] ?? '');
echo "<h1>Busca: $title</h1>";
$rows = $db->query("SELECT * FROM produtos LIMIT 10");
?>`
	if got := Evaluate([]byte(plain)); len(got) != 0 {
		t.Fatalf("plain page flagged: %v", got)
	}
}

func TestOversizedContentIsCut(t *testing.T) {
	big := strings.Repeat("a ", MaxContent/2) + `system($_GET['c'])`
	if got := Evaluate([]byte(big)); len(got) != 0 {
		t.Fatalf("read past the cap: %v", got)
	}
}
