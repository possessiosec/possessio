// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

// Where the code of a screen's component stands.
const (
	CodeMain   = "main"   // tested code on main
	CodeBranch = "branch" // code on a branch, not merged
	CodeSpec   = "spec"   // specified only
)

// Screen is one screen of the console design. Available is true only when
// the console reads that component for real; otherwise the interface shows
// the screen as unavailable and no data at all.
type Screen struct {
	ID        string `json:"id"`
	Group     string `json:"group"`
	Component string `json:"component"`
	Code      string `json:"code"`
	Available bool   `json:"available"`
}

// Screens is the catalog, in the order of the design (study HTML, "Console").
// Checked against the repository on 2026-11-29 (main 33c3afd).
func Screens() []Screen {
	return []Screen{
		{"login", "access", "possessio-console (passkey)", CodeMain, true},
		{"install", "access", "command-line installer (updates, hardens, then installs); read-only here", CodeBranch, false},
		{"setup", "access", "first-run assistant: application, protection in front, anti-robot challenge (prepared here, applied on the server)", CodeMain, true},
		{"apps", "access", "installer apps.env + deploy/container/apps.sh: prepared here, applied on the server", CodeMain, true},
		{"front", "access", "optional provider in front of the edge (CDN, DDoS, first WAF): apps.env + provider.sh, prepared here, applied on the server", CodeBranch, true},
		{"protections", "access", "signed policy bundle (cpsync): route modes and requirements", CodeMain, true},
		{"parameters", "access", "component parameters: not carried by the signed bundle yet", CodeSpec, false},
		{"overview", "overview", "gate decision log + WAF log + sensors + posture", CodeMain, true},
		{"map", "overview", "gate configuration + flows observed by each sensor", CodeMain, true},
		{"routes", "protection", "possessio-gate configuration + decision log (per-route modes)", CodeMain, true},
		{"waf", "protection", "possessio-waf log (Coraza + CRS)", CodeMain, true},
		{"csp", "protection", "possessio-csp: browser policy (CSP) and script integrity (go/csp)", CodeMain, true},
		{"ban", "protection", "fail2ban + Cloudflare (go/ban, deploy/container/ban.sh): prepared here, applied on the server", CodeBranch, true},
		{"guard", "protection", "possessio-guard", CodeMain, false},
		{"challenge", "protection", "challenge and bot score (go/challenge)", CodeMain, false},
		{"l7", "protection", "L7 traffic limits (feat/l7-dos)", CodeBranch, false},
		{"egress", "protection", "possessio-egress", CodeMain, false},
		{"devices", "devices", "enrollment and PKI (go/enroll, go/pki)", CodeMain, false},
		{"pki", "devices", "PKI and CRL (go/pki)", CodeMain, false},
		{"posture", "devices", "posture and re-onboarding (feat/reonboard)", CodeBranch, false},
		{"history", "devices", "possessio-history (device timeline, go/history)", CodeMain, true},
		{"sensors", "legacy", "possessio-sensor + possessio-collector", CodeMain, true},
		{"enroll", "legacy", "agent enrollment (possessio-sensor enroll + collector -enroll-dir)", CodeMain, true},
		{"fence", "legacy", "possessio-fence", CodeMain, true},
		{"profile", "legacy", "learned profile (possessio-tracer: AppArmor complain + auditd; the console builds, the administrator applies)", CodeBranch, true},
		{"containment", "legacy", "egress lock and web root healing", CodeSpec, false},
		{"deception", "deception", "possessio-deceive", CodeMain, false},
		{"policy", "control", "control-plane sync (go/cpsync)", CodeMain, false},
		{"updates", "control", "possessio-ops update guard: canary, health rollback, bad versions (go/ops/rollout)", CodeBranch, true},
		{"keys", "control", "signing keys (go/keys): software-key risk, migration to KMS or HSM", CodeBranch, true},
		{"siem", "audit", "possessio-telemetry (SIEM, syslog)", CodeMain, true},
		{"audit", "audit", "audit trail (go/audit)", CodeMain, true},
		{"operators", "audit", "console accounts + operator keys reported by each fence", CodeMain, true},
		{"home", "overview", "possessio-ops status: health, latency, versions, alarms (go/ops)", CodeBranch, true},
		{"storage", "overview", "possessio-ops disk shares per kind, oldest record, rotation (go/ops/quota)", CodeBranch, true},
	}
}
