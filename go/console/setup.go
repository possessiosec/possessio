// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package console

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"possessiosec.com/possessio/go/advisor"
	"possessiosec.com/possessio/go/ban"
	"possessiosec.com/possessio/go/jsonstrict"
)

// First-run setup assistant (BK-CO31): after the installer brings the console up and the first admin signs in with
// a passkey, the console opens an assistant that walks through the first protected application (name, public
// address, internal server and port, path), the protection in front (none, Cloudflare or other proxies, with the
// proof of origin) and the anti-robot challenge (native, Turnstile or reCAPTCHA v3). It ends with one apps.env and the
// commands an admin runs on the server, in order. As in every other screen the console writes nothing on the server
// and never sees a secret: the challenge secret and the Cloudflare tokens are typed on the server, without echo
// (BK-CO32), and so is the OpenAI key of the optional AI advisor (BK-LLM44). The assistant stays in the menu after it is marked done.

// DeceiveLangs are the languages the deceive's fake database may name things in (BK-Z89), as the installer asks.
var DeceiveLangs = []string{"en", "pt", "es", "zh", "fr", "ru", "id", "de", "ja", "tr", "vi", "it", "pl"}

// DeceiveLangsCommand sets POSSESSIO_DECEIVE_LANGS in host.env on the server (auto or a comma list).
const DeceiveLangsCommand = "sudo /opt/possessio/current/deploy/container/apps.sh deceive-langs "

// ChallengeWriteCommand writes the Turnstile or reCAPTCHA secret on the server, read without echo.
const ChallengeWriteCommand = "sudo /opt/possessio/current/deploy/container/apps.sh challenge-secret"

// ChallengeSetting is the challenge block of apps.env (POSSESSIO_CHALLENGE_*), with the rules of apps.sh.
type ChallengeSetting struct {
	Provider string `json:"provider"` // native (default), turnstile, recaptcha-v3
	When     string `json:"when"`     // under-attack (default), always
	SiteKey  string `json:"site_key,omitempty"`
	Hostname string `json:"hostname,omitempty"`
	Action   string `json:"action,omitempty"`
}

var (
	siteKeyRe = regexp.MustCompile(`^[A-Za-z0-9_-]{10,128}$`)
	actionRe  = regexp.MustCompile(`^[A-Za-z0-9_/]{1,64}$`)
)

func (c ChallengeSetting) validate() error {
	switch c.When {
	case "under-attack", "always":
	default:
		return bad("challenge", "when")
	}
	switch c.Provider {
	case "native":
		if c.SiteKey != "" || c.Hostname != "" || c.Action != "" {
			return bad("challenge", "native")
		}
	case "turnstile", "recaptcha-v3":
		if !siteKeyRe.MatchString(c.SiteKey) {
			return bad("challenge", "site_key")
		}
		if c.Hostname != "" && (!appHostRe.MatchString(c.Hostname) || len(c.Hostname) > 253) {
			return bad("challenge", "hostname")
		}
		if c.Provider == "recaptcha-v3" && !actionRe.MatchString(c.Action) {
			return bad("challenge", "action")
		}
		if c.Provider == "turnstile" && c.Action != "" {
			return bad("challenge", "action")
		}
	default:
		return bad("challenge", "provider")
	}
	return nil
}

func challengeFromKV(kv map[string]string) (ChallengeSetting, error) {
	c := ChallengeSetting{Provider: kv["POSSESSIO_CHALLENGE_PROVIDER"], When: kv["POSSESSIO_CHALLENGE_WHEN"],
		SiteKey: kv["POSSESSIO_CHALLENGE_SITE_KEY"], Hostname: kv["POSSESSIO_CHALLENGE_HOSTNAME"], Action: kv["POSSESSIO_CHALLENGE_ACTION"]}
	if c.Provider == "" {
		c.Provider = "native"
	}
	if c.When == "" {
		c.When = "under-attack"
	}
	return c, c.validate()
}

// lines are the apps.env keys of the challenge; nothing for the default (native, only under attack).
func (c ChallengeSetting) lines() string {
	if c.Provider == "" || (c.Provider == "native" && (c.When == "" || c.When == "under-attack")) {
		return ""
	}
	var b strings.Builder
	b.WriteString("POSSESSIO_CHALLENGE_PROVIDER=" + c.Provider + "\n")
	if c.When != "" && c.When != "under-attack" {
		b.WriteString("POSSESSIO_CHALLENGE_WHEN=" + c.When + "\n")
	}
	for _, kv := range [][2]string{{"SITE_KEY", c.SiteKey}, {"HOSTNAME", c.Hostname}, {"ACTION", c.Action}} {
		if kv[1] != "" {
			b.WriteString("POSSESSIO_CHALLENGE_" + kv[0] + "=" + kv[1] + "\n")
		}
	}
	return b.String()
}

func (s *Server) currentChallenge() (ChallengeSetting, error) {
	def := ChallengeSetting{Provider: "native", When: "under-attack"}
	if s.cfg.AppsFile == "" {
		return def, errNotConfigured
	}
	raw, err := readCapped(s.cfg.AppsFile, appsFileMax)
	if err != nil {
		return def, err
	}
	kv, err := readAppsKV(string(raw))
	if err != nil {
		return def, err
	}
	return challengeFromKV(kv)
}

// ---- setup state: StateDir/setup.json, written by the console only, when an admin marks the assistant done ----

const setupFile = "setup.json"

type setupState struct {
	Done bool      `json:"done"`
	By   string    `json:"by,omitempty"`
	At   time.Time `json:"at,omitempty"`
}

func (s *Server) setupState() setupState {
	b, err := s.ops.root.ReadFile(setupFile)
	if err != nil {
		return setupState{}
	}
	st, err := jsonstrict.ParseObject(string(b))
	if err != nil {
		return setupState{}
	}
	out := setupState{}
	out.Done, _ = st["done"].(bool)
	out.By, _ = st["by"].(string)
	if at, ok := st["at"].(string); ok {
		out.At, _ = time.Parse(time.RFC3339, at)
	}
	return out
}

func (s *Server) saveSetup(st setupState) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	tmp := setupFile + ".tmp"
	f, err := s.ops.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		_ = s.ops.root.Remove(tmp) // o anterior continua íntegro
		return err
	}
	return s.ops.root.Rename(tmp, setupFile)
}

// setupPending: the assistant opens by itself for an admin while it is not marked done.
func (s *Server) setupPending(op string) bool {
	return s.ops.roleOf(op) == RoleAdmin && !s.setupState().Done
}

func (s *Server) setupView(w http.ResponseWriter, r *http.Request, op string) {
	st := s.setupState()
	out := map[string]any{"done": st.Done, "admin": s.ops.roleOf(op) == RoleAdmin, "configured": s.cfg.AppsFile != "",
		"apps_command": AppsCommand, "challenge_command": ChallengeWriteCommand, "deceive_langs": DeceiveLangs}
	if st.Done {
		out["by"], out["at"] = st.By, st.At.UTC().Format(time.RFC3339)
	}
	if apps, err := s.currentApps(); err == nil {
		out["apps"] = apps
	} else if !errors.Is(err, errNotConfigured) {
		out["error"] = "unreadable"
	}
	edge, _ := s.currentEdge()
	out["front"] = map[string]any{"provider": providerOf(edge), "edge": edge}
	if set, ok := s.currentBan(); ok {
		out["zone"] = set.Zone
	}
	ch, _ := s.currentChallenge()
	out["challenge"] = ch
	if s.cfg.AdvisorConfigDir != "" {
		out["advisor"] = map[string]any{"key": s.advisorStatus().Key, "applied": s.advisorApplied()}
	}
	writeJSON(w, http.StatusOK, out)
}

// advisorApplied tells whether an advisor.json is in place; when in doubt (unreadable) it counts as applied, so the
// assistant never proposes to replace it with the default.
func (s *Server) advisorApplied() bool {
	_, err := os.Stat(filepath.Join(s.cfg.AdvisorConfigDir, "advisor.json"))
	return !errors.Is(err, os.ErrNotExist)
}

// setupInput is the assistant's body: {"apps":[...], "front":{...}, "challenge":{...}}, read strictly.
type setupInput struct {
	Apps      []appInput
	Front     frontInput
	Challenge ChallengeSetting
	Langs     string // "auto" or "pt,es" in the order of DeceiveLangs
	OpenAI    bool   // turn on the AI advisor with OpenAI; the key itself is never in the body
	AILang    string // language of the advisor's explanations
}

func parseSetupInput(text string) (setupInput, error) {
	var in setupInput
	root, err := jsonstrict.ParseObject(text)
	if err != nil {
		return in, err
	}
	in.Langs = "auto"
	if raw, has := root["deceive_langs"]; has {
		list, ok := raw.([]any)
		if !ok || len(list) > len(DeceiveLangs) {
			return in, errors.New("setup: deceive_langs")
		}
		marked := map[string]bool{}
		for _, x := range list {
			c, ok := x.(string)
			if !ok || marked[c] || !slices.Contains(DeceiveLangs, c) {
				return in, errors.New("setup: deceive_langs")
			}
			marked[c] = true
		}
		var out []string
		for _, c := range DeceiveLangs {
			if marked[c] {
				out = append(out, c)
			}
		}
		if len(out) > 0 {
			in.Langs = strings.Join(out, ",")
		}
		delete(root, "deceive_langs")
	}
	if raw, has := root["advisor"]; has {
		m, ok := raw.(map[string]any)
		if !ok {
			return in, errors.New("setup: advisor")
		}
		in.AILang = "en"
		for k, v := range m {
			x, _ := v.(string)
			switch {
			case k == "provider" && (x == "none" || x == advisor.PresetOpenAI):
				in.OpenAI = x == advisor.PresetOpenAI
			case k == "language" && (x == "en" || x == "pt-BR"):
				in.AILang = x
			default:
				return in, errors.New("setup: advisor " + k) // a "key" included
			}
		}
		delete(root, "advisor")
	}
	if len(root) != 3 {
		return in, errors.New("setup: body")
	}
	list, ok1 := root["apps"].([]any)
	front, ok2 := root["front"].(map[string]any)
	ch, ok3 := root["challenge"].(map[string]any)
	if !ok1 || !ok2 || !ok3 {
		return in, errors.New("setup: body")
	}
	if in.Apps, err = appsFromList(list); err != nil {
		return in, err
	}
	if in.Front, err = frontFromMap(front); err != nil {
		return in, err
	}
	for k, v := range ch {
		x, ok := v.(string)
		if !ok || len(x) > 253 {
			return in, errors.New("setup: challenge " + k)
		}
		switch k {
		case "provider":
			in.Challenge.Provider = x
		case "when":
			in.Challenge.When = x
		case "site_key":
			in.Challenge.SiteKey = x
		case "hostname":
			in.Challenge.Hostname = strings.ToLower(x)
		case "action":
			in.Challenge.Action = x
		default:
			return in, errors.New("setup: unknown field " + k) // a "secret" included
		}
	}
	if in.Challenge.Provider == "" {
		in.Challenge.Provider = "native"
	}
	if in.Challenge.When == "" {
		in.Challenge.When = "under-attack"
	}
	return in, nil
}

// setupStep is one thing the admin does on the server, in order.
type setupStep struct {
	ID      string `json:"id"`
	File    string `json:"file,omitempty"`    // a file to save first, named FileName
	Name    string `json:"name,omitempty"`    // its name
	Command string `json:"command,omitempty"` // then this command
}

// setupPreview checks the whole first configuration and returns the steps for the server.
func (s *Server) setupPreview(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxAppsBody))
	if err != nil {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	in, err := parseSetupInput(string(body))
	if err != nil {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	next, changes, err := s.planApps(in.Apps)
	if errors.Is(err, errAppsFile) {
		fail(w, http.StatusConflict, "apps_file")
		return
	}
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	edge, err := in.Front.edge()
	if err != nil {
		fail(w, http.StatusUnprocessableEntity, "front: "+in.Front.Provider)
		return
	}
	if err := in.Challenge.validate(); err != nil {
		fail(w, http.StatusUnprocessableEntity, err.Error())
		return
	}
	warnings := []string{}
	var steps []setupStep
	external := in.Challenge.Provider != "native"
	if external { // the gate refuses to start with an external provider and no secret (BK-CH41): the secret goes first
		steps = append(steps, setupStep{ID: "challenge_secret", Command: ChallengeWriteCommand})
		warnings = append(warnings, "challenge_third_party")
		if in.Challenge.Hostname == "" {
			warnings = append(warnings, "challenge_hostname")
		}
	}
	if cur, cerr := s.currentEdge(); cerr == nil {
		edge.keepTrap(cur) // the assistant does not touch the decoy (S-0066)
	}
	steps = append(steps, setupStep{ID: "apps", File: renderApps(next) + edge.lines() + in.Challenge.lines(), Name: "apps.env", Command: AppsCommand})
	steps = append(steps, setupStep{ID: "deceive_langs", Command: DeceiveLangsCommand + in.Langs})
	switch edge.Mode {
	case "cloudflare":
		steps = append(steps, setupStep{ID: "provider_list", Command: ProviderUpdateCommand})
		if edge.Proof == "" {
			warnings = append(warnings, "origin_shared")
		}
		cf := ban.CFSettings{Zone: strings.ToLower(strings.TrimSpace(in.Front.Zone))}
		for _, a := range next {
			cf.Hosts = append(cf.Hosts, strings.ToLower(a.Host))
		}
		if cf.Validate() == nil {
			steps = append(steps, setupStep{ID: "cloudflare_token", Command: ban.OriginAuthCmd},
				setupStep{ID: "cloudflare_origin", File: cf.RenderCFEnv(), Name: "cloudflare.env", Command: ban.OriginCommand})
		} else if edge.Proof != "" || in.Front.Zone != "" {
			warnings = append(warnings, "origin_zone")
		}
	case "proxies":
		warnings = append(warnings, "proxies_manual")
	}
	if edge.Mode != "direct" {
		warnings = append(warnings, "close_origin")
	}
	ai := "none"
	if in.OpenAI && s.cfg.AdvisorConfigDir != "" {
		ai = advisor.PresetOpenAI
		if s.advisorStatus().Key != "set" {
			steps = append(steps, setupStep{ID: "advisor_key", Command: AdvisorKeyCommand})
		}
		if !s.advisorApplied() { // one already in place is the admin's own choice; the advisor screen changes it
			file, _, rerr := advisor.DefaultOpenAIForm(in.AILang).Render()
			if rerr != nil {
				fail(w, http.StatusInternalServerError, "advisor")
				return
			}
			steps = append(steps, setupStep{ID: "advisor_apply", File: string(file), Name: "advisor.json", Command: AdvisorApplyCommand})
			warnings = append(warnings, "advisor_external")
		}
	}
	s.audit("setup_prepared", op, "ok", "apps="+strconv.Itoa(len(next))+" front="+in.Front.Provider+" challenge="+in.Challenge.Provider+" langs="+in.Langs+" advisor="+ai)
	writeJSON(w, http.StatusOK, map[string]any{"changes": changes, "steps": steps, "warnings": warnings})
}

// setupDone marks the assistant done (admins only); it can be opened again from the menu.
func (s *Server) setupDone(w http.ResponseWriter, r *http.Request, op string) {
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method")
		return
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBody))
	if err != nil {
		fail(w, http.StatusBadRequest, "body")
		return
	}
	if m, err := jsonstrict.ParseObject(string(body)); err != nil || len(m) != 0 { // corpo é {} e nada mais
		fail(w, http.StatusBadRequest, "body")
		return
	}
	if s.ops.roleOf(op) != RoleAdmin {
		s.audit("setup_done", op, "refused", "not_admin")
		fail(w, http.StatusForbidden, "not_admin")
		return
	}
	if err := s.saveSetup(setupState{Done: true, By: op, At: s.cfg.Now().UTC().Truncate(time.Second)}); err != nil {
		s.audit("setup_done", op, "failed", "store")
		fail(w, http.StatusInternalServerError, "store")
		return
	}
	s.audit("setup_done", op, "ok", "")
	writeJSON(w, http.StatusOK, map[string]string{"result": "ok"})
}
