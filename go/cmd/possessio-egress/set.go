// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"possessiosec.com/possessio/go/egress"
	"possessiosec.com/possessio/go/internal/rotfile"
)

// maxInput is the largest configuration read from standard input.
const maxInput = 4 << 20

func readStdin() ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(os.Stdin, maxInput+1))
	if err == nil && len(b) > maxInput {
		err = errors.New("input larger than 4 MiB")
	}
	return b, err
}

// checkSet loads the directory as serve does and says what each application has; any alarm is an error.
func checkSet(dir string) {
	s, err := egress.OpenSet(dir, egress.SetOptions{})
	if err != nil {
		fail(err)
	}
	bad := false
	for _, a := range s.Status().Apps {
		if a.Alarm != "" {
			bad = true
			fmt.Fprintf(os.Stderr, "possessio-egress: %s: %s\n", a.App, a.Alarm)
			continue
		}
		fmt.Printf("%s host=%s routes=%d canaries=%d canary=%s owner_field=%s\n", a.App, a.Host, len(a.Routes), a.Canaries, a.Canary, a.OwnerField)
	}
	if bad {
		os.Exit(1)
	}
}

// serveSet serves every application of the directory (BK-QC17) and never returns.
func serveSet(listen, health, dir, logDir, jwks, stateDir, stateKey string, hold int, tf tlsFlags) {
	logger := log.New(os.Stdout, "", log.LstdFlags|log.LUTC)
	sink, err := rotfile.Open(filepath.Join(logDir, "egress.jsonl"), 8<<20, 0, nil)
	if err != nil {
		fail(err)
	}
	sink.Keep = 1
	o := egress.SetOptions{
		Log: func(l string) { logger.Print(l) },
		Event: func(e egress.Event) {
			b, err := json.Marshal(e)
			if err == nil {
				_, err = sink.Write(append(b, '\n'))
			}
			if err != nil {
				logger.Printf("possessio-egress: ALARM finding not written: %v", err)
			}
		},
		HoldLimit: hold,
	}
	if jwks != "" {
		o.Verifier = func(c egress.Context) egress.ContextVerifier { return verifier(c, jwks) }
	}
	if stateDir != "" {
		// Without it the guard still works: whoever logged in before the start is unverified until the next login.
		// The internal CA names the installation: a file brought from another one is refused (ST-1277).
		var install []byte
		if tf.clientCA != "" {
			if install, err = os.ReadFile(filepath.Clean(tf.clientCA)); err != nil {
				fail(err)
			}
		}
		if o.State, err = egress.OpenState(stateDir, stateKey, install); err != nil {
			logger.Printf("possessio-egress: ALARM logins will not survive a restart: %v", err)
		}
	}
	set, err := egress.OpenSet(dir, o)
	if err != nil {
		fail(err)
	}
	status := func() {
		if err := writeStatus(logDir, set.Status()); err != nil {
			logger.Printf("possessio-egress: ALARM status not written: %v", err)
		}
	}
	save := func() {
		if err := set.Save(); err != nil {
			logger.Printf("possessio-egress: ALARM logins not saved: %v", err)
		}
	}
	status()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	go func() {
		tick := time.Tick(10 * time.Second)
		for {
			select {
			case <-stop:
				save()
				os.Exit(0)
			case <-tick:
				_ = set.Reload() // what it refuses is in the status and in the log
				save()
				status()
			}
		}
	}()
	go serveHealth(logger, health, func() string { return fmt.Sprintln("ok", len(set.Status().Apps)) })
	listenAndServe(logger, listen, egress.NewExtProcFor(set.Pick), tf)
}

func writeStatus(dir string, st egress.Status) error {
	b, err := json.Marshal(st)
	if err != nil {
		return err
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return err
	}
	defer func() { _ = root.Close() }()
	if err := root.WriteFile("status.json.new", b, 0o600); err != nil {
		return err
	}
	return root.Rename("status.json.new", "status.json")
}

// printStatus writes one line per application, for egress.sh and for people.
func printStatus(w io.Writer, dir, app string, now time.Time) error {
	b, err := os.ReadFile(filepath.Join(filepath.Clean(dir), "status.json")) // operator directory named on the command line
	if err != nil {
		return err
	}
	var st egress.Status
	if err := json.Unmarshal(b, &st); err != nil {
		return err
	}
	var out strings.Builder
	if age := now.Sub(st.At); age > time.Minute {
		fmt.Fprintf(&out, "AVISO: situação de %s atrás; o serviço está parado?\n", age.Round(time.Second))
	}
	if st.Alarm != "" {
		fmt.Fprintf(&out, "ALARME: %s\n", st.Alarm)
	}
	found := false
	for _, a := range st.Apps {
		if app != "" && a.App != app {
			continue
		}
		found = true
		c := a.Counts
		fmt.Fprintf(&out, "%s host=%s canary=%s owner_field=%s canaries=%d responses=%d verified=%d unverified=%d anonymous=%d uninspectable=%d skipped=%d\n",
			a.App, a.Host, a.Canary, a.OwnerField, a.Canaries, c.Responses, c.Verified, c.Unverified, c.Anonymous, c.Uninspectable, c.Skipped)
		for _, r := range slices.Sorted(maps.Keys(c.WouldBlock)) {
			fmt.Fprintf(&out, "  %s: seria bloqueado %d vezes\n", r, c.WouldBlock[r])
		}
		for _, r := range slices.Sorted(maps.Keys(c.Blocked)) {
			fmt.Fprintf(&out, "  %s: bloqueado %d vezes\n", r, c.Blocked[r])
		}
		if c.Unverified > 0 {
			out.WriteString("  há respostas para quem não entrou pelo login declarado nem foi conferido pelo gate: em bloqueio, os dados de conta delas também são recusados\n")
		}
		if a.Alarm != "" {
			fmt.Fprintf(&out, "  ALARME: %s\n", a.Alarm)
		}
	}
	if app != "" && !found {
		return fmt.Errorf("the service does not know %s yet", app)
	}
	_, err = io.WriteString(w, out.String())
	return err
}
