// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Package webcode evaluates a document root on the host using metadata only
// (BK-N50, BK-N51). Content analysis runs in the collector.
package webcode

import (
	"path"
	"strings"

	"possessio/sensor/internal/fim"
)

// Classes.
const (
	Executable = "executable"
	Static     = "static"
)

// EventWebExecutableChange is the high-priority event of BK-N50.
const EventWebExecutableChange = "web_executable_change"

var executableExt = map[string]bool{
	".php": true, ".phtml": true, ".php3": true, ".php4": true, ".php5": true, ".php6": true, ".php7": true, ".php8": true, ".phar": true,
	".asp": true, ".aspx": true, ".ashx": true, ".asmx": true,
	".jsp": true, ".jspx": true,
	".cgi": true, ".pl": true, ".py": true, ".cfm": true, ".shtml": true,
}

// Classify says whether the web server would run the file by its extension.
func Classify(p string) string {
	if executableExt[strings.ToLower(path.Ext(p))] {
		return Executable
	}
	return Static
}

// Event about an executable file.
type Event struct {
	Event string `json:"event"`
	Path  string `json:"path"`
	Kind  string `json:"kind"`
}

// ExecutableChanges picks added, modified or re-permissioned executables.
func ExecutableChanges(changes []fim.Change) []Event {
	var out []Event
	for _, c := range changes {
		if c.Kind == fim.Removed || Classify(c.Path) != Executable {
			continue
		}
		out = append(out, Event{Event: EventWebExecutableChange, Path: c.Path, Kind: c.Kind})
	}
	return out
}

// Route maps one executable file to the URL paths that reach it in a
// file-routed stack. It is a proposal for the guard, never a contract.
type Route struct {
	File  string   `json:"file"`
	Paths []string `json:"paths"`
}

// Routes builds the file → route map of a document root scan.
func Routes(r fim.Result) []Route {
	var out []Route
	for _, e := range r.Entries {
		if e.Type != fim.TypeFile || Classify(e.Path) != Executable {
			continue
		}
		paths := []string{"/" + e.Path}
		base := strings.ToLower(path.Base(e.Path))
		stem := strings.TrimSuffix(base, path.Ext(base))
		if stem == "index" || stem == "default" {
			dir := path.Dir(e.Path)
			if dir == "." {
				paths = append(paths, "/")
			} else {
				paths = append(paths, "/"+dir+"/")
			}
		}
		out = append(out, Route{File: e.Path, Paths: paths})
	}
	return out
}
