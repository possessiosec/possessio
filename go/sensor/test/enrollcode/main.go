// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command enrollcode writes one enrollment code into an enroll directory, as
// the console does, and prints it (test helper for test/one-command.sh).
package main

import (
	"fmt"
	"os"
	"time"

	"possessio/sensor/internal/enroll"
)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: enrollcode DIR")
		os.Exit(2)
	}
	d := enroll.Dir{Root: os.Args[1]}
	code, err := enroll.NewCode()
	if err == nil {
		err = d.Init()
	}
	if err == nil {
		err = d.WriteCode(code, enroll.Code{Expires: time.Now().Add(30 * time.Minute).Unix(), By: "test"})
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Println(code)
}
