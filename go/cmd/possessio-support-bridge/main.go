// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-support-bridge is the server side of remote support
// (S-0069). It runs as root on the protection server, listens on a Unix
// socket for the console, and only while an administrator keeps a session
// open it creates the temporary possessio-support account, serves an SSH
// server embedded in this process behind a secret WebSocket path and starts
// a tunnel to give that path a public HTTPS address.
//
//	possessio-support-bridge -socket /run/possessio/remote-support.sock -socket-group 65532 \
//	  -state /var/lib/possessio-support -tunnel quick -cloudflared /usr/local/bin/cloudflared
//
//	possessio-support-bridge verify /var/lib/possessio-support/recordings/<file>.cast
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"possessiosec.com/possessio/go/rsupport"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "verify" {
		os.Exit(verify(os.Args[2:]))
	}
	fs := flag.NewFlagSet("possessio-support-bridge", flag.ExitOnError)
	socket := fs.String("socket", "/run/possessio/remote-support.sock", "Unix socket the console talks to")
	group := fs.String("socket-group", "", "numeric group allowed to open the socket (the console's account); empty keeps root only")
	state := fs.String("state", "/var/lib/possessio-support", "history, signed recordings and the recording signing key")
	tunnel := fs.String("tunnel", "quick", "public address: quick (cloudflared quick tunnel, no account), edge (route on the public edge) or local")
	cloudflared := fs.String("cloudflared", "cloudflared", "cloudflared command (a path, or a container command line)")
	edgeBase := fs.String("edge-base", "", "with -tunnel edge: the https base address the edge routes to -listen")
	listen := fs.String("listen", "127.0.0.1:0", "local HTTP listener of a session (fixed port with -tunnel edge)")
	ctl := fs.String("ctl", "/usr/local/sbin/possessioctl", "the one command the \"adjust\" level may run with sudo")
	groups := fs.String("log-groups", "adm,systemd-journal,possessio", "groups (those that exist) that let the account read logs")
	home := fs.String("home", "/home/possessio-support", "home of the temporary account, removed at the end")
	heartbeat := fs.Duration("heartbeat", 30*time.Second, "end the session when the console is silent this long")
	installPath := fs.String("install", "/etc/possessio-support/install.json", "installation token from the package downloaded once from the console (0600)")
	minute := fs.Duration("minute-unit", time.Minute, "length of one minute of session time: only shorter, for end-to-end tests")
	_ = fs.Parse(os.Args[1:])
	if os.Geteuid() != 0 {
		log.Fatal("possessio-support-bridge must run as root: it creates and removes the support account")
	}
	var t rsupport.Tunnel
	switch *tunnel {
	case "quick":
		t = &rsupport.QuickTunnel{Command: strings.Fields(*cloudflared)}
	case "edge":
		if *listen == "127.0.0.1:0" {
			log.Fatal("-tunnel edge needs a fixed -listen port for the edge route")
		}
		t = rsupport.EdgeTunnel{Base: *edgeBase}
	case "local":
		t = rsupport.LocalTunnel{}
	default:
		log.Fatal("-tunnel must be quick, edge or local")
	}
	if err := os.MkdirAll(*state, 0o700); err != nil {
		log.Fatal(err)
	}
	inst, err := rsupport.LoadInstall(*installPath)
	if err != nil { // no package from the console, no session (BK-RSUP14)
		log.Fatalf("installation token %s: %v (install the package downloaded from the console)", *installPath, err)
	}
	b, err := rsupport.New(rsupport.Config{StateDir: *state, Listen: *listen, Tunnel: t, HeartbeatTimeout: *heartbeat, MinuteUnit: *minute, Install: inst,
		System: &rsupport.HostSystem{Home: *home, CtlPath: *ctl, LogGroups: strings.Split(*groups, ",")},
		Logf:   log.Printf})
	if err != nil {
		log.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(*socket), 0o750); err != nil {
		log.Fatal(err)
	}
	_ = os.Remove(*socket)
	ln, err := net.Listen("unix", *socket)
	if err != nil {
		log.Fatal(err)
	}
	mode := os.FileMode(0o600)
	if *group != "" {
		gid, err := strconv.Atoi(*group)
		if err != nil {
			log.Fatal("-socket-group must be numeric")
		}
		if err := os.Chown(*socket, 0, gid); err != nil {
			log.Fatal(err)
		}
		_ = os.Chown(filepath.Dir(*socket), 0, gid)
		mode = 0o660
	}
	if err := os.Chmod(*socket, mode); err != nil {
		log.Fatal(err)
	}
	srv := &http.Server{Handler: b.ControlHandler(), ReadHeaderTimeout: 5 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		_ = b.Stop("bridge-shutdown") // the account never outlives the bridge
		_ = srv.Close()
	}()
	log.Printf("possessio-support-bridge listening on %s (tunnel %s)", *socket, *tunnel)
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatal(err)
	}
}

func verify(args []string) int {
	fs := flag.NewFlagSet("verify", flag.ExitOnError)
	key := fs.String("key", "/var/lib/possessio-support/recording-signing.key.pub", "the bridge's recording public key (authorized_keys form)")
	_ = fs.Parse(args)
	if fs.NArg() != 1 {
		fmt.Fprintln(os.Stderr, "usage: possessio-support-bridge verify [-key file.pub] recording.cast")
		return 2
	}
	pub, err := rsupport.LoadPublicKey(*key)
	if err == nil {
		err = rsupport.VerifyFile(fs.Arg(0), pub)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "verify:", err)
		return 1
	}
	fmt.Println("recording intact and signed by the bridge")
	return 0
}
