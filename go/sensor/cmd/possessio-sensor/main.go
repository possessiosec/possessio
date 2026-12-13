// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command possessio-sensor is the read-only host sensor of spec/suite/sensor.md.
package main

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"flag"
	"io"
	"os"
	"os/signal"
	"runtime"
	"runtime/debug"
	"strings"
	"syscall"
	"time"

	"possessio/sensor/internal/agent"
	"possessio/sensor/internal/cli"
	"possessio/sensor/internal/discover"
	"possessio/sensor/internal/enroll"
	"possessio/sensor/internal/fim"
	"possessio/sensor/internal/hostprio"
	"possessio/sensor/internal/tier"
	"possessio/sensor/internal/webcode"
)

// Set at build time: -ldflags "-X main.version=... -X main.buildTier=legacy-linux".
var (
	version   = "0.1.0-dev"
	buildTier = tier.Modern
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

const usage = `usage: possessio-sensor <command>
  version                       print version, tier and platform
  keygen --out FILE             create the sensor key (never overwrites)
  scan ROOT                     scan a directory and print a summary
  discover [--nginx F] [--apache F]  propose roots and logs from server config
  auditd-rules --roots A,B      print auditd watch rules for the operator
  run --config FILE [--once]    run the sensor
  enroll --collector URL --pin HEX --code CODE --id ID [--key F] [--client-key F] [--client-cert F] [--wait 15m]
                                generate this server's keys and enroll with a single-use code from the console
`

func run(args []string, stdout, stderr io.Writer) (code int) {
	cout := cli.New(stdout)
	cerr := cli.New(stderr)
	defer func() { code = cli.Exit(code, cout, cerr) }() // saída que falhou não passa por lida
	if len(args) == 0 {
		cerr.Print(usage)
		return 2
	}
	switch args[0] {
	case "version":
		cout.Printf("possessio-sensor %s tier=%s os=%s arch=%s go=%s host_release=%s host_needs=%s\n",
			version, buildTier, runtime.GOOS, runtime.GOARCH, runtime.Version(), tier.HostRelease(), tier.Required(runtime.GOOS, tier.HostRelease()))
		return 0
	case "enroll":
		fs := flag.NewFlagSet("enroll", flag.ContinueOnError)
		fs.SetOutput(stderr)
		col := fs.String("collector", "", "collector base URL, https://host:port")
		pinHex := fs.String("pin", "", "SHA-256 of the collector's public key, hex (shown by the console)")
		code := fs.String("code", "", "single-use code from the console")
		id := fs.String("id", "", "sensor id")
		keyPath := fs.String("key", "/var/lib/possessio-sensor/sensor.key", "Ed25519 key of this sensor (created if missing; point key_file in sensor.json at it)")
		ck := fs.String("client-key", "/var/lib/possessio-sensor/client.key", "mTLS client key (created if missing)")
		cc := fs.String("client-cert", "/var/lib/possessio-sensor/client.crt", "mTLS client certificate (written when issued)")
		wait := fs.Duration("wait", 15*time.Minute, "how long to wait for the console's approval")
		if fs.Parse(args[1:]) != nil || *col == "" || *code == "" || *id == "" {
			cerr.Print(usage)
			return 2
		}
		pin, err := hex.DecodeString(*pinHex)
		if err != nil || len(pin) != 32 {
			cerr.Println("--pin must be 64 hex characters")
			return 2
		}
		priv, err := agent.LoadKey(*keyPath)
		var pub ed25519.PublicKey
		if err == nil {
			pub = priv.Public().(ed25519.PublicKey)
		} else if os.IsNotExist(err) {
			if pub, err = agent.Keygen(*keyPath); err != nil {
				cerr.Println(err)
				return 1
			}
		} else {
			cerr.Println(err)
			return 1
		}
		if err := enroll.Enroll(enroll.AgentOptions{Collector: *col, Code: strings.TrimSpace(*code), ID: *id, Pub: pub, ClientKey: *ck, ClientCert: *cc,
			OS: runtime.GOOS + " " + tier.HostRelease(), Arch: runtime.GOARCH, Version: version, Wait: *wait, Every: 5 * time.Second,
			HTTP: enroll.PinnedClient(pin), Out: stdout, Sleep: time.Sleep}); err != nil {
			cerr.Println(err)
			return 1
		}
		return 0
	case "keygen":
		fs := flag.NewFlagSet("keygen", flag.ContinueOnError)
		fs.SetOutput(stderr)
		out := fs.String("out", "", "key file")
		if fs.Parse(args[1:]) != nil || *out == "" {
			return 2
		}
		pub, err := agent.Keygen(*out)
		if err != nil {
			cerr.Println(err)
			return 1
		}
		cout.Printf("public key (register it in the collector): %s\n", base64.StdEncoding.EncodeToString(pub))
		return 0
	case "scan":
		if len(args) != 2 {
			return 2
		}
		res, err := fim.Scan(args[1], fim.Options{})
		if err != nil {
			cerr.Println(err)
			return 1
		}
		_ = json.NewEncoder(stdout).Encode(map[string]interface{}{ // saída de terminal
			"entries": len(res.Entries), "merkle": res.Root, "unreadable": res.Unreadable,
			"too_large": res.TooLarge, "routes": len(webcode.Routes(res)),
		})
		return 0
	case "discover":
		fs := flag.NewFlagSet("discover", flag.ContinueOnError)
		fs.SetOutput(stderr)
		ng := fs.String("nginx", "", "nginx.conf")
		ap := fs.String("apache", "", "httpd.conf")
		if fs.Parse(args[1:]) != nil {
			return 2
		}
		out := map[string]discover.Proposal{}
		if *ng != "" {
			p, err := discover.Nginx(*ng)
			if err != nil {
				cerr.Println(err)
				return 1
			}
			out["nginx"] = p
		}
		if *ap != "" {
			p, err := discover.Apache(*ap)
			if err != nil {
				cerr.Println(err)
				return 1
			}
			out["apache"] = p
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			cerr.Println(err)
			return 1
		}
		return 0
	case "auditd-rules":
		fs := flag.NewFlagSet("auditd-rules", flag.ContinueOnError)
		fs.SetOutput(stderr)
		roots := fs.String("roots", "", "comma separated")
		if fs.Parse(args[1:]) != nil || *roots == "" {
			return 2
		}
		cout.Println("# Add to /etc/audit/rules.d/possessio-sensor.rules (the sensor never installs them, BK-N44)")
		for _, r := range strings.Split(*roots, ",") {
			if r = strings.TrimSpace(r); r != "" {
				cout.Printf("-w %s -p wa -k possessio_sensor\n", r)
			}
		}
		return 0
	case "run":
		return runSensor(args[1:], stderr)
	}
	cerr.Print(usage)
	return 2
}

func runSensor(args []string, stderr io.Writer) (code int) {
	cerr := cli.New(stderr)
	defer func() { code = cli.Exit(code, cerr) }() // saída que falhou não passa por lida
	fs := flag.NewFlagSet("run", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfg := fs.String("config", "", "configuration file")
	once := fs.Bool("once", false, "run one cycle and exit")
	if fs.Parse(args) != nil || *cfg == "" {
		return 2
	}
	if err := tier.Check(buildTier, runtime.GOOS, tier.HostRelease()); err != nil {
		cerr.Println(err) // BK-N12
		return 1
	}
	debug.SetMemoryLimit(64 << 20) // BK-N22, soft limit
	if err := hostprio.Lower(); err != nil {
		cerr.Println("warning: could not lower priority:", err)
	}
	a, err := agent.Load(*cfg, version, buildTier)
	if err != nil {
		cerr.Println(err)
		return 1
	}
	if *once {
		if err := a.Once(time.Now()); err != nil {
			cerr.Println(err)
		}
		return 0
	}
	_, hb := a.Interval()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	tick := time.NewTicker(hb)
	defer tick.Stop()
	if err := a.Once(time.Now()); err != nil {
		cerr.Println(err)
	}
	for {
		select {
		case <-stop:
			return 0
		case now := <-tick.C:
			if err := a.Cycle(now, a.ScanDue(now)); err != nil {
				cerr.Println(err)
			}
		}
	}
}
