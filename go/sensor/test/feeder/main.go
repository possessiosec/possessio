// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// Command feeder is a development stand-in for possessio-sensor on machines
// the sensor does not support (macOS laptops): it seals real envelopes with
// the sensor's own envelope and transport code and ships them over mTLS to a
// real possessio-collector. Used by go/console/test/local-e2e.sh; never
// packaged. Scenario: heartbeats, a new web shell (content evaluated by the
// collector), then a gap of three batches.
package main

import (
	"crypto/tls"
	"encoding/hex"
	"flag"
	"fmt"
	"os"
	"time"

	"possessio/sensor/internal/agent"
	"possessio/sensor/internal/envelope"
	"possessio/sensor/internal/fence"
	"possessio/sensor/internal/flows"
	"possessio/sensor/internal/transport"
)

func main() {
	url := flag.String("url", "", "collector envelopes URL")
	pin := flag.String("pin", "", "collector key pin, hex SHA-256")
	cert := flag.String("cert", "", "client certificate")
	key := flag.String("key", "", "client key")
	seed := flag.String("sensor-key", "", "file with the sensor private key (possessio-sensor keygen)")
	id := flag.String("id", "", "sensor id")
	osName := flag.String("os", "linux Ubuntu 16.04.7 LTS", "os reported in heartbeats")
	flag.Parse()
	c, err := tls.LoadX509KeyPair(*cert, *key)
	p, perr := hex.DecodeString(*pin)
	sk, kerr := agent.LoadKey(*seed)
	if err != nil || perr != nil || kerr != nil {
		fmt.Fprintln(os.Stderr, "feeder:", err, perr, kerr)
		os.Exit(2)
	}
	tc := transport.New(*url, c, p)
	s := envelope.NewSealer(*id, sk, 0, "")
	send := func(kind string, payload interface{}) {
		w, err := s.Seal(kind, payload, time.Now())
		if err == nil {
			err = tc.Send(w)
		}
		if err != nil {
			fmt.Fprintln(os.Stderr, "feeder:", kind, err)
			os.Exit(1)
		}
	}
	hb := agent.HeartbeatPayload{Version: "0.1.0", Tier: "modern", OS: *osName, Arch: "amd64", AnalysisMode: "collector", Pending: 0}
	send(envelope.KindHeartbeat, hb)
	send(envelope.KindEvent, map[string]interface{}{"event": "web_executable_change", "path": "upload/img_2231.php",
		"content": []byte(`<?php eval(base64_decode($_POST["x"]));`)})
	send(envelope.KindHeartbeat, hb)
	for i := 0; i < 3; i++ { // lost on the way: the collector accepts the next one with a gap alarm
		_, _ = s.Seal(envelope.KindLog, map[string]string{}, time.Now())
	}
	send(envelope.KindHeartbeat, hb)
	// The fence's reports for port 8080: started, then a simulation that would cut one source.
	// Flows as the agent aggregates them: the gate and an unexpected source come in on 80, the server calls a database.
	send(envelope.KindEvent, agent.EventPayload{Event: agent.EventFlows, Flows: []flows.Flow{
		{Dir: flows.In, Local: "10.0.2.15", Peer: "10.0.0.5", Port: 80, Proto: "tcp", Count: 3},
		{Dir: flows.In, Local: "10.0.2.15", Peer: "198.51.100.7", Port: 80, Proto: "tcp", Count: 1},
		{Dir: flows.Out, Local: "10.0.2.15", Peer: "10.0.3.9", Port: 3306, Proto: "tcp", Count: 2},
		{Dir: flows.Out, Local: "10.0.2.15", Peer: "10.0.4.20", Port: 6379, Proto: "tcp", Count: 1}}})
	send(envelope.KindEvent, fence.Report{Event: fence.EventPolicy, Result: fence.ResultOK, Policy: &fence.PolicySummary{Host: *id, Ports: []uint16{8080},
		RequiredApply: 1, ConfirmSeconds: 300, Operators: []fence.OperatorKey{{ID: "operador", SHA256: "9c1f3b2e44b219dde7a03c51a07e9c1f3b2e44b219dde7a03c51a07e9c1f3b2e"}}}})
	send(envelope.KindEvent, fence.Report{Event: fence.EventStart, Result: fence.ResultOK, Port: 8080})
	send(envelope.KindEvent, fence.Report{Event: fence.EventCommand, Result: fence.ResultOK, Action: fence.ActionSimulate, Seq: 1, Port: 8080,
		PlanHash: "b41e7c0d09c2", Plan: &fence.Plan{WouldBlock: []string{"10.20.4.17"}, AllowedSourceSeen: true}})
}
