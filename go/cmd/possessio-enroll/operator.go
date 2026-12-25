// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"time"
)

// Operador pela linha de comando (BK-CD82): "possessio-enroll operator revoke|suspend|resume" roda dentro do contêiner
// do serviço (deploy/container/devices.sh, com docker exec) e fala só com o listener do operador deste mesmo processo,
// no loopback. Assim o possessio-enroll continua o único escritor do cadastro (BK-A30), com a auditoria encadeada, a
// revogação do certificado e o aviso ao IdP.

var (
	cliDevice = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
	cliName   = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)
	cliReason = regexp.MustCompile(`^[A-Za-z0-9._ -]{1,64}$`)
)

const operatorUsage = "uso: possessio-enroll operator revoke|suspend|resume -device ID -by NOME -request ID"

// operatorCommand devolve o código de saída: 0 feito (ou já estava assim), 1 recusado ou fora do ar, 2 uso.
func operatorCommand(args []string, addr string, out, errOut io.Writer) int {
	if len(args) == 0 {
		_, _ = fmt.Fprintln(errOut, operatorUsage) // saída de texto: sem o que fazer se falhar
		return 2
	}
	action := args[0]
	fs := flag.NewFlagSet("operator", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	device, by, request := fs.String("device", "", ""), fs.String("by", "", ""), fs.String("request", "", "")
	known := action == "revoke" || action == "suspend" || action == "resume"
	if !known || fs.Parse(args[1:]) != nil || fs.NArg() != 0 ||
		!cliDevice.MatchString(*device) || !cliName.MatchString(*by) || !cliName.MatchString(*request) {
		_, _ = fmt.Fprintln(errOut, operatorUsage)
		return 2
	}
	if !loopback(addr) {
		_, _ = fmt.Fprintln(errOut, "possessio-enroll: o listener do operador não está em loopback")
		return 2
	}
	if reason := callOperator(addr, action, *device, *by, *request); reason != "" {
		_, _ = fmt.Fprintf(errOut, "refused %s\n", reason)
		return 1
	}
	_, _ = fmt.Fprintf(out, "ok %s %s\n", action, *device)
	return 0
}

// callOperator devolve vazio só com a confirmação do serviço para este aparelho e esta ação.
func callOperator(addr, action, device, by, request string) string {
	body, err := json.Marshal(map[string]string{"actor": by, "request_id": request})
	if err != nil {
		return "request.MALFORMED"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://localhost/", bytes.NewReader(body))
	if err != nil {
		return "request.MALFORMED"
	}
	req.URL.Path = "/v1/operator/devices/" + device + "/" + action
	req.Header.Set("content-type", "application/json")
	// o destino é sempre o listener em loopback: endereço fixo no dialer, sem o proxy do ambiente nem redirecionamento
	dial := func(ctx context.Context, _, _ string) (net.Conn, error) {
		return (&net.Dialer{}).DialContext(ctx, "tcp", addr)
	}
	client := &http.Client{Transport: &http.Transport{Proxy: nil, DialContext: dial, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		return "unavailable.SERVICE"
	}
	defer func() { _ = res.Body.Close() }()
	var reply struct {
		DeviceID string `json:"device_id"`
		Action   string `json:"action"`
		Reason   string `json:"reason"`
	}
	err = json.NewDecoder(io.LimitReader(res.Body, 64<<10)).Decode(&reply)
	if err == nil && res.StatusCode == http.StatusOK && reply.DeviceID == device && reply.Action == action {
		return ""
	}
	if err == nil && res.StatusCode != http.StatusOK && cliReason.MatchString(reply.Reason) {
		return reply.Reason
	}
	return fmt.Sprintf("unavailable.HTTP_%d", res.StatusCode)
}
