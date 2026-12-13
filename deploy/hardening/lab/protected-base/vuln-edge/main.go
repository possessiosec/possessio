// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

// vuln-edge simula, só no laboratório, uma falha desconhecida na pilha HTTP/2 da borda que vira execução de código
// (um "http2shell"). Fala HTTP/2 sem TLS (h2c) e tem dois defeitos plantados de propósito, cada um um cenário fixo:
//   - o cabeçalho x-h2-debug dispara um shell com um comando constante (o atacante ganha comando);
//   - o cabeçalho x-h2-callback faz o processo abrir conexão para um destino do laboratório (shell reverso, segundo
//     estágio): "atacante" vai a LAB_ATTACKER e "par" a LAB_PEER, os dois definidos pelo lab.sh ao subir o contêiner.
//
// Nada do pedido vira comando nem endereço: o laboratório mede o exec e a conexão de saída do processo da borda, não
// a injeção. Roda como /usr/local/bin/envoy dentro do contêiner, o mesmo caminho do Envoy real, para que a base
// protegida o reconheça como processo da borda. Nunca use fora do lab (S-0053, critério de aceitação 5).
package main

import (
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"strconv"
	"time"
)

// debugCommand é o comando que o defeito plantado executa: mostra o usuário e a máquina, como o primeiro passo de um
// atacante.
const debugCommand = "id; hostname"

func main() {
	targets := map[string]string{"atacante": os.Getenv("LAB_ATTACKER"), "par": os.Getenv("LAB_PEER")}
	p := new(http.Protocols)
	p.SetHTTP1(true)
	p.SetUnencryptedHTTP2(true)
	s := &http.Server{Addr: ":8080", Handler: handler(targets), Protocols: p, ReadHeaderTimeout: 5 * time.Second}
	log.Fatal(s.ListenAndServe())
}

// handler responde com os dois defeitos plantados; targets dá o endereço de cada destino pelo nome.
func handler(targets map[string]string) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("x-h2-debug") != "" {
			out, err := exec.Command("/bin/sh", "-c", debugCommand).CombinedOutput()
			if err != nil {
				_, _ = io.WriteString(w, "exec: falhou\n")
			} else {
				_, _ = io.WriteString(w, "exec: ok\n")
				_, _ = w.Write(out)
			}
		}
		if name := r.Header.Get("x-h2-callback"); name != "" {
			addr := targets[name]
			switch {
			case addr == "":
				_, _ = io.WriteString(w, "callback: destino desconhecido\n")
			default:
				c, err := net.DialTimeout("tcp", addr, 3*time.Second)
				if err != nil {
					_, _ = io.WriteString(w, "callback: falhou\n")
				} else {
					_, _ = io.WriteString(c, "pwned from edge\n")
					_ = c.Close()
					_, _ = io.WriteString(w, "callback: conectado\n")
				}
			}
		}
		_, _ = io.WriteString(w, "ok proto=HTTP/"+strconv.Itoa(r.ProtoMajor)+"\n")
	})
	return mux
}
