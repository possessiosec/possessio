// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package zone

import (
	"bytes"
	"compress/gzip"
	"errors"
	"strconv"
	"strings"
)

// Bomba de compressão só no transporte (S-0066, BK-TRAP22, ST-994..ST-996), a única variante de bomba que a spec
// admite (decisão registrada em edge-secret-files.md): NÃO é a recursiva nem a que lota disco (essas ficam
// recusadas, BK-TRAP20). É uma resposta com `Content-Encoding: gzip` cujo corpo, pequeno, se expande até um teto
// fixo SÓ NA MEMÓRIA de quem escolhe descomprimir sozinho. Não grava nada em disco, não é recursiva (uma passada
// de gzip, teto fixo de bytes) e some quando o processo do atacante fecha. Um cliente educado com teto de descompressão para no teto dele e nada
// sofre; um scanner ou agente que descomprime sem limite infla até o teto e gasta memória à toa.
//
// Só vale para sessão já desviada para a jaula (todo tráfego da zona já é atacante confirmado), só quando o cliente
// anunciou que aceita gzip, e desligada por padrão. O corpo comprimido é constante e calculado uma vez: o custo para
// nós é ~alguns KiB enviados por resposta, e o teto por origem e o total são os da capacidade da zona.

// SqueezeConfig são os parâmetros da bomba de transporte.
type SqueezeConfig struct {
	MaxInflatedBytes int // tamanho para o qual o corpo se expande na memória de quem descomprime
}

// DefaultSqueezeConfig — 8 MiB inflados (um corpo comprimido de poucos KiB).
func DefaultSqueezeConfig() SqueezeConfig { return SqueezeConfig{MaxInflatedBytes: 8 << 20} }

// Validate confere o teto: no mínimo 1 MiB, no máximo 64 MiB. O limite de cima é de propósito modesto: a intenção é
// pesar na memória de um scanner, não derrubar de vez uma máquina inteira.
func (c SqueezeConfig) Validate() error {
	if c.MaxInflatedBytes < 1<<20 || c.MaxInflatedBytes > 64<<20 {
		return errors.New("squeeze: MaxInflatedBytes in [1MiB, 64MiB]")
	}
	return nil
}

// Squeeze é a bomba de transporte pronta: o corpo comprimido é calculado uma vez no início.
type Squeeze struct {
	cfg      SqueezeConfig
	body     []byte // gzip de MaxInflatedBytes de enchimento
	inflated int
}

// NewSqueeze monta a bomba; configuração inválida entra em pânico. O enchimento é um texto repetido (não só zeros),
// para não parecer um arquivo vazio a quem olhar o conteúdo depois de inflar.
func NewSqueeze(cfg SqueezeConfig) *Squeeze {
	if err := cfg.Validate(); err != nil {
		panic("zone: " + err.Error())
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	line := []byte("0000000000000000000000000000000000000000000000000000000000000000\n")
	written := 0
	for written < cfg.MaxInflatedBytes {
		n := min(len(line), cfg.MaxInflatedBytes-written)
		if _, err := zw.Write(line[:n]); err != nil {
			break
		}
		written += n
	}
	_ = zw.Close()
	return &Squeeze{cfg: cfg, body: buf.Bytes(), inflated: written}
}

// Config devolve a configuração.
func (s *Squeeze) Config() SqueezeConfig { return s.cfg }

// acceptsGzip diz se o cabeçalho Accept-Encoding do cliente lista gzip (sem q=0). Simples de propósito: só mandamos a
// bomba a quem disse que descomprime gzip.
func acceptsGzip(acceptEncoding string) bool {
	for _, part := range strings.Split(strings.ToLower(acceptEncoding), ",") {
		tok := strings.TrimSpace(part)
		name, rest, _ := strings.Cut(tok, ";")
		name = strings.TrimSpace(name)
		if name == "gzip" || name == "*" {
			if strings.Contains(strings.ReplaceAll(rest, " ", ""), "q=0") &&
				!strings.Contains(strings.ReplaceAll(rest, " ", ""), "q=0.") {
				continue // q=0 desliga este codec
			}
			return true
		}
	}
	return false
}

// Apply troca o corpo de uma resposta 200 sem codificação pela bomba, quando o cliente aceita gzip. Devolve a
// resposta (mudada ou não) e se aplicou. Não mexe em resposta que já tem Content-Encoding, em erro, nem em corpo
// vazio: a bomba substitui conteúdo comum por um corpo que infla na descompressão.
func (s *Squeeze) Apply(acceptEncoding string, resp FakeResponse) (FakeResponse, bool) {
	if resp.Status != 200 || len(resp.Body) == 0 || !acceptsGzip(acceptEncoding) {
		return resp, false
	}
	if resp.Headers == nil {
		resp.Headers = map[string]string{}
	}
	for k := range resp.Headers {
		if strings.EqualFold(k, "content-encoding") {
			return resp, false
		}
	}
	resp.Headers["content-encoding"] = "gzip"
	resp.Headers["vary"] = "Accept-Encoding"
	resp.Headers["content-length"] = strconv.Itoa(len(s.body))
	resp.Body = append([]byte(nil), s.body...)
	return resp, true
}
