# Especificação da Possessio

[English](README.md) · **Português (Brasil)** · [Español](README.es.md) · [简体中文](README.zh-Hans.md)

Regras que o cliente (Swift, Kotlin) e o servidor (Go, e a biblioteca da integração JVM) aplicam igual. Cada regra tem vetor em
[`vectors/vectors.json`](vectors/vectors.json) quando dá para ter. Base: RFC 9449, RFC 8705, RFC 7638, RFC 7515, RFC 2986.

## 1. Chave

- **BK-K1** EC P-256, ES256. Nenhum outro algoritmo para as chaves de DPoP e mTLS (o módulo DBSC também aceita RS256 para chaves do navegador, BK-D6).
- **BK-K2** Não exportável e em hardware quando houver (Secure Enclave; StrongBox, depois TEE). A proteção obtida é exposta (`KeyProtection`).
- **BK-K3** Sem autenticação do usuário por uso de chave.
- **BK-K4** Chave DPoP por sessão de login. Chave mTLS por geração de certificado. Uma não reaproveita a outra.

## 2. JWK e thumbprint

- **BK-J1** O `jwk` do header tem só `kty`, `crv`, `x`, `y`.
- **BK-J2** `x` e `y` têm sempre 32 bytes, com zeros à esquerda (vetores `leadingZeroX`, `leadingZeroY`).
- **BK-J3** `jkt` = base64url(SHA-256(`{"crv":"P-256","kty":"EC","x":"…","y":"…"}`)), RFC 7638 (vetores `thumbprints`, `rfc7638`).

## 3. Proof

- **BK-P1** Header `typ` = `dpop+jwt`, `alg` = `ES256`.
- **BK-P2** Claims: `jti` (UUID v4 novo por envio), `htm` (maiúsculas), `htu`, `iat` (segundos, relógio corrigido), `ath` quando há access token, `nonce` quando o servidor mandou.
- **BK-P3** Assinatura JOSE R ‖ S de 64 bytes; DER convertido (vetores `der`).
- **BK-P4** `ath` = base64url(SHA-256(token em ASCII)) (vetores `ath`).
- **BK-P5** `htu`: esquema e host em minúsculas; porta padrão omitida (443/80); porta com zero à esquerda (`:0443`, `:08443`) ou fora de 1–65535 é recusada, nunca normalizada; caminho como enviado, sem decodificar nem normalizar barras; caminho vazio vira `/`; sem query e fragmento; host terminado em ponto (`api.example.com.`) é recusado, nunca normalizado (vetores `htu` e `htuInvalid`).

## 4. Cliente HTTP

- **BK-C1** Todo envio, inclusive repetição, leva proof novo.
- **BK-C2** Nonce guardado por origem (esquema + host + porta), atualizado por qualquer resposta com `DPoP-Nonce`.
- **BK-C3** No máximo uma repetição por chamada: `use_dpop_nonce` (401 com `WWW-Authenticate: DPoP error=…` ou 400 com corpo JSON), ou `invalid_dpop_proof` quando o `Date` da resposta moveu o relógio além do limite (padrão 5 s).
- **BK-C4** `invalid_token` e demais erros não são repetidos pela biblioteca.
- **BK-C5** Com DPoP ligado, redirects não são seguidos.
- **BK-C6** Corpo não reenviável (stream, one-shot) desliga a repetição.
- **BK-C7** `Authorization: DPoP <token>` com DPoP; `Bearer` sem. O cabeçalho `DPoP` vindo do chamador é sempre substituído.
- **BK-C8** Pinning SPKI por host com pelo menos 2 pins (chave atual e reserva offline). Falha vira erro tipado com o host (`PossessioError.pinning`, `PinningFailureException`), separado de erro de rede.
- **BK-C9** O deslocamento do relógio do servidor fica exposto. Falha de TLS por data do certificado vira erro tipado de relógio do aparelho (`deviceClockSuspect`, `DeviceClockException`); o app não apaga identidade nem pede login por causa dela. A classificação é explícita, pelas datas da cadeia contra o relógio do aparelho, e tem prioridade sobre "certificado não confiável": com pinning próprio o iOS só devolve `-999 cancelled` e o Android só "trust anchor not found".

## 5. mTLS

- **BK-M1** A identidade é lida a cada handshake; trocar a identidade e chamar `resetConnections` faz a próxima conexão usar o certificado novo.
- **BK-M2** Sem identidade, o handshake segue sem certificado; quem exige mTLS recusa.
- **BK-M3** `x5t#S256` = base64url(SHA-256(certificado DER)); a partir de hash hexadecimal (XFCC) é a mesma conversão (vetor `certificate`).
- **BK-M4** CSR PKCS#10 com subject vazio (ou só CN), SPKI P-256, atributos vazios e `ecdsa-with-SHA256`; aceito por `openssl req -verify`.
- **BK-M5** Renovação do certificado: só a partir de `renewAfter`; backoff exponencial com teto e jitter entre falhas; `Retry-After` de 429/503 respeitado; espera nunca além de `notAfter`; vencido pede nova matrícula.

## 6. Validação no servidor

Na ordem, com o motivo de recusa entre parênteses:

1. exatamente um cabeçalho DPoP, até 8 KiB (`MISSING`, `MULTIPLE`, `MALFORMED`);
2. JWT com três partes base64url, header e payload JSON estritos (sem membro duplicado, escape `\u` com exatamente quatro dígitos hex), sem `crit` (`MALFORMED`);
3. `typ` e `alg` (`TYP`, `ALG`);
4. `jwk` público P-256, sem `d`, 32 bytes em base64url canônico (sem padding, bits finais em zero), ponto na curva (`JWK`); assinatura (`SIGNATURE`);
5. `htm` e `htu`, comparando as duas URLs normalizadas por BK-P5 (`HTM`, `HTU`);
6. `iat` inteiro dentro de [agora − idade máxima, agora + tolerância] (`IAT`);
7. `nonce` válido quando exigido ou presente com verificador (`NONCE`, responde `use_dpop_nonce`);
8. `jti` com 8 a 128 caracteres (`MALFORMED`);
9. `ath` igual ao token recebido (`ATH`) e `jkt` igual a `cnf.jkt` (`JKT_MISMATCH`), antes de gravar o `jti`;
10. `jti` inédito por `jkt` dentro da janela (`JTI`).

- **BK-S1** Anti-downgrade: `cnf.jkt` exige esquema DPoP e proof da mesma chave; `cnf.x5t#S256` exige o mesmo certificado. Vale em toda fase de rollout.
- **BK-S2** Respostas: 401 `WWW-Authenticate: DPoP error="invalid_dpop_proof"|"use_dpop_nonce"|"invalid_token", algs="ES384 ES256"`; 400 `{"error":"…"}` no token endpoint.
- **BK-S3** O `htu` esperado é a URL pública, reconstruída por configuração ou por cabeçalhos da borda confiável.
- **BK-S4** Logs com `jkt` e motivo; nunca o proof nem o token.
- **BK-S5** Vínculo ao aparelho no servidor (padrão recomendado): com DPoP obrigatório, o `jkt` do proof precisa estar registrado para um aparelho ativo do mesmo `sub`; um certificado apresentado precisa ser o registrado. `cnf.x5t#S256` no token é camada extra opcional e, quando presente, continua sob BK-S1.
- **BK-S6** Nonce sem estado `<kid>.<janela>.<HMAC>`; a chave atual emite e as anteriores ainda validam, para a rotação não derrubar quem tem nonce em mãos.
- **BK-S7** Access token verificado pelo JWKS com várias chaves; `kid` desconhecido dispara nova busca com limite de taxa; falha de busca mantém as chaves conhecidas; nunca há aceitação sem chave.
- **BK-S8** Toda implementação de servidor passa nos casos de [`contract/`](contract/README.pt-BR.md) com os mesmos motivos de recusa.
