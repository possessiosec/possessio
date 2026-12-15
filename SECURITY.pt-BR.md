# Política de segurança

[English](SECURITY.md) · **Português (Brasil)** · [Español](SECURITY.es.md) · [简体中文](SECURITY.zh-Hans.md)

## Versões suportadas

| Versão | Suporte |
|---|---|
| 0.x | correções de segurança na última versão menor |

Antes da 1.0 a API pode mudar entre versões menores.

## Como reportar

Não abra issue pública para vulnerabilidades. Envie o relato em particular:

<!-- security-contact:start (swap this block if the channel changes) -->
**Contato de segurança:** [relate uma vulnerabilidade em particular no GitHub](https://github.com/possessiosec/possessio/security/advisories/new) (GitHub Security Advisories).
<!-- security-contact:end -->

Inclua:

- versão e plataforma afetadas;
- passos para reproduzir ou prova de conceito;
- impacto esperado.

Resposta inicial em até 5 dias úteis. Divulgação coordenada: combinamos a data depois da correção, com prazo máximo de 90 dias.

## Escopo e garantias

A Possessio implementa o lado cliente e a validação de servidor de DPoP (RFC 9449) e de tokens vinculados a certificado (RFC 8705). Ela **não** substitui:

- atestação de app e aparelho;
- proteção contra engenharia reversa e hooking do app;
- a PKI que emite os certificados de dispositivo;
- a política de sessão e de refresh do servidor de autorização.

Num aparelho com root ou jailbreak, uma chave em software pode ser extraída. Registre `KeyProtection` em telemetria e decida a política para aparelhos sem hardware.

## Regras de projeto que protegem você

- Só ES256. O validador recusa `none`, `HS*`, `crit`, JWK com membro privado e ponto fora da curva.
- JSON estrito no servidor: membro duplicado, aninhamento profundo e dados após o objeto são recusados.
- Proof nunca reaproveitado: todo envio, inclusive repetição, gera `jti` novo. Proof inválido não "queima" o `jti`.
- Uma repetição no máximo por chamada (`use_dpop_nonce` ou relógio errado).
- Sem redirect com DPoP: o proof foi assinado para a URL original.
- Anti-downgrade: token com `cnf.jkt` nunca passa como Bearer; token com `cnf.x5t#S256` nunca passa sem o certificado.
- Erros e logs não carregam proof, token nem chave.

Veja também [Segurança e modelo de ameaças](docs/pt-BR/security.md).
