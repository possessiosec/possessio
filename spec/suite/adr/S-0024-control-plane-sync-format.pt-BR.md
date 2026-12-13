# S-0024 · Sync do plano de controle: JWS em serialização geral, delegação de uma raiz fixada, piso no gate

[English](S-0024-control-plane-sync-format.md) · **Português (Brasil)**

- Status: **aceito** pelo mantenedor em 2026-11-29 como está · proposto em 2026-11-28, aplicado na implementação de [control-plane-sync.pt-BR.md](../control-plane-sync.pt-BR.md) (M7) com a opção mais conservadora de cada escolha
- Contexto: o BK-R11 permitia "JWS ES256 ou COSE" e deixava em aberto como uma chave de assinatura encadeia até a raiz fixada e onde fica o piso local do BK-R14. A implementação precisava de uma resposta para cada um antes de escrever um caso de contrato.

## Decisões

1. **JWS ES256, não COSE.** Todos os componentes da suíte já verificam JWS ES256 (DPoP, tokens, `Possessio-Context`, pacotes do guard) com parser estrito próprio; nenhum lê CBOR. COSE poria mais um parser no processo tier-0 sem ganho de força.
2. **Serialização JSON geral (RFC 7515 §7.2.1).** A assinatura do control plane e a segunda assinatura local cobrem os mesmos bytes do payload: a segunda parte assina exatamente o que a primeira assinou, e acrescentá-la nunca mexe no payload.
3. **Payload canônico (RFC 8785 restrita).** O digest, a checagem de idempotência e o acordo entre o gate e a CLI dependem de uma só forma em bytes. Restringir a nomes ASCII e inteiros seguros tira os dois pontos em que implementações de JCS divergem (ordem UTF-16, formatação de número).
4. **Delegação assinada pela raiz fixada, não X.509.** Um JWS curto da raiz nomeia a chave do control plane, a organização e a janela de validade. O verificador não monta caminho de certificados, não aplica restrição de nome nem tem revogação própria; a delegação vence, e uma nova custa uma assinatura da raiz.
5. **O piso fica na configuração do gate.** Raízes fixadas, segundos signatários (nunca uma raiz), teto da tolerância e desvio de relógio são locais; nada no bundle muda isso. A organização vem do certificado de cliente do gate, nunca do bundle nem da requisição.
6. **Afrouxar vai além das rotas.** Além de modo e proofs, CA de aparelho ou chave do IdP nova é afrouxamento: com uma assinatura, um control plane comprometido emitiria certificados ou tokens para qualquer usuário (ST-171). O anti-downgrade não desliga com nenhum número de assinaturas.
7. **Sem rollback por republicação.** Bundle com versão menor é recusado; voltar é assinar a versão seguinte com a política anterior. O `possessio-updater` para e chama alguém em vez de republicar.

## Consequências

- Rotação de chave do IdP pelo bundle exige a segunda assinatura local; uma implantação que rotaciona muito pode deixar `jwks` fora do bundle e usar `token.jwksUri`.
- As duas implementações do verificador (no gate e na CLI) só ficam iguais pelos casos de contrato; as duas os rodam.
- Residual: apagar o diretório de estado do gate volta o piso de rollback para a configuração local (ST-170).
