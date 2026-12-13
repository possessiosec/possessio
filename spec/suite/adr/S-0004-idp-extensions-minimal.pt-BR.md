# S-0004 · Extensões mínimas do IdP; certificado a partir de uma assertion assinada pelo edge

[English](S-0004-idp-extensions-minimal.md) · **Português (Brasil)**

- Status: **aceito** pelo mantenedor em 2026-11-27 · proposto em 2026-11-27
- Contexto: o Keycloak lê o certificado do cliente a partir de headers brutos escritos por um proxy e emite tokens vinculados a certificado para qualquer certificado que o header carregue; ele não lê XFCC. O código dentro do IdP roda com os privilégios do IdP.
- Decisão: `possessio-keycloak` entrega quatro peças pequenas, habilitadas separadamente: um provider de lookup X.509 que só aceita um certificado dentro de um JWS assinado pelo edge ou pelo gate (BK-I10..I13); um executor de client policy que verifica o device binding em `/token` e emite um scope exclusivo de enrollment para chaves desconhecidas (BK-I20..I23); um authenticator de passkey que encapsula o WebAuthn do Keycloak e vincula o código a `dpop_jkt` (BK-I30..I33); e eventos de revogação nos dois sentidos (BK-I40..I42). O enrollment permanece fora do IdP. Outros IdPs virão depois, conforme as capacidades permitirem.
- Alternativas rejeitadas: chamadas de enrollment e de CA dentro do Keycloak (amplia a superfície de ataque do IdP e acopla os upgrades); depender dos tokens vinculados a certificado do Keycloak (tudo ou nada por client, sem `cnf.jkt` em conjunto); um fork do Keycloak.
- Consequências: mais uma chave de assinatura (a chave da assertion do edge) no inventário; uma matriz de compatibilidade por release do Keycloak; IdPs sem hooks recebem binding apenas no gate.
