# possessio-keycloak

[English](README.md) · **Português (Brasil)**

Extensões do Keycloak 26.x para a suíte Possessio (decisão [S-0004](../../spec/suite/adr/S-0004-idp-extensions-minimal.pt-BR.md), regras [`BK-I*`](../../spec/suite/idp.pt-BR.md)). Um JAR para `providers/`; cada peça é ligada separadamente.

| Peça | Id do provider | Regras |
|---|---|---|
| Certificado do cliente só por asserção assinada da borda (`Possessio-Edge-Cert`); `x-ssl-client-cert`, `ssl-client-cert` e XFCC crus são ignorados | `x509cert-lookup` → `possessio` | BK-I10..I14 |
| Vínculo do aparelho no `/token` (código e refresh): pergunta ao gate se a chave DPoP é de um aparelho ativo do usuário | `client-policy-executor` → `possessio-device-binding` | BK-I20..I24, BK-I50 |
| Escopo só de matrícula para chave desconhecida, com falha fechada; grava o `jkt` na sessão | `protocol-mapper` → `possessio-binding-scope` | BK-I21, BK-I25 |
| Eventos de revogação para o cadastro (logout, usuário desativado ou apagado, credencial removida, senha trocada) | `eventsListener` → `possessio-revocation` | BK-I40, BK-I42..I44 |
| "Aparelho revogado" vindo do cadastro encerra as sessões correspondentes e seus refresh tokens | `realm-restapi-extension` → `possessio-events` | BK-I41, BK-I45 |

Fora deste módulo: o autenticador de passkey (BK-I30..I33, junto com o `possessio-passkey`) e a matrícula, que fica fora do IdP (BK-I51).

## Build

```sh
./gradlew :possessio-keycloak:providerJar   # java/keycloak/build/libs/possessio-keycloak-provider.jar
```

O JAR leva o `possessio-server` (nenhuma outra dependência). As classes do Keycloak são `compileOnly`.

## Configuração

As opções do servidor estão no [README em inglês](README.md#configure) (são as mesmas linhas de comando). No realm:

1. Client do app: público, PKCE `S256`, `dpop.bound.access.tokens=true`, sem token vinculado a certificado (BK-I23). Adicione o protocol mapper **Possessio device binding scope** (`enroll-scope`, padrão `enroll`).
2. Client policy: perfil com o executor `possessio-device-binding` (`allow-enrollment`) e política com uma condição que selecione o client do app (por exemplo, um client role).
3. Eventos: adicione o listener `possessio-revocation` e ligue os eventos administrativos com "Include representation", para ver "usuário desativado".
4. Rede: Keycloak alcançável só pela borda (BK-I13); `possessio-events` alcançável só pelo cadastro.

Comportamento na falha: gate não configurado, fora do ar, lento (> 500 ms) ou com resposta inesperada quer dizer sem token. O Keycloak 26.x responde a troca de código recusada com `400 invalid_grant` seja qual for o pedido do executor, então o motivo vai em `error_description` (`device binding unavailable`, `device not registered`, `device not allowed`); o refresh recusado mantém o 503.

## Testes

- Unidade: `./gradlew :possessio-keycloak:test` (não precisa de Keycloak).
- Ponta a ponta contra um Keycloak de verdade (distribuição zip, sem Docker): `python3 -I java/keycloak/e2e/run.py <pasta do keycloak> <jar do provider>`; precisa de JDK 21, `keytool` e Python com `cryptography` e `requests`. Sobe um gate e um cadastro falsos em HTTPS com corpo assinado e confere os critérios de aceite do `idp.md` §3 (1, 2 e 4).

| Keycloak | Unidade | Ponta a ponta |
|---|---|---|
| 26.8.4 | passa | 28/28 |
| 26.8.3 (JAR compilado contra a 26.8.4) | passa | 28/28 |

Versão mínima do servidor: 26.8.3. Nas anteriores, quem entra por um provedor de identidade externo (identity brokering) pode assumir qualquer conta local do realm ([CVE-2026-127227](https://www.keycloak.org/2026/12/keycloak-2683-released)); a imagem do Possessio traz a 26.8.4.
