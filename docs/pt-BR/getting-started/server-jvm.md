# Início rápido: integração JVM

[English](../../getting-started/server-jvm.md) · **Português (Brasil)** · [Español](../../es/getting-started/server-jvm.md) · [简体中文](../../zh-Hans/getting-started/server-jvm.md)

O `possessio-server` valida proofs DPoP e vínculos de token em qualquer serviço na JVM 17+, servlet filter, plugin de gateway ou sidecar. Ele não depende de nada além do JDK e é seguro para uso concorrente.

Os passos abaixo **não** fazem o parse nem a verificação do access token em si. A sua biblioteca de JWT ou a introspecção do token entrega a claim `cnf`; o Possessio confere que a requisição prova o que o `cnf` diz. (Para verificar o token pelo JWKS do IdP, veja `AccessTokenVerifier` na [referência da API](../api/jvm.md#access-tokens-e-jwks).)

## 1. Adicione a dependência

```kotlin
implementation("dev.possessio:possessio-server:0.1.0")
```

```xml
<dependency>
  <groupId>dev.possessio</groupId>
  <artifactId>possessio-server</artifactId>
  <version>0.1.0</version>
</dependency>
```

## 2. Monte o validador uma vez

```java
byte[] nonceSecret = loadSecret("dpop-nonce-secret");            // 32+ bytes aleatórios, iguais em todos os nós
StatelessNonceService nonces = new StatelessNonceService(nonceSecret, Duration.ofMinutes(5), Clock.systemUTC());

DPoPProofValidator validator = DPoPProofValidator.builder()
    .replayCache(redisReplayCache)          // compartilhado entre nós; veja abaixo
    .nonceVerifier(nonces)
    .requireNonce(true)                     // opcional; veja "Nonces"
    .maxAge(Duration.ofSeconds(60))         // padrão 300 s
    .clockSkew(Duration.ofSeconds(60))      // padrão 60 s
    .build();
```

## 3. Valide cada requisição

```java
// 1. Token: verifique assinatura/validade com a sua biblioteca e leia o cnf.
TokenBinding.Authorization auth = TokenBinding.parseAuthorization(request.getHeader("Authorization"));
Map<String, Object> cnf = verifiedClaims(auth.token()).cnf();     // pode ser null
String cnfJkt = cnf == null ? null : (String) cnf.get("jkt");

// 2. htu público, vindo da borda confiável, nunca da URL interna.
String htu = PublicHtu.from(trustedForwardedProto, trustedForwardedHost, request.getRequestURI());

// 3. Proof (só quando o cliente usou o esquema DPoP ou o token está vinculado ao DPoP).
ValidatedProof proof = null;
List<String> dpop = Collections.list(request.getHeaders("DPoP"));
if (!dpop.isEmpty() || cnfJkt != null || "dpop".equalsIgnoreCase(auth.scheme())) {
    proof = validator.validate(new DPoPRequest(dpop, request.getMethod(), htu, auth.token(), cnfJkt));
}

// 4. Certificado apresentado na borda (mTLS), se houver.
String presentedX5t = trustedClientCertificateThumbprint(request);  // veja abaixo, ou null

// 5. Anti-downgrade: a requisição precisa provar aquilo a que o token está vinculado.
TokenBinding.Result binding = TokenBinding.check(cnf, auth.scheme(),
    proof == null ? null : proof.jkt(), presentedX5t);

// 6. Vínculo ao aparelho (padrão recomendado): a chave do proof está registrada para um
//    aparelho ativo deste usuário; um certificado apresentado precisa ser o registrado.
DeviceRecord device = DeviceBinding.check(registry.findByJkt(proof == null ? null : proof.jkt()),
    verifiedClaims(auth.token()).subject(), proof == null ? null : proof.jkt(), presentedX5t);
```

`TokenBinding.check` devolve `BEARER`, `DPOP`, `MTLS` ou `DPOP_AND_MTLS`. Use o resultado para aplicar política por rota, por exemplo "esta rota exige `DPOP` ou mais forte".

`DeviceBinding.check` é o vínculo ao aparelho no servidor do padrão recomendado (DPoP obrigatório, `cnf.x5t#S256` opcional). A busca no cadastro é sua: indexe por `jkt` (ou pelo thumbprint do certificado, ou pelo id do aparelho), use cache curto, invalide na revogação e recuse quando o cadastro estiver fora do ar. As falhas (`UNKNOWN_DEVICE`, `REVOKED`, `USER_MISMATCH`, `KEY_NOT_REGISTERED`, `CERTIFICATE_MISMATCH`) devem ser respondidas com 401 ou 403 e nunca repassadas ao backend.

## 4. Responda os erros do jeito certo

```java
} catch (DPoPValidationException e) {
    if (e.useDPoPNonce()) response.setHeader("DPoP-Nonce", nonces.current());
    response.setStatus(401);
    response.setHeader("WWW-Authenticate", e.wwwAuthenticate());   // DPoP error="…", algs="ES384 ES256"
    log.info("dpop_reject reason={}", e.reason());                  // nunca o proof nem o token
} catch (TokenBindingException e) {
    response.setStatus(401);
    response.setHeader("WWW-Authenticate", "DPoP error=\"invalid_token\", algs=\"ES256\"");
    log.info("binding_reject reason={}", e.reason());
}
```

No token endpoint, responda `400` com `e.tokenEndpointBody()` (`{"error":"…"}`) em vez de `WWW-Authenticate`.

Mande o nonce atual também nas respostas de sucesso (`DPoP-Nonce: nonces.current()`), para os clientes pegarem a janela seguinte antes de a antiga vencer.

## 5. Certificados de cliente repassados (mTLS)

Quando a borda termina o TLS, ela repassa o certificado de cliente num cabeçalho. Para um `x-forwarded-client-cert` no estilo do Envoy:

```java
List<Xfcc.Element> hops = Xfcc.parse(request.getHeader("x-forwarded-client-cert"));
Xfcc.Element client = hops.get(0);           // o elemento acrescentado pela sua borda confiável
String presentedX5t = client.hash() != null
    ? client.x5tS256()                        // a partir do campo Hash (SHA-256 em hex)
    : CertificateBinding.x5tS256(client.certificateDer().orElseThrow());
Optional<String> deviceId = client.uriWithPrefix("urn:example:device:");
```

Se a sua borda repassa o certificado em outro cabeçalho (PEM ou DER em base64), decodifique e chame `CertificateBinding.x5tS256(der)`.

Aceite esse cabeçalho **só** da borda confiável, e garanta que a borda apague qualquer cópia mandada pelo cliente. Veja [Requisitos de servidor](../server-requirements.md#5-borda-e-terminação-tls).

## 6. Cache de replay em produção

O `InMemoryReplayCache` é para um nó só e para testes. Com vários nós, implemente `ReplayCache` sobre um armazenamento compartilhado. A operação precisa ser atômica:

```java
ReplayCache redisReplayCache = (jkt, jti, ttl) ->
    "OK".equals(redis.set("dpop:" + jkt + ":" + jti, "1", SetParams.setParams().nx().px(ttl.toMillis())));
```

O validador grava o par `(jkt, jti)` só depois de todas as outras checagens passarem, então um proof inválido não enche o cache nem "queima" um `jti` legítimo. O TTL que ele passa é `maxAge + clockSkew`, o que basta: um proof mais velho já falha no `iat`.

Decida o que acontece quando o cache cai. Deixar passar transforma o DPoP num token bearer com passos a mais; recuse, ou só degrade em rotas de baixo risco.

## 7. Nonces

- **Não obrigatório** (`requireNonce(false)`, padrão): um nonce no proof é conferido se houver verificador configurado; proofs sem nonce passam só por `iat` e `jti`.
- **Obrigatório**: todo proof precisa trazer um nonce válido. Os clientes obtêm um por `use_dpop_nonce` e a biblioteca repete uma vez. Janelas e `maxAge` mais curtos reduzem o valor de proofs calculados antes.

O `StatelessNonceService` deriva o nonce de um HMAC da janela de tempo. Nada é gravado; a janela atual e a anterior são aceitas. Todos os nós precisam do mesmo segredo.

Próximo: [Referência da API (integração JVM)](../api/jvm.md) e [Requisitos de servidor](../server-requirements.md).
