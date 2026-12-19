// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.time.Clock;
import java.time.Duration;
import java.util.Base64;
import java.util.Map;
import java.util.Objects;

/**
 * Validador de proofs DPoP (RFC 9449 §4.3), na ordem da especificação. Aceita ES384 e ES256 por padrão (S-0064);
 * a curva e o tamanho da assinatura vêm do alg, e a chave do proof precisa ser dessa curva.
 * Sem dependências além do JDK 17; seguro para uso concorrente.
 *
 * <pre>{@code
 * DPoPProofValidator validator = DPoPProofValidator.builder()
 *     .replayCache(sharedCache)          // compartilhado entre nós
 *     .nonceVerifier(nonces).requireNonce(true)
 *     .build();
 * ValidatedProof p = validator.validate(new DPoPRequest(dpopHeaders, method, publicHtu, token, cnfJkt));
 * }</pre>
 */
public final class DPoPProofValidator {
  /** Tamanho máximo aceito para o cabeçalho DPoP; um proof típico tem cerca de 600 bytes. */
  public static final int MAX_PROOF_LENGTH = 8192;

  private final Clock clock;
  private final Duration maxAge;
  private final Duration clockSkew;
  private final ReplayCache replay;
  private final NonceVerifier nonces;
  private final boolean requireNonce;
  private final java.util.List<String> algs;

  /** Algoritmos padrão, em ordem de preferência; anunciados em {@code WWW-Authenticate}. */
  public static final java.util.List<String> DEFAULT_ALGS = java.util.List.of("ES384", "ES256");

  private DPoPProofValidator(Builder b) {
    this.algs = b.algs;
    this.clock = b.clock;
    this.maxAge = b.maxAge;
    this.clockSkew = b.clockSkew;
    this.replay = b.replay != null ? b.replay : new InMemoryReplayCache(b.clock);
    this.nonces = b.nonces;
    this.requireNonce = b.requireNonce;
    if (requireNonce && nonces == null) throw new IllegalStateException("requireNonce exige um NonceVerifier");
  }

  public static Builder builder() { return new Builder(); }

  /** Algoritmos aceitos, em ordem de preferência. */
  public java.util.List<String> algs() { return algs; }

  /** {@code ath} = base64url(SHA-256(access token em ASCII)). */
  public static String ath(String accessToken) {
    return Jwk.b64(Jwk.sha256(accessToken.getBytes(StandardCharsets.US_ASCII)));
  }

  public ValidatedProof validate(DPoPRequest req) throws DPoPValidationException {
    ValidatedProof p = check(req);
    if (!record(p)) throw fail(DPoPValidationException.Reason.JTI);
    return p;
  }

  /**
   * Todas as checagens de {@link #validate}, sem gravar o {@code jti}. Para quem tem etapas depois do
   * proof (o gate, BK-E21): chame {@link #record} só quando todas passarem, e recuse com {@code JTI} se
   * ele devolver {@code false}.
   */
  public ValidatedProof check(DPoPRequest req) throws DPoPValidationException {
    // 1. exatamente um cabeçalho DPoP, JWT bem formado
    if (req.dpopHeaders().isEmpty()) throw fail(DPoPValidationException.Reason.MISSING);
    if (req.dpopHeaders().size() > 1 || req.dpopHeaders().get(0).indexOf(',') >= 0) {
      throw fail(DPoPValidationException.Reason.MULTIPLE);
    }
    String jwt = Ows.trim(req.dpopHeaders().get(0));
    if (jwt.length() > MAX_PROOF_LENGTH) throw fail(DPoPValidationException.Reason.MALFORMED);
    String[] parts = jwt.split("\\.", -1);
    if (parts.length != 3 || parts[0].isEmpty() || parts[1].isEmpty() || parts[2].isEmpty()) {
      throw fail(DPoPValidationException.Reason.MALFORMED);
    }
    Map<String, Object> header;
    Map<String, Object> payload;
    byte[] signature;
    try {
      header = Json.parseObject(new String(decode(parts[0]), StandardCharsets.UTF_8));
      payload = Json.parseObject(new String(decode(parts[1]), StandardCharsets.UTF_8));
      signature = decode(parts[2]);
    } catch (IllegalArgumentException e) {
      throw fail(DPoPValidationException.Reason.MALFORMED);
    }
    if (header.containsKey("crit")) throw fail(DPoPValidationException.Reason.MALFORMED);

    // 2. typ e alg
    if (!"dpop+jwt".equals(header.get("typ"))) throw fail(DPoPValidationException.Reason.TYP);
    if (!(header.get("alg") instanceof String alg) || !algs.contains(alg)) throw fail(DPoPValidationException.Reason.ALG);

    // 3. jwk público da curva que o alg fixa, e assinatura
    ECPublicKey key;
    try {
      key = Jwk.ecPublicKeyFor(alg, header.get("jwk"));
    } catch (IllegalArgumentException e) {
      throw fail(DPoPValidationException.Reason.JWK);
    }
    int size = "ES384".equals(alg) ? 96 : 64;
    if (signature.length != size || !verify(alg, key, parts[0] + "." + parts[1], signature)) {
      throw fail(DPoPValidationException.Reason.SIGNATURE);
    }

    // 4. htm e htu
    if (!req.method().toUpperCase(java.util.Locale.ROOT).equals(payload.get("htm"))) {
      throw fail(DPoPValidationException.Reason.HTM);
    }
    try {
      if (!(payload.get("htu") instanceof String htu) || !PublicHtu.normalize(htu).equals(PublicHtu.normalize(req.htu()))) {
        throw fail(DPoPValidationException.Reason.HTU);
      }
    } catch (IllegalArgumentException e) {
      throw fail(DPoPValidationException.Reason.HTU);
    }

    // 5. iat dentro da janela
    if (!(payload.get("iat") instanceof Long iat)) throw fail(DPoPValidationException.Reason.IAT);
    long now = clock.instant().getEpochSecond();
    if (iat < now - maxAge.getSeconds() || iat > now + clockSkew.getSeconds()) throw fail(DPoPValidationException.Reason.IAT);

    // 6. nonce
    Object nonce = payload.get("nonce");
    if (nonce != null && !(nonce instanceof String)) throw fail(DPoPValidationException.Reason.NONCE);
    if (requireNonce && nonce == null) throw fail(DPoPValidationException.Reason.NONCE);
    if (nonce != null && nonces != null && !nonces.isValid((String) nonce)) throw fail(DPoPValidationException.Reason.NONCE);

    // 7. formato do jti
    if (!(payload.get("jti") instanceof String jti) || jti.length() < 8 || jti.length() > 128) {
      throw fail(DPoPValidationException.Reason.MALFORMED);
    }

    // 8. ath e vínculo com cnf.jkt, antes de gravar o jti (proof inválido não "queima" o jti)
    if (req.accessToken() != null) {
      Object ath = payload.get("ath");
      if (!(ath instanceof String a) || !constantTimeEquals(a, ath(req.accessToken()))) {
        throw fail(DPoPValidationException.Reason.ATH);
      }
    }
    String jkt = Jwk.thumbprint(castMap(header.get("jwk")));
    if (req.expectedJkt() != null && !constantTimeEquals(jkt, req.expectedJkt())) {
      throw fail(DPoPValidationException.Reason.JKT_MISMATCH);
    }

    return new ValidatedProof(jkt, jti, iat, (String) nonce);
  }

  /** 9. Grava o {@code jti} do proof (atômico); {@code false} se ele já tinha sido visto na janela. */
  public boolean record(ValidatedProof p) {
    // O prazo do proof é contado em segundos inteiros e o do cache em milissegundos a partir de agora: sem o
    // segundo a mais, a entrada podia vencer até 999 ms antes de o proof deixar de ser aceito.
    return replay.firstSeen(p.jkt(), p.jti(), maxAge.plus(clockSkew).plusSeconds(1));
  }

  private DPoPValidationException fail(DPoPValidationException.Reason r) { return new DPoPValidationException(r, algs); }

  private static byte[] decode(String s) {
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
      if (!ok) throw new IllegalArgumentException("base64url inválido");
    }
    return Base64.getUrlDecoder().decode(s);
  }

  private static boolean verify(String alg, ECPublicKey key, String input, byte[] sig) {
    try {
      Signature s = Signature.getInstance("ES384".equals(alg) ? "SHA384withECDSAinP1363Format" : "SHA256withECDSAinP1363Format");
      s.initVerify(key);
      s.update(input.getBytes(StandardCharsets.US_ASCII));
      return s.verify(sig);
    } catch (GeneralSecurityException e) {
      return false;
    }
  }

  static boolean constantTimeEquals(String a, String b) {
    return MessageDigest.isEqual(a.getBytes(StandardCharsets.UTF_8), b.getBytes(StandardCharsets.UTF_8));
  }

  @SuppressWarnings("unchecked")
  private static Map<String, Object> castMap(Object o) { return (Map<String, Object>) o; }

  /** Configuração do validador. Padrões: iat até 300 s no passado e 60 s no futuro, nonce opcional. */
  public static final class Builder {
    private Clock clock = Clock.systemUTC();
    private Duration maxAge = Duration.ofSeconds(300);
    private Duration clockSkew = Duration.ofSeconds(60);
    private ReplayCache replay;
    private NonceVerifier nonces;
    private boolean requireNonce;
    private java.util.List<String> algs = DEFAULT_ALGS;

    private Builder() {}

    /**
     * Algoritmos aceitos, em ordem de preferência: ES384 e ES256 (S-0064). Feche o ES256 quando a frota permitir;
     * lista vazia, repetida ou com outro nome é recusada.
     */
    public Builder algs(java.util.List<String> list) {
      java.util.List<String> copy = java.util.List.copyOf(list);
      if (copy.isEmpty() || new java.util.HashSet<>(copy).size() != copy.size()
          || !copy.stream().allMatch(a -> "ES256".equals(a) || "ES384".equals(a))) {
        throw new IllegalArgumentException("algs só aceita ES384 e ES256, sem repetição");
      }
      this.algs = copy;
      return this;
    }

    public Builder clock(Clock clock) { this.clock = Objects.requireNonNull(clock); return this; }

    /** Idade máxima do proof. Com nonce obrigatório, 60 s costuma bastar. */
    public Builder maxAge(Duration d) { this.maxAge = Objects.requireNonNull(d); return this; }

    /** Tolerância para iat no futuro. */
    public Builder clockSkew(Duration d) { this.clockSkew = Objects.requireNonNull(d); return this; }

    public Builder replayCache(ReplayCache c) { this.replay = Objects.requireNonNull(c); return this; }

    public Builder nonceVerifier(NonceVerifier v) { this.nonces = Objects.requireNonNull(v); return this; }

    public Builder requireNonce(boolean required) { this.requireNonce = required; return this; }

    public DPoPProofValidator build() { return new DPoPProofValidator(this); }
  }
}
