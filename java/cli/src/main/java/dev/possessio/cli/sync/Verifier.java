// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli.sync;

import dev.possessio.cli.sync.Schema.Policy;
import dev.possessio.cli.sync.Schema.SchemaException;
import dev.possessio.cli.sync.Schema.Trust;
import dev.possessio.server.Json;
import dev.possessio.server.Jwk;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * {@code Verify(bundle, estado, piso, agora)} do control-plane-sync §5, na mesma ordem e com os
 * mesmos motivos do {@code cpsync.Verify} do gate. Pura: não lê relógio, disco nem rede.
 */
public final class Verifier {
  public static final int MAX_BUNDLE_BYTES = 1 << 20;
  static final Set<String> HEADER = Set.of("alg", "typ", "role", "kid", "jwk", "dlg");
  static final Set<String> PUB = Set.of("kty", "crv", "x", "y");

  private Verifier() {}

  public static Decision verify(String raw, State st, Floor fl, Instant now) { return verify(raw, st, fl, now, false); }

  record Sig(String protectedB64, byte[] sig, String role, String kid, String dlg, ECPublicKey key) {}

  static String utf8(byte[] b) {
    try {
      return StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
          .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(b)).toString();
    } catch (CharacterCodingException e) {
      return null;
    }
  }

  static Map<String, Object> parse(String text) {
    try {
      return Json.parseObject(text);
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  public static Decision verify(String raw, State st, Floor fl, Instant now, boolean allowExpired) {
    return verify(raw, st, fl, now, allowExpired, false).decision;
  }

  /**
   * O bundle gravado no reinício ({@code reload}, como {@code options.reload} do Go): passa pela mesma regra de hoje,
   * inclusive a segunda assinatura para afrouxar; vencido ainda vale (a política nasce vencida). Recusado, não vale, e o
   * gate não volta à configuração local: veja {@link #salvage}.
   */
  public static Decision reload(String raw, State st, Floor fl, Instant now) { return verify(raw, st, fl, now, true); }

  /**
   * O que o gate ainda tira de um bundle gravado recusado no reinício ({@code options.salvage} do Go): só o que aperta,
   * as revogações da CRL e a postura paranoia. Exige a assinatura de controle válida e a organização certa, ignora a
   * assinatura local de chave que o piso não conhece mais e para antes de tempo, versão e piso. Nulo quando nem isso
   * passa. O resultado nunca vira política aplicada.
   */
  public static Bundle salvage(String raw, Floor fl, Instant now) { return verify(raw, State.baseline("{\"routes\":[]}"), fl, now, true, true).salvaged; }

  private record Outcome(Decision decision, Bundle salvaged) {
    static Outcome of(Decision d) { return new Outcome(d, null); }
  }

  private static Outcome verify(String raw, State st, Floor fl, Instant now, boolean allowExpired, boolean salvage) {
    // 1. envelope e cabeçalhos
    if (raw.getBytes(StandardCharsets.UTF_8).length > MAX_BUNDLE_BYTES) return Outcome.of(Decision.refuse("bundle.MALFORMED"));
    Map<String, Object> env = parse(raw);
    if (env == null || env.size() != 2 || !(env.get("payload") instanceof String payloadB64) || !(env.get("signatures") instanceof List<?> sigs)
        || sigs.isEmpty() || sigs.size() > 4) return Outcome.of(Decision.refuse("bundle.MALFORMED"));
    List<Sig> entries = new ArrayList<>();
    Set<String> kids = new HashSet<>();
    for (Object o : sigs) {
      Sig s = signature(o);
      if (s == null || !kids.add(s.kid())) return Outcome.of(Decision.refuse("bundle.MALFORMED"));
      entries.add(s);
    }
    // 2. payload canônico
    byte[] pb;
    try {
      pb = Schema.b64Strict(payloadB64);
    } catch (SchemaException e) {
      return Outcome.of(Decision.refuse("bundle.MALFORMED"));
    }
    String text = utf8(pb);
    Map<String, Object> top = text == null ? null : parse(text);
    if (top == null) return Outcome.of(Decision.refuse("bundle.MALFORMED"));
    String can;
    try {
      can = Canonical.write(top);
    } catch (IllegalArgumentException e) {
      return Outcome.of(Decision.refuse("bundle.MALFORMED"));
    }
    if (!can.equals(text)) return Outcome.of(Decision.refuse("bundle.NOT_CANONICAL"));
    // 3. assinaturas
    List<Decision.Signer> signers = new ArrayList<>();
    boolean control = false, local = false;
    for (Sig e : entries) {
      String input = e.protectedB64() + "." + payloadB64;
      if (e.role().equals("control")) {
        boolean delegated = false;
        if (e.dlg() == null) {
          if (!fl.roots.containsKey(e.kid())) return Outcome.of(Decision.refuse("bundle.UNTRUSTED"));
        } else {
          if (!delegationOk(fl, e.dlg(), e.kid(), now)) return Outcome.of(Decision.refuse("bundle.UNTRUSTED"));
          delegated = true;
        }
        if (!es256Verify(e.key(), input, e.sig())) return Outcome.of(Decision.refuse("bundle.SIGNATURE"));
        control = true;
        signers.add(new Decision.Signer("control", e.kid(), delegated));
      } else {
        if (!fl.second.containsKey(e.kid())) {
          if (salvage) continue;
          return Outcome.of(Decision.refuse("bundle.UNTRUSTED"));
        }
        if (!es256Verify(e.key(), input, e.sig())) return Outcome.of(Decision.refuse("bundle.SIGNATURE"));
        local = true;
        signers.add(new Decision.Signer("local", e.kid(), false));
      }
    }
    if (!control) return Outcome.of(Decision.refuse("bundle.UNTRUSTED"));
    // 4. esquema
    if (Schema.unknownMembers(top)) return Outcome.of(Decision.refuse("bundle.UNKNOWN_FIELD"));
    Bundle b;
    try {
      b = Bundle.parse(top);
    } catch (SchemaException e) {
      return Outcome.of(Decision.refuse(e.unknown ? "bundle.UNKNOWN_FIELD" : "bundle.MALFORMED"));
    }
    b.raw = raw;
    b.payload = can;
    b.digest = Schema.b64(Schema.sha256(pb));
    b.signers = List.copyOf(signers);
    // 5. organização da identidade mTLS (BK-R10)
    if (!b.org.equals(fl.org)) return Outcome.of(Decision.refuse("bundle.ORG_MISMATCH"));
    if (salvage) return new Outcome(null, b);
    // 6. tempo (BK-R12, BK-R13)
    if (b.issued.isAfter(now.plus(fl.skew))) return Outcome.of(Decision.refuse("bundle.NOT_YET_VALID"));
    Instant capped = b.issued.plus(fl.maxGrace);
    b.deadline = capped.isBefore(b.nextUpdate) ? capped : b.nextUpdate;
    if (!now.isBefore(b.deadline) && !allowExpired) return Outcome.of(Decision.refuse("bundle.EXPIRED"));
    // 7. versão (BK-R12)
    if (b.version < st.version()) return Outcome.of(Decision.refuse("bundle.ROLLBACK"));
    if (b.version == st.version()) {
      if (b.digest.equals(st.digest())) return Outcome.of(new Decision(Decision.UNCHANGED, "", false, List.of(), b));
      return Outcome.of(Decision.refuse("bundle.VERSION_CONFLICT"));
    }
    // 8. piso (BK-R14)
    if (!b.policy.antiDowngrade()) return Outcome.of(Decision.refuse("floor.ANTI_DOWNGRADE"));
    Loosen.Classification c = Loosen.classify(st, b);
    List<String> loosened = c.loosened();
    // Afrouxar, ou mudar o que não se prova que aperta, pede a segunda assinatura em qualquer postura: em paranoia o
    // administrador sozinho aperta tudo, mas não afrouxa (decisão do mantenedor em 2026-12-07).
    boolean needsLocal = !loosened.isEmpty() || c.indeterminate();
    if (needsLocal && !local) return Outcome.of(new Decision(Decision.REFUSE, "floor.SECOND_SIGNATURE", true, loosened, null));
    return Outcome.of(new Decision(Decision.APPLY, "", !loosened.isEmpty(), loosened, b));
  }

  static Sig signature(Object o) {
    if (!(o instanceof Map<?, ?> m) || m.size() != 2 || !(m.get("protected") instanceof String ph) || !(m.get("signature") instanceof String ss))
      return null;
    try {
      byte[] sig = Schema.b64Strict(ss);
      if (sig.length != 64) return null;
      String ht = utf8(Schema.b64Strict(ph));
      Map<String, Object> h = ht == null ? null : parse(ht);
      if (h == null || !Schema.only(h, HEADER) || !"ES256".equals(h.get("alg")) || !"possessio-cp+jws".equals(h.get("typ"))) return null;
      if (!(h.get("role") instanceof String role) || !(role.equals("control") || role.equals("local"))) return null;
      Map<String, Object> jwk = Schema.obj(h.get("jwk"));
      if (jwk == null || jwk.size() != 4 || !Schema.only(jwk, PUB)) return null;
      ECPublicKey key = Jwk.p256PublicKey(jwk);
      if (!(h.get("kid") instanceof String kid) || !kid.equals(Jwk.thumbprint(jwk))) return null;
      String dlg = null;
      if (h.containsKey("dlg")) {
        if (!(h.get("dlg") instanceof String d) || d.isEmpty() || !role.equals("control") || d.length() > 8192) return null;
        dlg = d;
      }
      return new Sig(ph, sig, role, kid, dlg, key);
    } catch (SchemaException | IllegalArgumentException e) {
      return null;
    }
  }

  static boolean es256Verify(ECPublicKey k, String input, byte[] sig) {
    try {
      Signature s = Signature.getInstance("SHA256withECDSAinP1363Format");
      s.initVerify(k);
      s.update(input.getBytes(StandardCharsets.US_ASCII));
      return s.verify(sig);
    } catch (GeneralSecurityException e) {
      return false;
    }
  }

  static boolean delegationOk(Floor fl, String token, String kid, Instant now) {
    String[] parts = token.split("\\.", -1);
    if (parts.length != 3) return false;
    try {
      String ht = utf8(Schema.b64Strict(parts[0]));
      String pt = utf8(Schema.b64Strict(parts[1]));
      byte[] sig = Schema.b64Strict(parts[2]);
      if (ht == null || pt == null || sig.length != 64) return false;
      Map<String, Object> h = parse(ht);
      if (h == null || h.size() != 3 || !"ES256".equals(h.get("alg")) || !"possessio-cp-dlg+jwt".equals(h.get("typ"))) return false;
      ECPublicKey root = h.get("kid") instanceof String rk ? fl.roots.get(rk) : null;
      if (root == null || !es256Verify(root, parts[0] + "." + parts[1], sig)) return false;
      Map<String, Object> p = parse(pt);
      if (p == null || p.size() != 4 || !Schema.only(p, Set.of("exp", "jwk", "nbf", "org"))) return false;
      if (!Canonical.write(p).equals(pt)) return false;
      if (!(p.get("nbf") instanceof Long nbf) || !(p.get("exp") instanceof Long exp) || !(p.get("org") instanceof String org)) return false;
      Map<String, Object> jwk = Schema.obj(p.get("jwk"));
      if (jwk == null || !org.equals(fl.org) || now.getEpochSecond() < nbf || now.getEpochSecond() >= exp) return false;
      if (jwk.size() != 4 || !Schema.only(jwk, PUB)) return false;
      Jwk.p256PublicKey(jwk);
      return Jwk.thumbprint(jwk).equals(kid);
    } catch (SchemaException | IllegalArgumentException e) {
      return false;
    }
  }

  /** Bundle verificado. */
  public static final class Bundle {
    String raw, payload, digest, org;
    long version;
    Instant issued, nextUpdate, deadline;
    Policy policy;
    Trust trust;
    Schema.Delta delta;
    List<Decision.Signer> signers;

    static Bundle parse(Map<String, Object> top) {
      Bundle b = new Bundle();
      if (!(top.get("v") instanceof Long v) || v != 1) throw Schema.malformed();
      b.org = Schema.str(top, "org", Schema.ORG, true);
      b.version = Schema.integer(top, "version", 1);
      long issued = Schema.integer(top, "issued", 0);
      long next = Schema.integer(top, "nextUpdate", 0);
      if (issued >= next) throw Schema.malformed();
      b.issued = Instant.ofEpochSecond(issued);
      b.nextUpdate = Instant.ofEpochSecond(next);
      b.policy = Schema.policy(top.get("policy"));
      Schema.Posture ps = b.policy.posture();
      if (ps.paranoia() && (!ps.reviewBy().isAfter(b.issued) || ps.reviewBy().isAfter(b.issued.plus(Schema.MAX_RELAX))))
        throw Schema.malformed(); // revisão depois da emissão e em até 30 dias (BK-O15)
      b.trust = Schema.trust(top);
      b.delta = Schema.delta(top);
      return b;
    }

    public String raw() { return raw; }

    public String payload() { return payload; }

    public String digest() { return digest; }

    public String org() { return org; }

    public long version() { return version; }

    public Instant issued() { return issued; }

    public Instant nextUpdate() { return nextUpdate; }

    public Instant deadline() { return deadline; }

    public List<Decision.Signer> signers() { return signers; }

    public int routeCount() { return policy.routes().size(); }

    /** Revogações da CRL do bundle (vazia sem CRL). */
    public List<String> revoked() { return trust.revoked(); }

    /** Verdadeiro quando o bundle põe o gate em postura paranoia (BK-O11). */
    public boolean paranoia() { return policy.posture().paranoia(); }

    /** Verdadeiro quando muda CA de aparelho ou JWKS em relação ao estado (confiança, BK-U12). */
    public boolean changesTrust(State st) {
      return !trust.deviceCaSet().equals(st.trust().deviceCaSet()) || !trust.jwksSet().equals(st.trust().jwksSet())
          || trust.hasDeviceCa() != st.trust().hasDeviceCa() || trust.hasJwks() != st.trust().hasJwks();
    }

    /** O estado contra o qual o próximo bundle é conferido. */
    public State state() { return new State(version, digest, policy, trust); }

    Map<String, Object> summary() {
      Map<String, Object> m = new LinkedHashMap<>();
      m.put("org", org);
      m.put("version", version);
      m.put("digest", digest);
      m.put("issued", issued.toString());
      m.put("nextUpdate", nextUpdate.toString());
      m.put("deadline", deadline.toString());
      m.put("routes", (long) policy.routes().size());
      return m;
    }
  }
}
