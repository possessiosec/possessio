// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import static dev.possessio.updater.VirtualPatch.EXPIRED;
import static dev.possessio.updater.VirtualPatch.FIELDS;
import static dev.possessio.updater.VirtualPatch.FORMAT;
import static dev.possessio.updater.VirtualPatch.FORMAT_REASON;
import static dev.possessio.updater.VirtualPatch.KEY_UNKNOWN;
import static dev.possessio.updater.VirtualPatch.LIFETIME;
import static dev.possessio.updater.VirtualPatch.MALFORMED;
import static dev.possessio.updater.VirtualPatch.NOT_YET_VALID;
import static dev.possessio.updater.VirtualPatch.ROLLBACK;
import static dev.possessio.updater.VirtualPatch.SERIAL_CONFLICT;
import static dev.possessio.updater.VirtualPatch.SIGNATURE;
import static dev.possessio.updater.VirtualPatch.TOO_LARGE;

import dev.possessio.updater.AuditEvent.Action;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.security.Signature;
import java.security.spec.X509EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.function.Function;
import java.util.regex.Pattern;

/**
 * Admissão e canário do patch virtual (BK-EX52..EX59). {@link #verify} aplica as mesmas verificações
 * do WAF (go/waf/vpatch), na mesma ordem e com os mesmos motivos (vetores em
 * spec/contract/virtual-patch-cases.json). {@link #tick} decide o estado de cada patch, no estilo do
 * {@link Updater}: monitor → enforce depois de {@code monitorMinutes} e com falso positivo abaixo da
 * cota; vencido → retirado; versão {@code fixedIn} promovida pelo ciclo normal → retirado. Cada
 * decisão vira um {@link AuditEvent} (BK-U44).
 */
public final class VirtualPatchAdmission {
  public static final int MAX_PACKAGE_BYTES = 256 << 10;
  public static final Duration MAX_LIFETIME = Duration.ofDays(14);
  public static final Duration CLOCK_SKEW = Duration.ofMinutes(5);
  public static final int MIN_MONITOR_MINUTES = 30;
  public static final int MAX_MONITOR_MINUTES = 14 * 24 * 60;
  public static final double MAX_FALSE_POSITIVE_RATE = 0.01;
  /** Pedidos permitidos pelo gate durante o monitor antes de medir a taxa (BK-EX59). */
  public static final long MIN_GATE_ALLOWED = 1000;

  private static final Pattern KEY_ID = Pattern.compile("[A-Za-z0-9._-]{1,64}");
  private static final Pattern PATCH_ID = Pattern.compile("[a-z0-9][a-z0-9.-]{0,63}");
  private static final Pattern CVE = Pattern.compile("CVE-[0-9]{4}-[0-9]{4,7}");
  private static final Pattern COMPONENT = Pattern.compile("[a-z0-9][a-z0-9.+_-]{0,63}");
  private static final Pattern VERSION =
      Pattern.compile("(0|[1-9][0-9]{0,8})\\.(0|[1-9][0-9]{0,8})\\.(0|[1-9][0-9]{0,8})");
  private static final Pattern INSTANT =
      Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z");
  private static final Pattern B64URL = Pattern.compile("[A-Za-z0-9_-]*");
  private static final byte[] ED25519_SPKI_PREFIX = HexFormat.of().parseHex("302a300506032b6570032100");

  public enum State {
    MONITOR,
    ENFORCE,
    EXPIRED,
    SUPERSEDED
  }

  /** Um patch acompanhado: o pacote em vigor, o estado e desde quando está em monitor. */
  public record Tracked(VirtualPatch patch, State state, Instant monitorSince, boolean holdAudited) {}

  private final String environment;
  private final Map<String, byte[]> keys;
  private final Ports.RulePatchChannel channel;
  private final Ports.RulePatchSink sink;
  private final Ports.PatchMetrics metrics;
  private final Ports.Audit audit;
  private final Map<String, Tracked> patches = new LinkedHashMap<>();
  private final Map<String, VirtualPatch.Last> high = new HashMap<>();
  private final Set<String> refusedDigests = new HashSet<>();

  /**
   * @param keys chaves públicas Ed25519 (32 bytes) fixadas na configuração, por keyId; distintas da
   *     chave de release (BK-EX54)
   */
  public VirtualPatchAdmission(
      String environment,
      Map<String, byte[]> keys,
      Ports.RulePatchChannel channel,
      Ports.RulePatchSink sink,
      Ports.PatchMetrics metrics,
      Ports.Audit audit) {
    this.environment = Objects.requireNonNull(environment, "environment");
    Map<String, byte[]> k = new HashMap<>();
    keys.forEach((id, pub) -> {
      if (!KEY_ID.matcher(id).matches() || pub.length != 32)
        throw new IllegalArgumentException("chave de patch inválida: " + id);
      k.put(id, pub.clone());
    });
    if (k.isEmpty()) throw new IllegalArgumentException("nenhuma chave de patch fixada");
    this.keys = Map.copyOf(k);
    this.channel = Objects.requireNonNull(channel, "channel");
    this.sink = Objects.requireNonNull(sink, "sink");
    this.metrics = Objects.requireNonNull(metrics, "metrics");
    this.audit = Objects.requireNonNull(audit, "audit");
  }

  public Map<String, Tracked> patches() {
    return Map.copyOf(patches);
  }

  /** Maior serial aceito para o id (0 se nunca visto); é o estado durável do anti-rollback (BK-EX58). */
  public long lastSerial(String id) {
    return last(id).serial();
  }

  /** O último pacote aceito para o id, com o digest do payload ({@link VirtualPatch.Last#NONE} se nunca visto). */
  public VirtualPatch.Last last(String id) {
    return high.getOrDefault(id, VirtualPatch.Last.NONE);
  }

  /**
   * Um passo: lê o canal, admite ou recusa cada pacote e decide o estado de cada patch.
   *
   * @param promoted versão da suíte em produção pelo ciclo normal (S-0012), ou null se desconhecida
   */
  public void tick(Instant now, Version promoted) {
    for (byte[] raw : channel.fetchPatches()) admit(raw, now);
    for (Map.Entry<String, Tracked> e : new ArrayList<>(patches.entrySet())) {
      Tracked t = e.getValue();
      if (t.state() == State.EXPIRED || t.state() == State.SUPERSEDED) continue;
      VirtualPatch p = t.patch();
      String id = e.getKey();
      Optional<Version> fix = p.fixedIn();
      if (fix.isPresent() && promoted != null && promoted.compareTo(fix.get()) >= 0) {
        patches.put(id, new Tracked(p, State.SUPERSEDED, t.monitorSince(), t.holdAudited()));
        sink.withdraw(id, "superseded by " + promoted);
        record(now, Action.VPATCH_SUPERSEDE, p, "versão corrigida " + promoted + " promovida");
        continue;
      }
      if (!now.isBefore(p.expiresAt())) {
        patches.put(id, new Tracked(p, State.EXPIRED, t.monitorSince(), t.holdAudited()));
        sink.withdraw(id, EXPIRED);
        record(now, Action.VPATCH_EXPIRE, p, EXPIRED);
        continue;
      }
      if (t.state() == State.MONITOR
          && !now.isBefore(t.monitorSince().plus(Duration.ofMinutes(p.canary().monitorMinutes())))) {
        Ports.PatchWindow w = metrics.window(id, t.monitorSince(), now);
        boolean enough = w.gateAllowed() >= MIN_GATE_ALLOWED;
        double rate = w.gateAllowed() == 0 ? 1 : (double) w.falsePositives() / w.gateAllowed();
        if (enough && rate <= p.canary().maxFalsePositiveRate()) {
          patches.put(id, new Tracked(p, State.ENFORCE, t.monitorSince(), false));
          sink.apply(id, p.raw(), VirtualPatch.Mode.ENFORCE);
          record(now, Action.VPATCH_ENFORCE, p,
              "permitidos=" + w.gateAllowed() + " falsos_positivos=" + w.falsePositives());
        } else if (!t.holdAudited()) {
          patches.put(id, new Tracked(p, State.MONITOR, t.monitorSince(), true));
          record(now, Action.VPATCH_HOLD, p, (enough ? "falso positivo acima da cota" : "poucos pedidos")
              + ": permitidos=" + w.gateAllowed() + " falsos_positivos=" + w.falsePositives());
        }
      }
    }
  }

  private void admit(byte[] raw, Instant now) {
    VirtualPatch p;
    try {
      p = verify(raw, keys, now, this::last);
    } catch (VirtualPatch.Refused r) {
      if (refusedDigests.add(digest(raw)))
        audit.record(new AuditEvent(now, environment, Action.VPATCH_REFUSE, "", r.reason()));
      return;
    }
    Tracked old = patches.get(p.id());
    if (old != null && old.patch().serial() == p.serial()) return; // releitura
    high.put(p.id(), new VirtualPatch.Last(p.serial(), p.payloadDigest()));
    boolean renewal = old != null && old.state() == State.ENFORCE && old.patch().rules().equals(p.rules());
    if (renewal) {
      patches.put(p.id(), new Tracked(p, State.ENFORCE, old.monitorSince(), false));
      sink.apply(p.id(), p.raw(), VirtualPatch.Mode.ENFORCE);
      record(now, Action.VPATCH_ACCEPT, p, "renovação, continua em enforce até " + p.expiresAt());
      return;
    }
    patches.put(p.id(), new Tracked(p, State.MONITOR, now, false));
    sink.apply(p.id(), p.raw(), VirtualPatch.Mode.MONITOR);
    record(now, Action.VPATCH_ACCEPT, p, "monitor por " + p.canary().monitorMinutes() + " min, "
        + String.join(" ", p.cves()));
  }

  private void record(Instant now, Action a, VirtualPatch p, String detail) {
    audit.record(new AuditEvent(now, environment, a, p.id() + "#" + p.serial(), detail));
  }

  private static String digest(byte[] raw) {
    try {
      return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(raw));
    } catch (GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  private static VirtualPatch.Refused no(String reason, String detail) {
    return new VirtualPatch.Refused(reason, detail);
  }

  /**
   * Verifica um pacote na ordem da spec (§6): tamanho, envelope, formato, chave, assinatura, payload,
   * campos, validade, serial e regras. {@code last} dá o último pacote aceito para o id: serial menor é
   * rollback; serial igual só passa com o mesmo payload (a releitura) e com outro conteúdo é conflito.
   */
  public static VirtualPatch verify(
      byte[] raw, Map<String, byte[]> keys, Instant now, Function<String, VirtualPatch.Last> last)
      throws VirtualPatch.Refused {
    if (raw.length > MAX_PACKAGE_BYTES) throw no(TOO_LARGE, raw.length + " bytes");
    Map<String, Object> env;
    try {
      env = StrictJson.parseObject(utf8(raw));
    } catch (IllegalArgumentException | CharacterCodingException e) {
      throw no(MALFORMED, "envelope não é JSON estrito");
    }
    if (!exactKeys(env, List.of("format", "keyId", "payload", "signature"), List.of()))
      throw no(MALFORMED, "envelope precisa de format, keyId, payload e signature, nada mais");
    if (!(env.get("format") instanceof String format)
        || !(env.get("keyId") instanceof String keyId)
        || !(env.get("payload") instanceof String plText)
        || !(env.get("signature") instanceof String sigText)
        || !KEY_ID.matcher(keyId).matches()) throw no(MALFORMED, "campos do envelope");
    if (!format.equals(FORMAT)) throw no(FORMAT_REASON, "formato não suportado");
    byte[] pub = keys.get(keyId);
    if (pub == null || pub.length != 32) throw no(KEY_UNKNOWN, "keyId não fixado na configuração");
    byte[] pl = b64(plText);
    byte[] sig = b64(sigText);
    if (pl == null || sig == null) throw no(MALFORMED, "base64url inválido ou não canônico");
    if (sig.length != 64 || !ed25519(pub, (FORMAT + "." + plText).getBytes(StandardCharsets.US_ASCII), sig))
      throw no(SIGNATURE, "assinatura Ed25519 inválida");
    Map<String, Object> m;
    try {
      m = StrictJson.parseObject(utf8(pl));
    } catch (IllegalArgumentException | CharacterCodingException e) {
      throw no(MALFORMED, "payload não é JSON estrito");
    }
    if (!FORMAT.equals(m.get("format"))) throw no(FORMAT_REASON, "formato do payload difere do envelope");
    Fields f = fields(m);
    Duration life = Duration.between(f.issuedAt, f.expiresAt);
    if (life.isNegative() || life.isZero() || life.compareTo(MAX_LIFETIME) > 0)
      throw no(LIFETIME, "expiresAt precisa ficar em até 14 d depois de issuedAt");
    if (f.issuedAt.isAfter(now.plus(CLOCK_SKEW))) throw no(NOT_YET_VALID, "issuedAt no futuro");
    if (!now.isBefore(f.expiresAt)) throw no(EXPIRED, "pacote vencido");
    String digest = digest(pl); // SHA-256 do payload, em hex
    VirtualPatch.Last l = last.apply(f.id);
    if (f.serial < l.serial()) throw no(ROLLBACK, "serial abaixo do último aceito");
    if (f.serial == l.serial() && !digest.equals(l.payloadDigest()))
      throw no(SERIAL_CONFLICT, "mesmo serial do último aceito com outro conteúdo");
    List<Integer> ids = VirtualPatchRules.check(f.rules);
    return new VirtualPatch(f.id, f.serial, keyId, f.issuedAt, f.expiresAt, f.cves, f.components,
        f.fixedIn, f.canary, f.rules, ids, digest, raw);
  }

  private static String utf8(byte[] b) throws CharacterCodingException {
    return StandardCharsets.UTF_8.newDecoder()
        .onMalformedInput(CodingErrorAction.REPORT)
        .onUnmappableCharacter(CodingErrorAction.REPORT)
        .decode(ByteBuffer.wrap(b))
        .toString();
  }

  /** base64url sem padding, só na forma canônica (re-codificar devolve o mesmo texto). */
  private static byte[] b64(String s) {
    if (!B64URL.matcher(s).matches()) return null;
    try {
      byte[] b = Base64.getUrlDecoder().decode(s);
      return Base64.getUrlEncoder().withoutPadding().encodeToString(b).equals(s) ? b : null;
    } catch (IllegalArgumentException e) {
      return null;
    }
  }

  private static boolean ed25519(byte[] raw, byte[] msg, byte[] sig) {
    try {
      byte[] spki = new byte[ED25519_SPKI_PREFIX.length + 32];
      System.arraycopy(ED25519_SPKI_PREFIX, 0, spki, 0, ED25519_SPKI_PREFIX.length);
      System.arraycopy(raw, 0, spki, ED25519_SPKI_PREFIX.length, 32);
      PublicKey key = KeyFactory.getInstance("Ed25519").generatePublic(new X509EncodedKeySpec(spki));
      Signature v = Signature.getInstance("Ed25519");
      v.initVerify(key);
      v.update(msg);
      return v.verify(sig);
    } catch (GeneralSecurityException e) {
      return false;
    }
  }

  private static boolean exactKeys(Map<String, Object> m, List<String> required, List<String> optional) {
    int n = 0;
    for (String k : required) {
      if (!m.containsKey(k)) return false;
      n++;
    }
    for (String k : optional) if (m.containsKey(k)) n++;
    return n == m.size();
  }

  private record Fields(
      String id,
      long serial,
      Instant issuedAt,
      Instant expiresAt,
      List<String> cves,
      List<String> components,
      Optional<Version> fixedIn,
      VirtualPatch.Canary canary,
      List<String> rules) {}

  private static Fields fields(Map<String, Object> m) throws VirtualPatch.Refused {
    if (!exactKeys(m, List.of("format", "id", "serial", "issuedAt", "expiresAt", "cves", "components",
        "canary", "rules"), List.of("fixedIn"))) throw no(FIELDS, "campos do payload: faltando ou desconhecido");
    if (!(m.get("id") instanceof String id) || !PATCH_ID.matcher(id).matches()) throw no(FIELDS, "id");
    if (!(m.get("serial") instanceof Long serial) || serial < 1 || serial > (1L << 53) - 1)
      throw no(FIELDS, "serial");
    Instant issued = instant(m.get("issuedAt"), "issuedAt");
    Instant expires = instant(m.get("expiresAt"), "expiresAt");
    List<String> cves = strings(m.get("cves"), 32, CVE, "cves");
    List<String> components = strings(m.get("components"), 16, COMPONENT, "components");
    Optional<Version> fixedIn = Optional.empty();
    if (m.containsKey("fixedIn")) {
      if (!(m.get("fixedIn") instanceof String v) || !VERSION.matcher(v).matches()) throw no(FIELDS, "fixedIn");
      fixedIn = Optional.of(Version.parse(v));
    }
    if (!(m.get("canary") instanceof Map<?, ?> c)
        || c.size() != 2 || !c.containsKey("monitorMinutes") || !c.containsKey("maxFalsePositiveRate"))
      throw no(FIELDS, "canary");
    if (!(c.get("monitorMinutes") instanceof Long mm) || mm < MIN_MONITOR_MINUTES || mm > MAX_MONITOR_MINUTES)
      throw no(FIELDS, "canary.monitorMinutes");
    double rate;
    Object r = c.get("maxFalsePositiveRate");
    if (r instanceof Long l) rate = l;
    else if (r instanceof Double d) rate = d;
    else throw no(FIELDS, "canary.maxFalsePositiveRate");
    if (Double.isNaN(rate) || rate < 0 || rate > MAX_FALSE_POSITIVE_RATE)
      throw no(FIELDS, "canary.maxFalsePositiveRate");
    if (!(m.get("rules") instanceof List<?> list)) throw no(FIELDS, "rules");
    List<String> rules = new ArrayList<>();
    for (Object x : list) {
      if (!(x instanceof String s)) throw no(FIELDS, "rules: só strings");
      rules.add(s);
    }
    return new Fields(id, serial, issued, expires, cves, components, fixedIn,
        new VirtualPatch.Canary(mm.intValue(), rate), rules);
  }

  private static Instant instant(Object v, String what) throws VirtualPatch.Refused {
    if (!(v instanceof String s) || !INSTANT.matcher(s).matches()) throw no(FIELDS, what);
    try {
      return Instant.parse(s);
    } catch (DateTimeParseException e) {
      throw no(FIELDS, what);
    }
  }

  private static List<String> strings(Object v, int max, Pattern form, String what) throws VirtualPatch.Refused {
    if (!(v instanceof List<?> list) || list.isEmpty() || list.size() > max) throw no(FIELDS, what);
    List<String> out = new ArrayList<>();
    for (Object x : list) {
      if (!(x instanceof String s) || !form.matcher(s).matches()) throw no(FIELDS, what);
      out.add(s);
    }
    return out;
  }
}
