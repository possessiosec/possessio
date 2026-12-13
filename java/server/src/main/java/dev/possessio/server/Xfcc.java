// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Locale;
import java.util.Optional;

/**
 * Parser do {@code x-forwarded-client-cert} no formato do Envoy (e de bordas compatíveis):
 * {@code By=...;Hash=<sha256 hex>;Cert="<PEM url-encoded>";Subject="...";URI=...;DNS=...}.
 * Vários elementos separados por vírgula, um por salto. Aceite o cabeçalho só da borda confiável
 * e apague-o em qualquer requisição que venha de fora.
 */
public final class Xfcc {
  private Xfcc() {}

  /** Um salto do XFCC. Campos desconhecidos são ignorados. */
  public record Element(String by, String hash, String cert, String chain, String subject, List<String> uris, List<String> dns) {
    public Element {
      uris = List.copyOf(uris);
      dns = List.copyOf(dns);
    }

    /** Primeiro SAN URI com o prefixo dado, sem o prefixo (ex.: identificador do aparelho). */
    public Optional<String> uriWithPrefix(String prefix) {
      return uris.stream().filter(u -> u.startsWith(prefix)).findFirst().map(u -> u.substring(prefix.length()));
    }

    /** {@code x5t#S256} a partir do campo Hash. */
    public String x5tS256() { return CertificateBinding.x5tS256FromHex(hash); }

    /** DER do certificado do campo Cert, se presente. */
    public Optional<byte[]> certificateDer() {
      if (cert == null) return Optional.empty();
      String b64 = cert.replaceAll("-----(BEGIN|END) CERTIFICATE-----", "").replaceAll("\\s", "");
      return Optional.of(Base64.getDecoder().decode(b64));
    }
  }

  public static List<Element> parse(String header) {
    List<Element> out = new ArrayList<>();
    for (String raw : split(header, ',')) {
      String by = null, hash = null, cert = null, chain = null, subject = null;
      List<String> uris = new ArrayList<>();
      List<String> dns = new ArrayList<>();
      for (String pair : split(Ows.trim(raw), ';')) {
        int i = pair.indexOf('=');
        if (i <= 0) throw new IllegalArgumentException("par XFCC sem '='");
        String k = Ows.trim(pair.substring(0, i)).toLowerCase(Locale.ROOT);
        String v = unquote(Ows.trim(pair.substring(i + 1)));
        switch (k) {
          case "by" -> by = v;
          case "hash" -> hash = v.toLowerCase(Locale.ROOT);
          case "cert" -> cert = URLDecoder.decode(v, StandardCharsets.UTF_8);
          case "chain" -> chain = URLDecoder.decode(v, StandardCharsets.UTF_8);
          case "subject" -> subject = v;
          case "uri" -> uris.add(v);
          case "dns" -> dns.add(v);
          default -> { }
        }
      }
      out.add(new Element(by, hash, cert, chain, subject, uris, dns));
    }
    return out;
  }

  private static List<String> split(String s, char sep) {
    List<String> out = new ArrayList<>();
    StringBuilder cur = new StringBuilder();
    boolean quoted = false;
    for (int i = 0; i < s.length(); i++) {
      char c = s.charAt(i);
      if (c == '\\' && quoted && i + 1 < s.length()) {
        cur.append(c).append(s.charAt(++i));
        continue;
      }
      if (c == '"') quoted = !quoted;
      if (c == sep && !quoted) {
        out.add(cur.toString());
        cur.setLength(0);
        continue;
      }
      cur.append(c);
    }
    if (quoted) throw new IllegalArgumentException("XFCC com aspas não fechadas");
    out.add(cur.toString());
    return out;
  }

  private static String unquote(String v) {
    if (v.length() >= 2 && v.startsWith("\"") && v.endsWith("\"")) return v.substring(1, v.length() - 1).replaceAll("\\\\(.)", "$1");
    return v;
  }
}
