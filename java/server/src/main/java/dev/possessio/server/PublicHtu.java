// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.Locale;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * `htu` público. Atrás de proxies e gateways, nunca monte o htu pela URL interna:
 * use a configuração da rota ou cabeçalhos X-Forwarded-* definidos pela borda confiável.
 */
public final class PublicHtu {
  private PublicHtu() {}

  private static final Pattern HOST_PORT = Pattern.compile("^(\\[[0-9a-fA-F:.]+\\]|[A-Za-z0-9.-]+)(?::(\\d{1,5}))?$");

  /** Mesma regra do cliente: minúsculas, porta padrão omitida, caminho intacto, "/" se vazio, sem query e fragmento. */
  public static String normalize(String url) {
    URI u;
    try {
      u = new URI(url);
    } catch (URISyntaxException e) {
      throw new IllegalArgumentException("URL inválida");
    }
    if (u.getScheme() == null || u.getRawAuthority() == null) throw new IllegalArgumentException("URL sem esquema ou host");
    return from(u.getScheme(), u.getRawAuthority(), u.getRawPath() == null ? "" : u.getRawPath());
  }

  /**
   * @param scheme ex.: valor confiável de X-Forwarded-Proto
   * @param hostPort ex.: valor confiável de X-Forwarded-Host (host[:porta]); a porta é lida como número
   * @param rawPath caminho como recebido, pode trazer query e fragmento (são descartados)
   */
  public static String from(String scheme, String hostPort, String rawPath) {
    String s = scheme.toLowerCase(Locale.ROOT);
    if (!s.equals("https") && !s.equals("http")) throw new IllegalArgumentException("esquema não suportado");
    Matcher m = HOST_PORT.matcher(hostPort);
    if (hostPort.contains("@") || !m.matches()) throw new IllegalArgumentException("host inválido");
    String host = m.group(1).toLowerCase(Locale.ROOT);
    if (host.endsWith(".")) throw new IllegalArgumentException("host terminado em ponto"); // BK-P5
    String port = "";
    if (m.group(2) != null) {
      // Forma canônica apenas (BK-P5): porta com zero à esquerda é recusada, não normalizada.
      if (m.group(2).length() > 1 && m.group(2).charAt(0) == '0') throw new IllegalArgumentException("porta com zero à esquerda");
      int p = Integer.parseInt(m.group(2));
      if (p < 1 || p > 65535) throw new IllegalArgumentException("porta inválida");
      int defaultPort = s.equals("https") ? 443 : 80;
      if (p != defaultPort) port = ":" + p;
    }
    String path = rawPath;
    int q = path.indexOf('?');
    if (q >= 0) path = path.substring(0, q);
    int f = path.indexOf('#');
    if (f >= 0) path = path.substring(0, f);
    if (path.isEmpty()) path = "/";
    return s + "://" + host + port + path;
  }
}
