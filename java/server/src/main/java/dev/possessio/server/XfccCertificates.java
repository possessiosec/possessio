// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server;

import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

/**
 * Tetos do XFCC e leitura dos campos Cert e Chain com eles aplicados (BK-EX14), como {@code ParseXfccLimited},
 * {@code CertificateDERLimited} e {@code ChainDERLimited} do Go. Os tetos são conferidos antes de dividir o
 * cabeçalho e antes de decodificar o base64; o tamanho conta bytes UTF-8, como o {@code len} do Go.
 * Fica fora de {@link Xfcc} para não mudar o parser que outros módulos usam.
 */
public final class XfccCertificates {
  private XfccCertificates() {}

  /** O cabeçalho inteiro cabe no {@code max_request_headers_kb} do Envoy (32 KiB). */
  public static final int MAX_XFCC_BYTES = 32 * 1024;
  /** Folha de até 4 KiB DER: 5,5 KiB em base64 com marcadores e quebras. */
  public static final int MAX_CERT_TEXT = 6 * 1024;
  public static final int MAX_CHAIN_TEXT = 24 * 1024;

  /** XFCC, Cert ou Chain acima do teto: {@code cert.TOO_LARGE}. */
  public static final class TooLargeException extends IllegalArgumentException {
    private static final long serialVersionUID = 1L;

    TooLargeException(String what) { super(what + " acima do limite"); }
  }

  /** Recusa o cabeçalho acima de {@link #MAX_XFCC_BYTES}, antes de qualquer divisão. */
  public static void checkHeader(String header) {
    if (utf8Length(header, MAX_XFCC_BYTES) > MAX_XFCC_BYTES) throw new TooLargeException("XFCC");
  }

  /** DER do campo Cert, com teto no texto (antes do base64) e no DER; vazio sem o campo. */
  public static Optional<byte[]> certificateDer(Xfcc.Element e, int maxDer) {
    if (e.cert() == null) return Optional.empty();
    if (utf8Length(e.cert(), MAX_CERT_TEXT) > MAX_CERT_TEXT) throw new TooLargeException("Cert");
    // mesmos cortes do Go: marcadores PEM fora e só os espaços do \s do RE2 (o \s do Java inclui \x0B)
    byte[] der = base64(e.cert().replaceAll("-----(BEGIN|END) CERTIFICATE-----", "").replaceAll("[\\t\\n\\f\\r ]", ""));
    if (der.length > maxDer) throw new TooLargeException("certificado");
    return Optional.of(der);
  }

  /** Campo Chain (PEM concatenado, folha primeiro, como o Envoy manda) em DER, com teto no texto e na contagem. */
  public static List<byte[]> chainDer(Xfcc.Element e, int maxCerts) {
    if (e.chain() == null) return List.of();
    if (utf8Length(e.chain(), MAX_CHAIN_TEXT) > MAX_CHAIN_TEXT) throw new TooLargeException("Chain");
    List<byte[]> out = new ArrayList<>();
    String rest = pem(e.chain(), (type, der) -> {
      if (!type.equals("CERTIFICATE")) throw new IllegalArgumentException("Chain com bloco " + type);
      if (out.size() == maxCerts) throw new TooLargeException("Chain");
      out.add(der);
    });
    if (!rest.isBlank() || out.isEmpty()) throw new IllegalArgumentException("Chain malformado");
    return out;
  }

  /** Um bloco PEM lido. */
  @FunctionalInterface
  interface Block {
    void accept(String type, byte[] der);
  }

  /**
   * Blocos PEM em ordem, à maneira do {@code pem.Decode} do Go: o BEGIN abre linha, texto antes e entre os blocos é
   * ignorado; devolve o que sobrou depois do último. Diferente do Go: bloco com base64 inválido ou cabeçalhos
   * ({@code Proc-Type:}) é recusado aqui, onde o Go o pularia.
   */
  static String pem(String text, Block sink) {
    int pos = 0;
    for (;;) {
      int begin = lineStart(text, "-----BEGIN ", pos);
      if (begin < 0) return text.substring(pos);
      int typeEnd = text.indexOf("-----", begin + 11);
      if (typeEnd < 0) throw new IllegalArgumentException("PEM sem fim de cabeçalho");
      String type = text.substring(begin + 11, typeEnd);
      String trailer = "-----END " + type + "-----";
      int end = lineStart(text, trailer, typeEnd + 5);
      if (end < 0) throw new IllegalArgumentException("PEM sem END");
      sink.accept(type, base64(text.substring(typeEnd + 5, end).replaceAll("[\\t\\n\\r ]", "")));
      pos = end + trailer.length();
    }
  }

  private static int lineStart(String s, String marker, int from) {
    for (int i = s.indexOf(marker, from); i >= 0; i = s.indexOf(marker, i + 1)) {
      if (i == 0 || s.charAt(i - 1) == '\n') return i;
    }
    return -1;
  }

  /** base64 padrão com padding obrigatório, como o {@code StdEncoding} do Go (o decodificador do JDK o dispensa). */
  static byte[] base64(String b64) {
    if (b64.length() % 4 != 0) throw new IllegalArgumentException("base64 sem padding");
    return Base64.getDecoder().decode(b64);
  }

  /** Bytes UTF-8 de {@code s}, parando assim que passar de {@code cap}. */
  static int utf8Length(String s, int cap) {
    if (s.length() > cap) return s.length(); // cada char vale ao menos um byte
    int n = 0;
    for (int i = 0; i < s.length() && n <= cap; i++) {
      char c = s.charAt(i);
      if (c < 0x80) n += 1;
      else if (c < 0x800) n += 2;
      else if (Character.isHighSurrogate(c) && i + 1 < s.length() && Character.isLowSurrogate(s.charAt(i + 1))) {
        n += 4;
        i++;
      } else n += 3;
    }
    return n;
  }
}
