// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.security.PrivateKey;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** PEM de certificados, CRLs e chaves PKCS#8. */
public final class Pem {
  private Pem() {}

  public static String encode(String label, byte[] der) {
    String b64 = Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(der);
    return "-----BEGIN " + label + "-----\n" + b64 + "\n-----END " + label + "-----\n";
  }

  public static String certificate(byte[] der) { return encode("CERTIFICATE", der); }

  public static String crl(byte[] der) { return encode("X509 CRL", der); }

  public static String privateKey(PrivateKey key) { return encode("PRIVATE KEY", key.getEncoded()); }

  private static final Pattern BLOCK = Pattern.compile("-----BEGIN ([A-Z0-9 ]+)-----([^-]*)-----END \\1-----");

  /** DER de cada bloco, na ordem; texto sem bloco PEM é tratado como DER bruto pelo chamador. */
  public static List<byte[]> decode(String text) {
    List<byte[]> out = new ArrayList<>();
    Matcher m = BLOCK.matcher(text);
    while (m.find()) out.add(Base64.getMimeDecoder().decode(m.group(2)));
    return out;
  }

  /** Rótulos dos blocos, na ordem. */
  public static List<String> labels(String text) {
    List<String> out = new ArrayList<>();
    Matcher m = BLOCK.matcher(text);
    while (m.find()) out.add(m.group(1));
    return out;
  }
}
