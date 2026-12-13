// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.passkey;

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;

/**
 * BK-W9: hash da operação a que um step-up se liga, calculado pelo servidor a partir da
 * requisição que vai executar (método, caminho e os campos do corpo que a rota declara).
 */
public final class OperationHash {
  private OperationHash() {}

  private static final byte[] PREFIX = "possessio-op/1".getBytes(StandardCharsets.US_ASCII);

  /** base64url(SHA-256(entrada canônica)). */
  public static String of(String method, String path, List<Map.Entry<String, String>> fields) {
    return Text.B64U.encodeToString(Text.sha256(canonicalInput(method, path, fields)));
  }

  /** {@code possessio-op/1} seguido de {@code tamanho:bytes} para método, caminho e cada nome e valor. */
  public static byte[] canonicalInput(String method, String path, List<Map.Entry<String, String>> fields) {
    if (method == null || method.isEmpty() || !method.chars().allMatch(c -> c >= 'A' && c <= 'Z')) {
      throw new IllegalArgumentException("método fora do formato");
    }
    if (path == null || !path.startsWith("/") || path.indexOf('?') >= 0 || path.indexOf('#') >= 0) {
      throw new IllegalArgumentException("caminho fora do formato");
    }
    List<byte[][]> sorted = new ArrayList<>();
    for (Map.Entry<String, String> f : fields) {
      sorted.add(new byte[][] {utf8(f.getKey()), utf8(f.getValue())});
    }
    sorted.sort(Comparator.comparing((byte[][] f) -> f[0], Arrays::compareUnsigned));
    for (int i = 1; i < sorted.size(); i++) {
      if (Arrays.equals(sorted.get(i - 1)[0], sorted.get(i)[0])) throw new IllegalArgumentException("campo repetido");
    }
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.writeBytes(PREFIX);
    element(out, utf8(method));
    element(out, utf8(path));
    for (byte[][] f : sorted) {
      element(out, f[0]);
      element(out, f[1]);
    }
    return out.toByteArray();
  }

  private static byte[] utf8(String s) {
    if (s == null) throw new IllegalArgumentException("campo nulo");
    return s.getBytes(StandardCharsets.UTF_8);
  }

  private static void element(ByteArrayOutputStream out, byte[] b) {
    out.writeBytes((b.length + ":").getBytes(StandardCharsets.US_ASCII));
    out.writeBytes(b);
  }
}
