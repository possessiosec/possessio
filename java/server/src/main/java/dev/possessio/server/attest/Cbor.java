// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CBOR (RFC 8949) estrito para objetos de atestação (ST-214). Aceita inteiros, bytes, texto UTF-8,
 * arrays e mapas, todos com tamanho definido. Recusa tamanho indefinido, tags, floats, simples,
 * chaves repetidas, bytes sobrando e aninhamento além de 16. Bytes viram {@link Key} como chave de mapa.
 */
final class Cbor {
  private static final int MAX_DEPTH = 16;
  private final byte[] b;
  private int i;

  private Cbor(byte[] b) { this.b = b; }

  /** Chave de mapa do tipo bytes, comparada pelo conteúdo. */
  record Key(byte[] bytes) {
    @Override public boolean equals(Object o) { return o instanceof Key k && Arrays.equals(bytes, k.bytes); }
    @Override public int hashCode() { return Arrays.hashCode(bytes); }
    @Override public String toString() { return "Key[" + bytes.length + "]"; }
  }

  /** @throws IllegalArgumentException se não for exatamente um item CBOR do perfil. */
  static Object decode(byte[] data) {
    Cbor c = new Cbor(data);
    Object v = c.item(0);
    if (c.i != data.length) throw new IllegalArgumentException("bytes após o CBOR");
    return v;
  }

  /** Tamanho em bytes do primeiro item CBOR do perfil em {@code data}; o resto não é lido. */
  static int firstItemLength(byte[] data) {
    Cbor c = new Cbor(data);
    c.item(0);
    return c.i;
  }

  private int u8() {
    if (i >= b.length) throw new IllegalArgumentException("CBOR truncado");
    return b[i++] & 0xff;
  }

  private long argument(int info) {
    if (info < 24) return info;
    int n = switch (info) { case 24 -> 1; case 25 -> 2; case 26 -> 4; case 27 -> 8; default -> throw new IllegalArgumentException("tamanho indefinido ou reservado"); };
    long v = 0;
    for (int k = 0; k < n; k++) v = (v << 8) | u8();
    if (n == 8 && v < 0) throw new IllegalArgumentException("inteiro grande demais");
    return v;
  }

  private int length(long n) {
    if (n > b.length - i) throw new IllegalArgumentException("tamanho maior que os dados");
    return (int) n;
  }

  private Object item(int depth) {
    if (depth > MAX_DEPTH) throw new IllegalArgumentException("CBOR profundo demais");
    int head = u8();
    int major = head >>> 5, info = head & 0x1f;
    switch (major) {
      case 0: return argument(info);
      case 1: return -1 - argument(info);
      case 2: {
        int n = length(argument(info));
        byte[] out = Arrays.copyOfRange(b, i, i + n);
        i += n;
        return out;
      }
      case 3: {
        int n = length(argument(info));
        try {
          String s = StandardCharsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT)
              .onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(b, i, n)).toString();
          i += n;
          return s;
        } catch (CharacterCodingException e) {
          throw new IllegalArgumentException("UTF-8 inválido", e);
        }
      }
      case 4: {
        long n = argument(info);
        if (n > b.length - i) throw new IllegalArgumentException("array maior que os dados");
        List<Object> out = new ArrayList<>((int) n);
        for (long k = 0; k < n; k++) out.add(item(depth + 1));
        return out;
      }
      case 5: {
        long n = argument(info);
        if (n * 2 > b.length - i) throw new IllegalArgumentException("mapa maior que os dados");
        Map<Object, Object> out = new LinkedHashMap<>();
        for (long k = 0; k < n; k++) {
          Object key = item(depth + 1);
          if (key instanceof byte[] kb) key = new Key(kb);
          if (!(key instanceof Long || key instanceof String || key instanceof Key)) throw new IllegalArgumentException("chave de mapa inválida");
          if (out.containsKey(key)) throw new IllegalArgumentException("chave repetida");
          out.put(key, item(depth + 1));
        }
        return out;
      }
      default: throw new IllegalArgumentException("tipo CBOR fora do perfil");
    }
  }
}
