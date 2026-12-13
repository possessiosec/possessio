// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.attest;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Leitor DER mínimo para as extensões de atestação. Tamanhos definidos e no máximo 4 bytes. */
final class Der {
  static final int UNIVERSAL = 0, CONTEXT = 2;

  /** Um elemento: classe, construído, número da tag e conteúdo. */
  record Element(int tagClass, boolean constructed, int tag, byte[] content) {
    boolean is(int cls, int number) { return tagClass == cls && tag == number; }

    List<Element> children() { return Der.all(content); }

    long integer() {
      if (content.length == 0 || content.length > 8) throw new IllegalArgumentException("inteiro DER inválido");
      long v = content[0];
      for (int k = 1; k < content.length; k++) v = (v << 8) | (content[k] & 0xff);
      return v;
    }
  }

  private final byte[] b;
  private int i;

  private Der(byte[] b) { this.b = b; }

  /** Exatamente um elemento, sem bytes sobrando. */
  static Element one(byte[] data) {
    Der d = new Der(data);
    Element e = d.next();
    if (d.i != data.length) throw new IllegalArgumentException("bytes após o DER");
    return e;
  }

  /** Todos os elementos em sequência, sem bytes sobrando. */
  static List<Element> all(byte[] data) {
    Der d = new Der(data);
    List<Element> out = new ArrayList<>();
    while (d.i < data.length) out.add(d.next());
    return out;
  }

  private int u8() {
    if (i >= b.length) throw new IllegalArgumentException("DER truncado");
    return b[i++] & 0xff;
  }

  private Element next() {
    int first = u8();
    int cls = first >>> 6;
    boolean constructed = (first & 0x20) != 0;
    int tag = first & 0x1f;
    if (tag == 0x1f) {
      tag = 0;
      int c, n = 0;
      do {
        c = u8();
        if (++n > 4) throw new IllegalArgumentException("tag DER grande demais");
        tag = (tag << 7) | (c & 0x7f);
      } while ((c & 0x80) != 0);
    }
    int len = u8();
    if (len >= 0x80) {
      int n = len & 0x7f;
      if (n == 0 || n > 4) throw new IllegalArgumentException("tamanho DER inválido");
      len = 0;
      for (int k = 0; k < n; k++) len = (len << 8) | u8();
      if (len < 0) throw new IllegalArgumentException("tamanho DER inválido");
    }
    if (len > b.length - i) throw new IllegalArgumentException("DER truncado");
    byte[] content = Arrays.copyOfRange(b, i, i + len);
    i += len;
    return new Element(cls, constructed, tag, content);
  }
}
