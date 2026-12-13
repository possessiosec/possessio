// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.guard;

/** Decodificador UTF-8 estrito: recusa forma longa, surrogates codificados, bytes soltos e código acima de U+10FFFF. */
final class Utf8 {
  private Utf8() {}

  /** @throws AmbiguousInputException {@code invalid_utf8} com o caminho dado. */
  static String decode(byte[] b, int from, int to, String path) {
    StringBuilder sb = new StringBuilder(to - from);
    int i = from;
    while (i < to) {
      int c = b[i] & 0xff;
      if (c < 0x80) { sb.append((char) c); i++; continue; }
      int n; int cp;
      if (c >= 0xc2 && c <= 0xdf) { n = 1; cp = c & 0x1f; }
      else if (c >= 0xe0 && c <= 0xef) { n = 2; cp = c & 0x0f; }
      else if (c >= 0xf0 && c <= 0xf4) { n = 3; cp = c & 0x07; }
      else throw new AmbiguousInputException("invalid_utf8", path);
      if (i + n >= to) throw new AmbiguousInputException("invalid_utf8", path);
      for (int k = 1; k <= n; k++) {
        int cc = b[i + k] & 0xff;
        if ((cc & 0xc0) != 0x80) throw new AmbiguousInputException("invalid_utf8", path);
        cp = (cp << 6) | (cc & 0x3f);
      }
      if ((n == 2 && cp < 0x800) || (n == 3 && (cp < 0x10000 || cp > 0x10ffff)) || (cp >= 0xd800 && cp <= 0xdfff)) {
        throw new AmbiguousInputException("invalid_utf8", path);
      }
      sb.appendCodePoint(cp);
      i += n + 1;
    }
    return sb.toString();
  }

  static String decode(byte[] b, String path) { return decode(b, 0, b.length, path); }
}
