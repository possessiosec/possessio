// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.io.ByteArrayOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;

/** Codificador DER mínimo para certificados e CRLs de laboratório. */
final class Der {
  private Der() {}

  static byte[] tlv(int tag, byte[]... parts) {
    ByteArrayOutputStream body = new ByteArrayOutputStream();
    for (byte[] p : parts) body.writeBytes(p);
    byte[] b = body.toByteArray();
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(tag);
    int len = b.length;
    if (len < 0x80) {
      out.write(len);
    } else {
      int n = (32 - Integer.numberOfLeadingZeros(len) + 7) / 8;
      out.write(0x80 | n);
      for (int i = n - 1; i >= 0; i--) out.write((len >>> (8 * i)) & 0xff);
    }
    out.writeBytes(b);
    return out.toByteArray();
  }

  static byte[] seq(byte[]... parts) { return tlv(0x30, parts); }

  static byte[] set(byte[]... parts) { return tlv(0x31, parts); }

  static byte[] integer(BigInteger v) { return tlv(0x02, v.toByteArray()); }

  static byte[] integer(long v) { return integer(BigInteger.valueOf(v)); }

  static byte[] bool(boolean v) { return tlv(0x01, new byte[] {(byte) (v ? 0xff : 0)}); }

  static byte[] octets(byte[] v) { return tlv(0x04, v); }

  static byte[] bitString(byte[] v) {
    byte[] b = new byte[v.length + 1];
    System.arraycopy(v, 0, b, 1, v.length);
    return tlv(0x03, b);
  }

  /** BIT STRING de flags (KeyUsage), bit 0 = MSB do primeiro byte. */
  static byte[] flags(int... bits) {
    int max = 0;
    for (int bit : bits) max = Math.max(max, bit);
    byte[] v = new byte[max / 8 + 1];
    for (int bit : bits) v[bit / 8] |= (byte) (0x80 >>> (bit % 8));
    int unused = 7 - (max % 8);
    byte[] b = new byte[v.length + 1];
    b[0] = (byte) unused;
    System.arraycopy(v, 0, b, 1, v.length);
    return tlv(0x03, b);
  }

  static byte[] utf8(String s) { return tlv(0x0c, s.getBytes(StandardCharsets.UTF_8)); }

  static byte[] ia5(String s) { return tlv(0x16, s.getBytes(StandardCharsets.US_ASCII)); }

  static byte[] explicit(int n, byte[] v) { return tlv(0xa0 | n, v); }

  static byte[] implicitPrimitive(int n, byte[] content) { return tlv(0x80 | n, content); }

  static byte[] oid(String dotted) {
    String[] p = dotted.split("\\.");
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    out.write(Integer.parseInt(p[0]) * 40 + Integer.parseInt(p[1]));
    for (int i = 2; i < p.length; i++) {
      long v = Long.parseLong(p[i]);
      byte[] tmp = new byte[10];
      int n = 0;
      do {
        tmp[n++] = (byte) (v & 0x7f);
        v >>>= 7;
      } while (v != 0);
      for (int j = n - 1; j >= 0; j--) out.write(tmp[j] | (j > 0 ? 0x80 : 0));
    }
    return tlv(0x06, out.toByteArray());
  }

  private static final DateTimeFormatter UTC_TIME = DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC);
  private static final DateTimeFormatter GEN_TIME = DateTimeFormatter.ofPattern("yyyyMMddHHmmss'Z'").withZone(ZoneOffset.UTC);

  /** UTCTime até 2049, GeneralizedTime depois (RFC 5280, 4.1.2.5). */
  static byte[] time(Instant t) {
    int year = t.atZone(ZoneOffset.UTC).getYear();
    if (year < 2050) return tlv(0x17, UTC_TIME.format(t).getBytes(StandardCharsets.US_ASCII));
    return tlv(0x18, GEN_TIME.format(t).getBytes(StandardCharsets.US_ASCII));
  }
}
