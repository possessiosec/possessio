// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.updater;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assertions.fail;

import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;

/**
 * Vetores compartilhados com o Go (spec/contract/virtual-patch-cases.json): os dois lados aceitam e
 * recusam igual, com o mesmo motivo (BK-EX54..EX58).
 */
class VirtualPatchVectorsTest {
  static Path vectors() {
    Path p = Path.of("").toAbsolutePath();
    while (p != null) {
      Path f = p.resolve("spec/contract/virtual-patch-cases.json");
      if (Files.isRegularFile(f)) return f;
      p = p.getParent();
    }
    throw new IllegalStateException("spec/contract/virtual-patch-cases.json não encontrado");
  }

  @SuppressWarnings("unchecked")
  @Test
  void sameVerdictsAsGo() throws Exception {
    Map<String, Object> file = StrictJson.parseObject(Files.readString(vectors(), StandardCharsets.UTF_8));
    assertEquals(VirtualPatch.FORMAT, file.get("format"));
    Map<String, Object> keys = (Map<String, Object>) file.get("keys");
    Map<String, byte[]> trusted = new HashMap<>();
    for (Object id : (List<Object>) file.get("trustedKeys")) {
      Map<String, Object> k = (Map<String, Object>) keys.get((String) id);
      trusted.put((String) id, Base64.getUrlDecoder().decode((String) k.get("public")));
    }
    List<String> failures = new ArrayList<>();
    Set<String> reasons = new HashSet<>();
    int n = 0;
    for (Object o : (List<Object>) file.get("cases")) {
      Map<String, Object> c = (Map<String, Object>) o;
      n++;
      String name = (String) c.get("name");
      byte[] pkg = ((String) c.get("package")).getBytes(StandardCharsets.UTF_8);
      if (c.containsKey("padTo")) {
        int pad = ((Long) c.get("padTo")).intValue();
        byte[] padded = new byte[pad];
        java.util.Arrays.fill(padded, (byte) ' ');
        System.arraycopy(pkg, 0, padded, 0, pkg.length);
        pkg = padded;
      }
      Instant now = Instant.parse((String) c.get("now"));
      long lastSerial = (Long) c.get("lastSerial");
      String lastDigest = c.containsKey("lastDigest") ? (String) c.get("lastDigest") : "0".repeat(64);
      VirtualPatch.Last last = new VirtualPatch.Last(lastSerial, lastDigest);
      String expect = (String) c.get("expect");
      reasons.add(expect);
      try {
        VirtualPatch p = VirtualPatchAdmission.verify(pkg, trusted, now, id -> last);
        if (!expect.equals("ok")) {
          failures.add(name + ": aceitou, esperado " + expect);
          continue;
        }
        List<Integer> ids = new ArrayList<>();
        for (Object x : (List<Object>) c.get("ruleIds")) ids.add(((Long) x).intValue());
        if (!p.id().equals(c.get("id")) || p.serial() != (Long) c.get("serial") || !p.ruleIds().equals(ids))
          failures.add(name + ": " + p.id() + "#" + p.serial() + " " + p.ruleIds());
      } catch (VirtualPatch.Refused r) {
        if (!r.reason().equals(expect)) failures.add(name + ": motivo " + r.reason() + ", esperado " + expect);
      }
    }
    if (!failures.isEmpty()) fail(String.join("\n", failures));
    assertTrue(n >= 80, "vetores: " + n);
    for (String r : VirtualPatch.REASONS) assertTrue(reasons.contains(r), "sem vetor para " + r);
    assertFalse(reasons.contains(null));
  }
}
