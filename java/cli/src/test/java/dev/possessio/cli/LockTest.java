// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

class LockTest {
  static String digest(char c) { return "sha256:" + String.valueOf(c).repeat(64); }

  static String sampleLock() {
    StringBuilder sb = new StringBuilder("version: 1\ncomponents:\n");
    char c = 'a';
    for (String name : new String[] {"gate", "redis", "postgres", "keycloak", "step-ca", "envoy"}) {
      sb.append("  - name: ").append(name).append('\n')
          .append("    image: registry.example.com/").append(name).append('\n')
          .append("    version: 1.0.0\n")
          .append("    digest: ").append(digest(c++)).append('\n')
          .append("    signer: https://ci.example.com/release\n")
          .append("    sbom_digest: ").append(digest('f')).append('\n')
          .append("    verified_at: 2026-11-27T10:00:00Z\n");
    }
    return sb.toString();
  }

  @Test
  void parsesComponentsAndBuildsDigestReferences() {
    Lock lock = Lock.parse(sampleLock());
    assertEquals(6, lock.components().size());
    assertEquals("registry.example.com/gate@" + digest('a'), lock.require("gate").reference());
  }

  @Test
  void refusesAMalformedDigestOrMissingField() {
    assertThrows(Lock.LockException.class, () -> Lock.parse(sampleLock().replace(digest('a'), "sha256:abc")));
    assertThrows(Lock.LockException.class, () -> Lock.parse(sampleLock().replace("    signer: https://ci.example.com/release\n", "")));
    assertThrows(Lock.LockException.class, () -> Lock.parse(sampleLock()).require("deceive"));
  }
}
