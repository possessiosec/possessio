// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.contract;

import dev.possessio.server.DPoPProofValidator;
import dev.possessio.server.DPoPRequest;
import dev.possessio.server.DPoPValidationException;
import dev.possessio.server.DeviceBinding;
import dev.possessio.server.DeviceBindingException;
import dev.possessio.server.DeviceRecord;
import dev.possessio.server.InMemoryReplayCache;
import dev.possessio.server.TokenBinding;
import dev.possessio.server.TokenBindingException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.Optional;

/** Adaptador de referência: a própria Possessio. */
public class PossessioAdapter implements Adapter {
  @Override
  public ValidatorSession newValidator(ValidatorConfig c) {
    Clock clock = Clock.fixed(Instant.ofEpochSecond(c.now()), ZoneOffset.UTC);
    DPoPProofValidator.Builder b = DPoPProofValidator.builder()
        .clock(clock)
        .maxAge(Duration.ofSeconds(c.maxAge()))
        .clockSkew(Duration.ofSeconds(c.skew()))
        .replayCache(new InMemoryReplayCache(clock))
        .requireNonce(c.requireNonce());
    if (!c.nonces().isEmpty() || c.requireNonce()) b.nonceVerifier(c.nonces()::contains);
    if (!c.algs().isEmpty()) b.algs(c.algs());
    DPoPProofValidator v = b.build();
    return r -> {
      try {
        return Outcome.accepted(v.validate(new DPoPRequest(r.dpop(), r.method(), r.htu(), r.accessToken(), r.expectedJkt())).jkt());
      } catch (DPoPValidationException e) {
        return Outcome.rejected(e.reason().name());
      }
    };
  }

  @Override
  public Outcome binding(Map<String, Object> cnf, String scheme, String proofJkt, String presentedX5t) {
    try {
      return Outcome.accepted(TokenBinding.check(cnf, scheme, proofJkt, presentedX5t).name());
    } catch (TokenBindingException e) {
      return Outcome.rejected(e.reason().name());
    }
  }

  @Override
  public Outcome device(DeviceRecord device, String subject, String proofJkt, String presentedX5t) {
    try {
      return Outcome.accepted(DeviceBinding.check(Optional.ofNullable(device), subject, proofJkt, presentedX5t).deviceId());
    } catch (DeviceBindingException e) {
      return Outcome.rejected(e.reason().name());
    }
  }
}
