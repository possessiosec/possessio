// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.assertion;

import dev.possessio.server.mode.Mode;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

/**
 * Conteúdo do {@code Possessio-Context} além de {@code iss}, {@code iat}, {@code exp} e {@code jti}, que o
 * assinador põe (BK-X10). Só identificadores, por construção: não há campo livre para nome, documento,
 * e-mail, telefone, token, proof, cookie ou corpo de certificado (BK-X15).
 *
 * @param aud identificador do backend
 * @param sub usuário verificado, ou {@code null} quando o token não foi verificado ({@code monitor})
 * @param deviceId aparelho vinculado
 * @param jkt chave DPoP do proof válido
 * @param x5tS256 certificado conferido
 * @param acr {@code acr} do token
 * @param amr {@code amr} do token mais o dos módulos (ex.: passkey)
 * @param mode modo efetivo da rota
 * @param htm método da requisição que o backend recebe
 * @param htu URL pública da requisição que o backend recebe
 * @param rid identificador da requisição
 * @param checksPassed falso quando o pedido foi repassado com alguma checagem recusada ou sem resposta
 *     ({@code monitor}, {@code off}); nesse caso {@code jkt} e {@code sub} são o que o cliente apresentou
 */
public record ContextClaims(String aud, String sub, Optional<String> deviceId, Optional<String> jkt, Optional<String> x5tS256,
    Optional<String> acr, List<String> amr, Mode mode, String htm, String htu, String rid, boolean checksPassed) {
  /** Todas as checagens aprovadas. */
  public ContextClaims(String aud, String sub, Optional<String> deviceId, Optional<String> jkt, Optional<String> x5tS256,
      Optional<String> acr, List<String> amr, Mode mode, String htm, String htu, String rid) {
    this(aud, sub, deviceId, jkt, x5tS256, acr, amr, mode, htm, htu, rid, true);
  }

  public ContextClaims {
    Objects.requireNonNull(aud, "aud");
    Objects.requireNonNull(deviceId, "deviceId");
    Objects.requireNonNull(jkt, "jkt");
    Objects.requireNonNull(x5tS256, "x5tS256");
    Objects.requireNonNull(acr, "acr");
    amr = List.copyOf(amr);
    Objects.requireNonNull(mode, "mode");
    Objects.requireNonNull(htm, "htm");
    Objects.requireNonNull(htu, "htu");
    Objects.requireNonNull(rid, "rid");
  }
}
