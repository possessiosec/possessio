// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import java.security.cert.X509Certificate;
import org.jboss.logging.Logger;
import org.keycloak.http.HttpRequest;
import org.keycloak.models.KeycloakSession;
import org.keycloak.services.x509.X509ClientCertificateLookup;

/**
 * Consulta X.509 {@code possessio} (BK-I10..I12): o certificado do cliente vem só do header
 * {@code Possessio-Edge-Cert} assinado pela borda. {@code x-ssl-client-cert}, {@code ssl-client-cert} e XFCC são
 * ignorados mesmo quando presentes. O resultado fica guardado na sessão até o fim da requisição (BK-I14).
 */
public final class PossessioX509Lookup implements X509ClientCertificateLookup {
  private static final Logger LOG = Logger.getLogger(PossessioX509Lookup.class);
  static final String RESULT_ATTRIBUTE = "possessio.edge-cert.result";
  static final String DONE_ATTRIBUTE = "possessio.edge-cert.done";

  private final KeycloakSession session;
  private final EdgeCertAssertion verifier;

  PossessioX509Lookup(KeycloakSession session, EdgeCertAssertion verifier) {
    this.session = session;
    this.verifier = verifier;
  }

  @Override
  public X509Certificate[] getCertificateChain(HttpRequest request) {
    EdgeCertAssertion.Result r = result(request);
    return r == null ? null : new X509Certificate[] {r.certificate()};
  }

  /** Certificado aceito nesta requisição, ou {@code null}. Verifica no máximo uma vez por requisição. */
  public EdgeCertAssertion.Result result(HttpRequest request) {
    if (Boolean.TRUE.equals(session.getAttribute(DONE_ATTRIBUTE))) {
      return session.getAttribute(RESULT_ATTRIBUTE, EdgeCertAssertion.Result.class);
    }
    session.setAttribute(DONE_ATTRIBUTE, Boolean.TRUE);
    if (verifier == null || request == null) return null;
    String value = request.getHttpHeaders().getHeaderString(EdgeCertAssertion.HEADER);
    try {
      EdgeCertAssertion.Result r = verifier.verify(value);
      session.setAttribute(RESULT_ATTRIBUTE, r);
      return r;
    } catch (EdgeCertAssertion.RejectedException e) {
      if (e.failure() != EdgeCertAssertion.Failure.MISSING) LOG.warnf("possessio: asserção da borda recusada (%s)", e.failure());
      return null;
    }
  }

  @Override
  public void close() {}
}
