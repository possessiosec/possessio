// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import com.fasterxml.jackson.annotation.JsonProperty;
import jakarta.ws.rs.core.Response;
import org.jboss.logging.Logger;
import org.keycloak.OAuthErrorException;
import org.keycloak.models.KeycloakSession;
import org.keycloak.representations.RefreshToken;
import org.keycloak.representations.dpop.DPoP;
import org.keycloak.representations.idm.ClientPolicyExecutorConfigurationRepresentation;
import org.keycloak.services.clientpolicy.ClientPolicyContext;
import org.keycloak.services.clientpolicy.ClientPolicyException;
import org.keycloak.services.clientpolicy.context.TokenRefreshContext;
import org.keycloak.services.clientpolicy.context.TokenRequestContext;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider;
import org.keycloak.services.util.DPoPUtil;
import org.keycloak.services.x509.X509ClientCertificateLookup;

/**
 * Executor {@code possessio-device-binding} (BK-I20..I23). No {@code /token} (código e refresh) exige o proof DPoP
 * que o próprio Keycloak já validou, pergunta ao gate se o {@code jkt} é de um aparelho ativo do usuário e grava a
 * decisão na sessão; o mapper {@code possessio-binding-scope} aplica o escopo (BK-I25). Gate indisponível recusa.
 */
public final class DeviceBindingExecutor implements ClientPolicyExecutorProvider<DeviceBindingExecutor.Configuration> {
  private static final Logger LOG = Logger.getLogger(DeviceBindingExecutor.class);
  static final String DECISION_ATTRIBUTE = "possessio.binding.decision";
  static final String JKT_ATTRIBUTE = "possessio.binding.jkt";
  static final String DEVICE_ATTRIBUTE = "possessio.binding.device";

  /** Configuração por política, no console de administração. */
  public static class Configuration extends ClientPolicyExecutorConfigurationRepresentation {
    @JsonProperty("allow-enrollment")
    protected Boolean allowEnrollment = Boolean.TRUE;

    public Boolean getAllowEnrollment() { return allowEnrollment; }

    public void setAllowEnrollment(Boolean v) { this.allowEnrollment = v; }
  }

  private final KeycloakSession session;
  private final BindingClient gate;
  private Configuration configuration = new Configuration();

  DeviceBindingExecutor(KeycloakSession session, BindingClient gate) {
    this.session = session;
    this.gate = gate;
  }

  @Override
  public void setupConfiguration(Configuration config) { if (config != null) this.configuration = config; }

  @Override
  public Class<Configuration> getExecutorConfigurationClass() { return Configuration.class; }

  @Override
  public String getProviderId() { return DeviceBindingExecutorFactory.ID; }

  @Override
  public void executeOnEvent(ClientPolicyContext context) throws ClientPolicyException {
    switch (context.getEvent()) {
      case TOKEN_REQUEST -> {
        TokenRequestContext c = (TokenRequestContext) context;
        String sub = c.getParseResult() == null || c.getParseResult().getClientSession() == null ? null
            : c.getParseResult().getClientSession().getUserSession().getUser().getId();
        bind(sub, c.getClient().getClientId());
      }
      case TOKEN_REFRESH -> {
        TokenRefreshContext c = (TokenRefreshContext) context;
        String raw = c.getParams() == null ? null : c.getParams().getFirst("refresh_token");
        RefreshToken rt = raw == null ? null : session.tokens().decode(raw, RefreshToken.class);
        bind(rt == null ? null : rt.getSubject(), c.getClient().getClientId());
      }
      default -> { }
    }
  }

  private void bind(String subject, String clientId) throws ClientPolicyException {
    if (subject == null) throw new ClientPolicyException(OAuthErrorException.INVALID_GRANT, "no user for device binding");
    DPoP proof = session.getAttribute(DPoPUtil.DPOP_SESSION_ATTRIBUTE, DPoP.class);
    if (proof == null || proof.getThumbprint() == null) {
      throw new ClientPolicyException(OAuthErrorException.INVALID_DPOP_PROOF, "DPoP proof is required");
    }
    String jkt = proof.getThumbprint();
    String x5t = edgeCertificateHash();
    BindingClient.Result r;
    try {
      r = gate.check(subject, jkt, clientId, x5t);
    } catch (BindingClient.UnavailableException e) {
      LOG.warnf("possessio: checagem de vínculo indisponível (%s); token recusado", e.getMessage());
      throw new ClientPolicyException("temporarily_unavailable", "device binding unavailable", Response.Status.SERVICE_UNAVAILABLE);
    }
    boolean allow = configuration.getAllowEnrollment() == null || configuration.getAllowEnrollment();
    switch (DeviceBindingPolicy.decide(r.status(), allow)) {
      case FULL -> session.setAttribute(DECISION_ATTRIBUTE, DeviceBindingPolicy.Outcome.FULL.name());
      case ENROLL_ONLY -> session.setAttribute(DECISION_ATTRIBUTE, DeviceBindingPolicy.Outcome.ENROLL_ONLY.name());
      case REFUSE -> throw new ClientPolicyException(OAuthErrorException.INVALID_GRANT,
          r.status() == BindingClient.Status.UNREGISTERED ? "device not registered" : "device not allowed");
    }
    session.setAttribute(JKT_ATTRIBUTE, jkt);
    if (r.deviceId() != null) session.setAttribute(DEVICE_ATTRIBUTE, r.deviceId());
  }

  private String edgeCertificateHash() {
    X509ClientCertificateLookup lookup = session.getProvider(X509ClientCertificateLookup.class);
    if (lookup instanceof PossessioX509Lookup p) {
      EdgeCertAssertion.Result r = p.result(session.getContext().getHttpRequest());
      return r == null ? null : r.x5tS256();
    }
    return null;
  }
}
