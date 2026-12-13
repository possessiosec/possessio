// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import java.util.List;
import org.keycloak.models.ClientSessionContext;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.ProtocolMapperModel;
import org.keycloak.models.UserSessionModel;
import org.keycloak.protocol.oidc.mappers.AbstractOIDCProtocolMapper;
import org.keycloak.protocol.oidc.mappers.OIDCAccessTokenMapper;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.representations.AccessToken;

/**
 * Mapper {@code possessio-binding-scope} (BK-I25). Falha fechada: o access token só mantém o escopo pedido quando o
 * executor {@code possessio-device-binding} registrou "aparelho registrado" nesta requisição; em qualquer outro
 * caso (chave desconhecida, executor que não rodou, outro grant) o escopo vira só o de matrícula. Grava o {@code jkt}
 * na sessão do usuário e do client para o encerramento por aparelho revogado (BK-I41).
 */
public final class BindingScopeMapper extends AbstractOIDCProtocolMapper implements OIDCAccessTokenMapper {
  public static final String ID = "possessio-binding-scope";
  public static final String JKT_NOTE = "possessio.jkt";
  static final String ENROLL_SCOPE = "enroll-scope";

  @Override
  public AccessToken transformAccessToken(AccessToken token, ProtocolMapperModel model, KeycloakSession session,
      UserSessionModel userSession, ClientSessionContext clientSessionCtx) {
    Object decision = session.getAttribute(DeviceBindingExecutor.DECISION_ATTRIBUTE);
    if (!DeviceBindingPolicy.Outcome.FULL.name().equals(decision)) {
      String scope = model.getConfig() == null ? null : model.getConfig().get(ENROLL_SCOPE);
      token.setScope(DeviceBindingPolicy.restrictScope(token.getScope(), scope == null || scope.isBlank() ? "enroll" : scope));
    }
    Object jkt = session.getAttribute(DeviceBindingExecutor.JKT_ATTRIBUTE);
    if (jkt instanceof String j) {
      if (userSession != null) userSession.setNote(JKT_NOTE, j);
      if (clientSessionCtx != null && clientSessionCtx.getClientSession() != null) clientSessionCtx.getClientSession().setNote(JKT_NOTE, j);
    }
    return token;
  }

  @Override
  public String getDisplayCategory() { return TOKEN_MAPPER_CATEGORY; }

  @Override
  public String getDisplayType() { return "Possessio device binding scope"; }

  @Override
  public String getHelpText() {
    return "Replaces the access token scope by the enrollment scope unless the possessio-device-binding executor found a registered device.";
  }

  @Override
  public List<ProviderConfigProperty> getConfigProperties() {
    return ProviderConfigurationBuilder.create()
        .property().name(ENROLL_SCOPE).type(ProviderConfigProperty.STRING_TYPE).label("Enrollment scope")
        .helpText("Scope of tokens issued to keys that are not registered.").defaultValue("enroll").add()
        .build();
  }

  @Override
  public String getId() { return ID; }
}
