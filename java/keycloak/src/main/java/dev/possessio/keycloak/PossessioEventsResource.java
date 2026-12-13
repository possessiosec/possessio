// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.nio.charset.StandardCharsets;
import java.util.List;
import org.jboss.logging.Logger;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;
import org.keycloak.models.UserSessionModel;

/**
 * {@code POST /realms/{realm}/possessio-events/device-revoked} (BK-I41, BK-I45): corpo assinado pelo cadastro;
 * encerra as sessões (online e offline) do usuário cujo {@code jkt} gravado é o do aparelho revogado.
 */
public final class PossessioEventsResource {
  private static final Logger LOG = Logger.getLogger(PossessioEventsResource.class);
  static final int MAX_BODY = 4096;

  private final KeycloakSession session;
  private final WebhookSignature signature;

  PossessioEventsResource(KeycloakSession session, WebhookSignature signature) {
    this.session = session;
    this.signature = signature;
  }

  @POST
  @Path("device-revoked")
  @Consumes(MediaType.APPLICATION_JSON)
  @Produces(MediaType.APPLICATION_JSON)
  public Response deviceRevoked(@HeaderParam(WebhookSignature.HEADER) String sig, byte[] body) {
    if (signature == null) return error(Response.Status.SERVICE_UNAVAILABLE, "not_configured");
    if (body == null || body.length > MAX_BODY) return error(Response.Status.BAD_REQUEST, "invalid_request");
    WebhookSignature.Check check = signature.verify(sig, body);
    if (check != WebhookSignature.Check.VALID) {
      LOG.warnf("possessio: device-revoked recusado (%s)", check);
      return error(Response.Status.UNAUTHORIZED, "invalid_signature");
    }
    RevocationEvents.DeviceRevoked ev;
    try {
      ev = RevocationEvents.parseDeviceRevoked(new String(body, StandardCharsets.UTF_8));
    } catch (IllegalArgumentException e) {
      return error(Response.Status.BAD_REQUEST, "invalid_request");
    }
    RealmModel realm = session.getContext().getRealm();
    // um event_id só é aplicado uma vez; a janela cobre a assinatura (300 s) com folga
    if (!session.singleUseObjects().putIfAbsent("possessio-events:" + realm.getId() + ":" + ev.eventId(), 3600)) {
      return Response.ok("{\"revoked_sessions\":0,\"duplicate\":true}", MediaType.APPLICATION_JSON_TYPE).build();
    }
    UserModel user = session.users().getUserById(realm, ev.subject());
    int n = 0;
    if (user != null) {
      List<UserSessionModel> online = session.sessions().getUserSessionsStream(realm, user).filter(us -> bound(us, ev.jkt())).toList();
      for (UserSessionModel us : online) session.sessions().removeUserSession(realm, us);
      List<UserSessionModel> offline = session.sessions().getOfflineUserSessionsStream(realm, user).filter(us -> bound(us, ev.jkt())).toList();
      for (UserSessionModel us : offline) session.sessions().removeOfflineUserSession(realm, us);
      n = online.size() + offline.size();
    }
    LOG.infof("possessio: device-revoked event_id=%s device_id=%s sessões encerradas=%d", ev.eventId(), ev.deviceId(), n);
    return Response.ok("{\"revoked_sessions\":" + n + "}", MediaType.APPLICATION_JSON_TYPE).build();
  }

  static boolean bound(UserSessionModel us, String jkt) {
    if (jkt.equals(us.getNote(BindingScopeMapper.JKT_NOTE))) return true;
    return us.getAuthenticatedClientSessions().values().stream().anyMatch(cs -> jkt.equals(cs.getNote(BindingScopeMapper.JKT_NOTE)));
  }

  private static Response error(Response.Status status, String code) {
    return Response.status(status).type(MediaType.APPLICATION_JSON_TYPE).entity("{\"error\":\"" + code + "\"}").build();
  }
}
