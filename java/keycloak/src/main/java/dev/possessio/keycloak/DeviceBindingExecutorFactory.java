// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.keycloak;

import java.io.InputStream;
import java.net.URI;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.time.Clock;
import java.util.List;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;
import org.jboss.logging.Logger;
import org.keycloak.Config;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.KeycloakSessionFactory;
import org.keycloak.provider.ProviderConfigProperty;
import org.keycloak.provider.ProviderConfigurationBuilder;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProvider;
import org.keycloak.services.clientpolicy.executor.ClientPolicyExecutorProviderFactory;

/**
 * Configuração do servidor (o gate é o mesmo para todo o realm):
 * {@code --spi-client-policy-executor--possessio-device-binding--gate-url=https://gate.internal.example.com},
 * e autenticação por {@code --...--gate-keys=kid:base64url[,kid:base64url]} (corpo assinado, BK-I43) e/ou
 * {@code --...--gate-keystore=/path.p12}, {@code gate-keystore-password}, {@code gate-truststore},
 * {@code gate-truststore-password} (mTLS). Sem gate configurado, todo token desses clients é recusado.
 */
public final class DeviceBindingExecutorFactory implements ClientPolicyExecutorProviderFactory {
  public static final String ID = "possessio-device-binding";
  private static final Logger LOG = Logger.getLogger(DeviceBindingExecutorFactory.class);

  private BindingClient gate = (s, j, c, x) -> { throw new BindingClient.UnavailableException("gate not configured"); };

  @Override
  public ClientPolicyExecutorProvider<?> create(KeycloakSession session) { return new DeviceBindingExecutor(session, gate); }

  @Override
  public void init(Config.Scope config) {
    String url = config.get("gate-url");
    if (url == null || url.isBlank()) {
      LOG.warn("possessio: possessio-device-binding sem gate-url; tokens dos clients com esta política serão recusados");
      return;
    }
    try {
      HttpBindingClient.Builder b = HttpBindingClient.builder().baseUri(URI.create(url));
      String keys = config.get("gate-keys");
      if (keys != null && !keys.isBlank()) b.signature(WebhookSignature.fromConfig(keys, Clock.systemUTC()));
      SSLContext tls = sslContext(config, "gate-");
      if (tls != null) b.sslContext(tls);
      gate = b.build();
    } catch (Exception e) {
      LOG.errorf("possessio: configuração do gate inválida (%s); tokens serão recusados", e.getMessage());
    }
  }

  static SSLContext sslContext(Config.Scope config, String prefix) throws Exception {
    String ks = config.get(prefix + "keystore");
    String ts = config.get(prefix + "truststore");
    if (ks == null && ts == null) return null;
    KeyManagerFactory kmf = null;
    if (ks != null) {
      char[] pw = config.get(prefix + "keystore-password", "").toCharArray();
      KeyStore k = load(ks, pw);
      kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
      kmf.init(k, pw);
    }
    TrustManagerFactory tmf = null;
    if (ts != null) {
      KeyStore t = load(ts, config.get(prefix + "truststore-password", "").toCharArray());
      tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
      tmf.init(t);
    }
    SSLContext c = SSLContext.getInstance("TLS");
    c.init(kmf == null ? null : kmf.getKeyManagers(), tmf == null ? null : tmf.getTrustManagers(), null);
    return c;
  }

  private static KeyStore load(String path, char[] pw) throws Exception {
    KeyStore k = KeyStore.getInstance(path.endsWith(".jks") ? "JKS" : "PKCS12");
    try (InputStream in = Files.newInputStream(Path.of(path))) {
      k.load(in, pw);
    }
    return k;
  }

  @Override
  public void postInit(KeycloakSessionFactory factory) {}

  @Override
  public void close() {}

  @Override
  public String getId() { return ID; }

  @Override
  public String getHelpText() {
    return "Possessio: asks the gate whether the DPoP key belongs to an active device of the user; unknown keys get the enrollment scope only, revoked keys are refused.";
  }

  @Override
  public List<ProviderConfigProperty> getConfigProperties() {
    return ProviderConfigurationBuilder.create()
        .property().name("allow-enrollment").type(ProviderConfigProperty.BOOLEAN_TYPE).label("Allow enrollment")
        .helpText("Unregistered keys get an enrollment-only token instead of a refusal.").defaultValue(true).add()
        .build();
  }
}
