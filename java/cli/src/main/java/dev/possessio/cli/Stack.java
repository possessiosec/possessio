// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

/** Geradores dos arquivos do {@code init}: Compose, Envoy, configuração do gate, step-ca e app. */
final class Stack {
  private Stack() {}

  /** Identidades de cabeçalho que nunca podem vir de fora (BK-X13). */
  static final List<String> IDENTITY_HEADERS = List.of("possessio-context", "x-possessio-user", "x-possessio-device", "x-possessio-mode", "x-possessio-checks");

  /** Componentes que o lock precisa fixar em produção (BK-L42). */
  static final List<String> PRODUCTION_COMPONENTS = List.of("gate", "redis", "postgres", "keycloak", "step-ca", "envoy");

  /**
   * Imagens do laboratório quando não há {@code possessio.lock}. Tags servem só ao perfil lab; o
   * {@code doctor} aponta referência sem digest (BK-H21) e a produção exige o lock.
   */
  static final Map<String, String> LAB_IMAGES = Map.of(
      "gate", "possessio/gate:dev",
      "redis", "redis:7.4",
      "postgres", "postgres:17",
      "keycloak", "quay.io/keycloak/keycloak:26.8.4",
      "step-ca", "smallstep/step-ca:0.28.4",
      "envoy", "envoyproxy/envoy:v1.34.1",
      "sample-api", "mendhak/http-https-echo:37",
      "sample-web", "nginx:1.27-alpine");

  static Map<String, Object> map(Object... kv) {
    Map<String, Object> m = new LinkedHashMap<>();
    for (int i = 0; i < kv.length; i += 2) m.put((String) kv[i], kv[i + 1]);
    return m;
  }

  /** Opções resolvidas do {@code init}. */
  record Plan(String profile, String layout, List<Config.Route> routes, Optional<Lock> lock,
              Optional<String> kmsCa, Optional<String> kmsAssertion, Instant now, String channel,
              Map<String, Object> answers) {
    boolean lab() { return profile.equals("lab"); }

    List<String> hosts() {
      Set<String> h = new LinkedHashSet<>();
      for (Config.Route r : routes) h.add(r.host());
      return List.copyOf(h);
    }

    String image(String component) {
      if (lock.isPresent() && lock.get().find(component).isPresent()) return lock.get().require(component).reference();
      if (!lab()) throw new Lock.LockException("possessio.lock has no component " + component);
      return LAB_IMAGES.get(component);
    }
  }

  // ---------------------------------------------------------------- Compose

  static Map<String, Object> hardened(Map<String, Object> svc) {
    // S-0011: sem privilégios novos e sem capabilities.
    svc.put("security_opt", List.of("no-new-privileges:true"));
    svc.put("cap_drop", List.of("ALL"));
    return svc;
  }

  static Map<String, Object> compose(Plan p) {
    boolean lab = p.lab();
    Map<String, Object> services = new LinkedHashMap<>();
    Map<String, Object> gateEnv = map(
        "POSSESSIO_PROFILE", p.profile(),
        "POSSESSIO_CONFIG", "/etc/possessio/possessio-gate.json",
        "POSSESSIO_REDIS_URL", "redis://redis:6379",
        "POSSESSIO_POSTGRES_URL", "jdbc:postgresql://postgres:5432/possessio");
    if (lab) {
      gateEnv.put("POSSESSIO_REDIS_PASSWORD", "${REDIS_PASSWORD}");
      gateEnv.put("POSSESSIO_POSTGRES_PASSWORD", "${POSTGRES_PASSWORD}");
      gateEnv.put("POSSESSIO_ASSERTION_KEY", "file:/run/secrets/gate-assertion.key");
    } else {
      gateEnv.put("POSSESSIO_REDIS_PASSWORD_FILE", "/run/secrets/redis-password");
      gateEnv.put("POSSESSIO_POSTGRES_PASSWORD_FILE", "/run/secrets/postgres-password");
      gateEnv.put("POSSESSIO_ASSERTION_KEY", p.kmsAssertion().orElseThrow());
    }
    Map<String, Object> gate = hardened(map(
        "image", p.image("gate"),
        "read_only", true,
        "user", "65532:65532",
        "environment", gateEnv,
        "volumes", List.of("./possessio-gate.json:/etc/possessio/possessio-gate.json:ro", "./pki:/etc/possessio/pki:ro"),
        "depends_on", List.of("redis", "postgres")));
    if (lab) {
      gate.put("secrets", List.of("gate-assertion-key", "gate-server-key"));
    } else {
      gate.put("secrets", List.of("redis-password", "postgres-password", "gate-server-key"));
    }
    services.put("gate", gate);

    services.put("redis", hardened(map(
        "image", p.image("redis"),
        "command", lab ? List.of("redis-server", "--requirepass", "${REDIS_PASSWORD}")
            : List.of("sh", "-c", "exec redis-server --requirepass \"$$(cat /run/secrets/redis-password)\""),
        "secrets", lab ? List.of() : List.of("redis-password"))));
    services.put("postgres", map(
        "image", p.image("postgres"),
        "environment", lab ? map("POSTGRES_DB", "possessio", "POSTGRES_USER", "possessio", "POSTGRES_PASSWORD", "${POSTGRES_PASSWORD}")
            : map("POSTGRES_DB", "possessio", "POSTGRES_USER", "possessio", "POSTGRES_PASSWORD_FILE", "/run/secrets/postgres-password"),
        "secrets", lab ? List.of() : List.of("postgres-password"),
        "volumes", List.of("postgres-data:/var/lib/postgresql/data")));
    Map<String, Object> kc = map(
        "image", p.image("keycloak"),
        "command", lab ? List.of("start-dev", "--features=dpop", "--import-realm") : List.of("start", "--optimized"),
        "environment", lab
            ? map("KC_BOOTSTRAP_ADMIN_USERNAME", "admin", "KC_BOOTSTRAP_ADMIN_PASSWORD", "${KEYCLOAK_ADMIN_PASSWORD}")
            : map("KC_DB", "postgres", "KC_DB_URL", "jdbc:postgresql://postgres:5432/possessio", "KC_DB_PASSWORD_FILE", "/run/secrets/postgres-password"),
        // possessio-keycloak (M3) entra como provider.
        "volumes", List.of("./keycloak/providers:/opt/keycloak/providers:ro"));
    if (!lab) kc.put("secrets", List.of("postgres-password"));
    services.put("keycloak", kc);
    services.put("step-ca", map(
        "image", p.image("step-ca"),
        "volumes", List.of("./step-ca/config:/home/step/config:ro", "./pki:/home/step/certs:ro", "step-ca-db:/home/step/db"),
        "secrets", lab ? List.of("device-intermediate-1-key") : List.of()));
    services.put("envoy", hardened(map(
        "image", p.image("envoy"),
        "command", List.of("envoy", "-c", "/etc/envoy/envoy.yaml"),
        "ports", List.of("8443:8443", "8081:8081"),
        "volumes", List.of("./envoy/envoy.yaml:/etc/envoy/envoy.yaml:ro", "./pki:/etc/possessio/pki:ro"),
        "secrets", List.of("edge-server-key", "gate-caller-key"),
        "depends_on", List.of("gate"))));
    if (lab) {
      services.put("sample-api", map("image", p.image("sample-api"), "environment", map("HTTP_PORT", "8080")));
      services.put("sample-web", map("image", p.image("sample-web"), "volumes", List.of("./sample-web:/usr/share/nginx/html:ro")));
    }

    Map<String, Object> secrets = new LinkedHashMap<>();
    if (lab) {
      for (String s : List.of("gate-assertion-key", "gate-server-key", "edge-server-key", "gate-caller-key", "device-intermediate-1-key")) {
        secrets.put(s, map("file", "./secrets/" + secretFile(s)));
      }
    } else {
      // BK-L11: produção referencia segredos externos, nunca chaves geradas.
      for (String s : List.of("redis-password", "postgres-password", "gate-server-key", "edge-server-key", "gate-caller-key")) {
        secrets.put(s, map("external", true));
      }
    }
    Map<String, Object> top = new LinkedHashMap<>();
    top.put("name", "possessio-" + p.profile());
    top.put("services", services);
    top.put("secrets", secrets);
    top.put("volumes", map("postgres-data", map(), "step-ca-db", map()));
    return top;
  }

  static String secretFile(String secret) {
    switch (secret) {
      case "gate-assertion-key": return "gate-assertion.key";
      case "gate-server-key": return "gate-server.key";
      case "edge-server-key": return "edge-server.key";
      case "gate-caller-key": return "gate-caller-envoy.key";
      case "device-intermediate-1-key": return "device-intermediate-1.key";
      default: throw new IllegalArgumentException(secret);
    }
  }

  // ---------------------------------------------------------------- Envoy

  static String clusterName(String upstream) {
    return "upstream_" + upstream.replaceAll("^https?://", "").replaceAll("[^A-Za-z0-9]", "_");
  }

  /**
   * S-0057 (BK-PQ01, BK-PQ04): o salto Envoy → gate é só nosso, e o gate recusa o que não for TLS 1.3 com troca de
   * chaves híbrida (modo strict). O Envoy limita o upstream a TLS 1.2 por padrão, então os três campos são obrigatórios.
   */
  static Map<String, Object> gateTlsParams() {
    return map(
        "tls_minimum_protocol_version", "TLSv1_3",
        "tls_maximum_protocol_version", "TLSv1_3",
        "ecdh_curves", List.of("X25519MLKEM768"));
  }

  /**
   * BK-EX21: os mesmos tls_params de deploy/envoy/envoy.yaml. TLS 1.2 e 1.3; cipher_suites só vale para 1.2 (1.3 usa
   * as suítes fixas do BoringSSL); só ECDHE com AES-GCM ou CHACHA20-POLY1305; assinaturas sem SHA-1.
   */
  static Map<String, Object> edgeTlsParams() {
    return map(
        "tls_minimum_protocol_version", "TLSv1_2",
        "tls_maximum_protocol_version", "TLSv1_3",
        "cipher_suites", List.of("ECDHE-ECDSA-AES128-GCM-SHA256", "ECDHE-RSA-AES128-GCM-SHA256",
            "ECDHE-ECDSA-AES256-GCM-SHA384", "ECDHE-RSA-AES256-GCM-SHA384", "ECDHE-ECDSA-CHACHA20-POLY1305",
            "ECDHE-RSA-CHACHA20-POLY1305"),
        "ecdh_curves", List.of("X25519", "P-256"),
        "signature_algorithms", List.of("ecdsa_secp256r1_sha256", "ecdsa_secp384r1_sha384", "rsa_pss_rsae_sha256",
            "rsa_pss_rsae_sha384", "rsa_pkcs1_sha256", "rsa_pkcs1_sha384"));
  }

  static Map<String, Object> envoy(Plan p) {
    boolean hop = !p.layout().equals("l1");
    String pki = "/etc/possessio/pki/";
    Map<String, Object> validation = new LinkedHashMap<>();
    if (hop) {
      // L2/L3: quem conecta é o balanceador, autenticado pelo certificado de salto (BK-L15).
      validation.put("trusted_ca", map("filename", pki + "hop-ca.crt"));
      validation.put("match_typed_subject_alt_names", List.of(map("san_type", "DNS", "matcher", map("exact", "balancer.lab.internal"))));
    } else {
      validation.put("trusted_ca", map("filename", pki + "device-root.crt"));
      validation.put("crl", map("filename", pki + "device.crl"));
      validation.put("only_verify_leaf_cert_crl", true);
    }
    // BK-EX20: raiz -> intermediária -> folha, nada mais longo (padrão do Envoy: 100). Validação em arquivo, não SDS:
    // por isso validation_context e não combined_validation_context.
    validation.put("max_verify_depth", 2L);
    Map<String, Object> tls = map(
        "@type", "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
        // L1: certificado do aparelho é opcional no handshake; o gate exige por rota (BK-E23).
        "require_client_certificate", hop,
        "common_tls_context", map(
            "tls_params", edgeTlsParams(),
            "tls_certificates", List.of(map(
                "certificate_chain", map("filename", pki + "edge-server.crt"),
                "private_key", map("filename", "/run/secrets/edge-server-key"))),
            "validation_context", validation));

    Map<String, Object> hcm = new LinkedHashMap<>();
    hcm.put("@type", "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager");
    hcm.put("stat_prefix", "public");
    hcm.put("use_remote_address", true);
    hcm.put("xff_num_trusted_hops", hop ? (p.layout().equals("l3") ? 2L : 1L) : 0L);
    hcm.put("normalize_path", true);
    hcm.put("merge_slashes", true);
    hcm.put("path_with_escaped_slashes_action", "REJECT_REQUEST");
    // BK-EX22: cabeçalhos e streams limitados antes de qualquer filtro (padrões: 60 KiB, 100 cabeçalhos, 2^31-1
    // streams). As opções de HTTP/2 vão sempre: sem ALPN h2 ficam inertes, e o check-edge-tls.sh as exige.
    hcm.put("max_request_headers_kb", 32L);
    hcm.put("common_http_protocol_options", map("max_headers_count", 100L));
    hcm.put("http2_protocol_options", map(
        "max_concurrent_streams", 100L,
        "initial_stream_window_size", 65536L,
        "initial_connection_window_size", 1048576L));
    if (hop) {
      // O XFCC vem do balanceador autenticado por mTLS; nada mais alcança este listener.
      hcm.put("forward_client_cert_details", "FORWARD_ONLY");
    } else {
      hcm.put("forward_client_cert_details", "SANITIZE_SET");
      hcm.put("set_current_client_cert_details", map("cert", true, "uri", true));
    }
    hcm.put("route_config", routeConfig(p));
    List<Object> removals = new ArrayList<>();
    for (String h : IDENTITY_HEADERS) removals.add(map("remove", h));
    hcm.put("http_filters", List.of(
        map("name", "envoy.filters.http.header_mutation",
            "typed_config", map(
                "@type", "type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation",
                "mutations", map("request_mutations", removals))),
        map("name", "envoy.filters.http.ext_authz",
            "typed_config", map(
                "@type", "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz",
                "transport_api_version", "V3",
                // BK-L21: erro, timeout ou gate fora do ar nega.
                "failure_mode_allow", false,
                "status_on_error", map("code", "ServiceUnavailable"),
                "include_peer_certificate", true,
                "grpc_service", map("envoy_grpc", map("cluster_name", "possessio_gate"), "timeout", "0.25s"))),
        map("name", "envoy.filters.http.router",
            "typed_config", map("@type", "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"))));

    Map<String, Object> publicListener = map(
        "name", "public",
        "address", map("socket_address", map("address", "0.0.0.0", "port_value", 8443L)),
        "filter_chains", List.of(map(
            "transport_socket", map("name", "envoy.transport_sockets.tls", "typed_config", tls),
            "filters", List.of(map("name", "envoy.filters.network.http_connection_manager", "typed_config", hcm)))));

    // BK-E46: health em listener separado, sem mTLS, sem gate, sem proxy para o backend.
    Map<String, Object> health = map(
        "name", "health",
        "address", map("socket_address", map("address", "0.0.0.0", "port_value", 8081L)),
        "filter_chains", List.of(map("filters", List.of(map(
            "name", "envoy.filters.network.http_connection_manager",
            "typed_config", map(
                "@type", "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
                "stat_prefix", "health",
                "route_config", map("virtual_hosts", List.of(map(
                    "name", "health", "domains", List.of("*"),
                    "routes", List.of(map("match", map("path", "/healthz"), "direct_response", map("status", 200L)))))),
                "http_filters", List.of(map("name", "envoy.filters.http.router",
                    "typed_config", map("@type", "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router")))))))));

    List<Object> clusters = new ArrayList<>();
    clusters.add(map(
        "name", "possessio_gate",
        "type", "STRICT_DNS",
        "connect_timeout", "0.25s",
        "typed_extension_protocol_options", map("envoy.extensions.upstreams.http.v3.HttpProtocolOptions", map(
            "@type", "type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
            "explicit_http_config", map("http2_protocol_options", map()))),
        "load_assignment", endpoints("possessio_gate", "gate", 9191L),
        // BK-X20: o Envoy se autentica no gate por mTLS.
        "transport_socket", map("name", "envoy.transport_sockets.tls", "typed_config", map(
            "@type", "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
            "sni", "gate",
            "common_tls_context", map(
                "tls_params", gateTlsParams(),
                "tls_certificates", List.of(map(
                    "certificate_chain", map("filename", pki + "gate-caller-envoy.crt"),
                    "private_key", map("filename", "/run/secrets/gate-caller-key"))),
                "validation_context", map(
                    "trusted_ca", map("filename", pki + "infra-root.crt"),
                    "match_typed_subject_alt_names", List.of(map("san_type", "DNS", "matcher", map("exact", "gate")))))))));
    Set<String> seen = new LinkedHashSet<>();
    for (Config.Route r : p.routes()) {
      if (!seen.add(r.upstream())) continue;
      String hostPort = r.upstream().replaceAll("^https?://", "").replaceAll("/.*$", "");
      String host = hostPort.contains(":") ? hostPort.substring(0, hostPort.lastIndexOf(':')) : hostPort;
      long port = hostPort.contains(":") ? Long.parseLong(hostPort.substring(hostPort.lastIndexOf(':') + 1))
          : (r.upstream().startsWith("https") ? 443L : 80L);
      Map<String, Object> cluster = map("name", clusterName(r.upstream()), "type", "STRICT_DNS", "connect_timeout", "1s",
          "load_assignment", endpoints(clusterName(r.upstream()), host, port));
      if (r.upstream().startsWith("https")) {
        cluster.put("transport_socket", map("name", "envoy.transport_sockets.tls", "typed_config", map(
            "@type", "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
            "sni", host,
            "common_tls_context", map("validation_context", map(
                "trusted_ca", map("filename", "/etc/ssl/certs/ca-certificates.crt"),
                "match_typed_subject_alt_names", List.of(map("san_type", "DNS", "matcher", map("exact", host))))))));
      }
      clusters.add(cluster);
    }
    return map(
        "admin", map("address", map("socket_address", map("address", "127.0.0.1", "port_value", 9901L))),
        "static_resources", map("listeners", List.of(publicListener, health), "clusters", clusters));
  }

  private static Map<String, Object> endpoints(String name, String host, long port) {
    return map("cluster_name", name, "endpoints", List.of(map("lb_endpoints", List.of(map(
        "endpoint", map("address", map("socket_address", map("address", host, "port_value", port))))))));
  }

  private static Map<String, Object> routeConfig(Plan p) {
    Map<String, List<Object>> byHost = new LinkedHashMap<>();
    for (Config.Route r : p.routes()) {
      byHost.computeIfAbsent(r.host(), k -> new ArrayList<>())
          .add(map("match", r.path().equals("/") ? map("prefix", "/") : map("path_separated_prefix", r.path().replaceAll("/+$", "")),
              "route", map("cluster", clusterName(r.upstream()))));
    }
    List<Object> vhosts = new ArrayList<>();
    for (Map.Entry<String, List<Object>> e : byHost.entrySet()) {
      vhosts.add(map("name", e.getKey(), "domains", List.of(e.getKey(), e.getKey() + ":8443"), "routes", e.getValue()));
    }
    return map("name", "public", "virtual_hosts", vhosts);
  }

  // ---------------------------------------------------------------- gate

  static String routeId(Config.Route r) {
    String id = (r.host() + r.path()).toLowerCase(Locale.ROOT).replaceAll("[^a-z0-9]+", "-").replaceAll("(^-|-$)", "");
    return id.isEmpty() ? "root" : id;
  }

  /** {@code possessio-gate.json} no formato das interfaces do gate (M1). */
  static Map<String, Object> gateConfig(Plan p) {
    Instant setAt = p.now().truncatedTo(ChronoUnit.SECONDS);
    List<Object> routes = new ArrayList<>();
    for (Config.Route r : p.routes()) {
      Map<String, Object> m = new LinkedHashMap<>();
      m.put("id", routeId(r));
      m.put("match", r.path().equals("/") ? "/**" : r.path().replaceAll("/+$", "") + "/**");
      m.put("origin", "https://" + r.host());
      m.put("backend", r.upstream().replaceAll("^https?://", "").replaceAll("[:/].*$", ""));
      m.put("require", r.policy());
      m.put("mode", r.declaredMode().id());
      r.owner().ifPresent(o -> m.put("owner", o));
      m.put("setAt", setAt.toString());
      r.expires().ifPresent(e -> m.put("expiresAt", e.atStartOfDay(ZoneOffset.UTC).toInstant().toString()));
      m.put("changedBy", "possessio init");
      routes.add(m);
    }
    String idp = p.lab() ? "http://keycloak:8080/realms/possessio-lab" : "https://idp.example.com/realms/apps";
    return map(
        "gate", map("issuer", p.lab() ? "https://gate.lab.internal" : "https://gate.internal.example.com", "assertionLifetimeSeconds", 30L),
        "token", map("issuer", idp, "audience", "api", "jwksUri", idp + "/protocol/openid-connect/certs"),
        "dpop", map("maxAgeSeconds", 300L, "skewSeconds", 60L),
        "callers", List.of(map("id", "spiffe://lab.internal/envoy-edge", "edge", true)),
        // o Envoy de referência escreve o XFCC (SANITIZE_SET): fonte xfcc, o adaptador opcional (S-0062)
        "edge", map("certificateSource", "xfcc", "xfccBy", null, "certificateHeader", null),
        "defaultOrigin", "https://" + (p.hosts().isEmpty() ? "api.example.com" : p.hosts().get(0)),
        "routes", routes);
  }

  // ---------------------------------------------------------------- step-ca

  static String kmsType(String uri) {
    String scheme = uri.substring(0, uri.indexOf(':'));
    return scheme.equals("gcpkms") ? "cloudkms" : scheme;
  }

  static Map<String, Object> stepCa(Plan p) {
    Map<String, Object> m = new LinkedHashMap<>();
    m.put("root", "/home/step/certs/device-root.crt");
    m.put("crt", "/home/step/certs/device-intermediate-1.crt");
    if (p.lab()) {
      m.put("key", "/run/secrets/device-intermediate-1-key");
    } else {
      m.put("key", p.kmsCa().orElseThrow());
      m.put("kms", map("type", kmsType(p.kmsCa().get())));
    }
    m.put("address", ":9000");
    m.put("dnsNames", List.of("step-ca"));
    m.put("logger", map("format", "json"));
    m.put("db", map("type", "badgerv2", "dataSource", "/home/step/db"));
    // A CRL do step-ca leva IDP; a CRL publicada vem do possessio-crl (M2), não daqui.
    m.put("authority", map(
        "claims", map("defaultTLSCertDuration", "168h", "maxTLSCertDuration", "720h"),
        "provisioners", List.of(map("type", "ACME", "name", "possessio-enroll"))));
    m.put("tls", map("minVersion", 1.2));
    return m;
  }

  // ---------------------------------------------------------------- app

  static String spkiPin(byte[] certDer) {
    try {
      java.security.cert.X509Certificate x = (java.security.cert.X509Certificate) java.security.cert.CertificateFactory
          .getInstance("X.509").generateCertificate(new java.io.ByteArrayInputStream(certDer));
      return "sha256/" + Base64.getEncoder().encodeToString(MessageDigest.getInstance("SHA-256").digest(x.getPublicKey().getEncoded()));
    } catch (java.security.GeneralSecurityException e) {
      throw new IllegalStateException(e);
    }
  }

  static Map<String, Object> mobile(Plan p, LabPki pki) {
    String host = p.hosts().isEmpty() ? "api.example.com" : p.hosts().get(0);
    return map(
        "lab", true,
        "baseUrl", "https://" + host + ":8443",
        "dpop", map("required", true, "alg", "ES256"),
        // BK-C8: pelo menos dois pins por host (folha e raiz de infraestrutura).
        "pins", map(host, List.of(spkiPin(pki.edgeServer().der()), spkiPin(pki.infraRoot().der()))),
        "mtls", map("enrollment", null, "note", "device enrollment arrives with possessio-enroll (M2)"));
  }

  static String sha256Hex(byte[] b) {
    try {
      StringBuilder sb = new StringBuilder();
      for (byte x : MessageDigest.getInstance("SHA-256").digest(b)) sb.append(String.format("%02x", x));
      return sb.toString();
    } catch (NoSuchAlgorithmException e) {
      throw new IllegalStateException(e);
    }
  }

  static LocalDate today(Instant now) { return now.atZone(ZoneOffset.UTC).toLocalDate(); }
}
