// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.cli;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.cert.CRLException;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509CRL;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

/**
 * {@code possessio edge render --target envoy|nginx|kong|f5xc}: configuração do terminador TLS da borda a partir do
 * {@code possessio.yaml}. mTLS com a CA de aparelhos e a CRL do possessio-crl (sem IDP), certificado opcional ou
 * obrigatório por rota, remoção dos cabeçalhos de identidade vindos do cliente, XFCC confiável escrito só pela
 * borda e a ligação ao adaptador do gate, sempre falhando fechado (BK-E11, BK-E32, BK-E49, BK-X13).
 *
 * <p>O que a borda faz aqui só restringe: ela não decide permissão. A decisão é do gate; a borda apenas exige o
 * certificado no handshake onde a rota o exige e entrega ao gate a identidade que ela mesma verificou.
 */
final class Edge {
  static final Set<String> WITH_VALUE = Set.of("config", "dir", "target", "out", "ext-authz", "layout");
  static final Set<String> SWITCHES = Set.of("stdout");
  static final List<String> TARGETS = List.of("envoy", "nginx", "kong", "f5xc");

  /** Rota com caracteres que cabem num prefixo de location/rota sem escape. */
  private static final Pattern SAFE_PATH = Pattern.compile("/[A-Za-z0-9/_.~-]*");
  private static final Pattern SAFE_HOST = Pattern.compile("[A-Za-z0-9.-]+");
  private static final Pattern SAFE_HEADER = Pattern.compile("[a-z0-9-]+");

  private final Cli.Io io;

  Edge(Cli.Io io) { this.io = io; }

  /** Parâmetros resolvidos da borda (seção {@code edge} do possessio.yaml, com padrões de produção). */
  record Plan(List<Config.Route> routes, int listen, String serverCert, String serverKey, String deviceCa, String crl,
              String certificateHeader, String gateHost, int gateGrpcPort, int gateHttpPort, String gateSni,
              String hopCert, String hopKey, String internalCa, String extAuthz, String layout, String balancerSan,
              String hopCa, Map<String, Object> f5xc) {

    List<String> hosts() {
      Set<String> h = new LinkedHashSet<>();
      for (Config.Route r : routes) h.add(r.host().toLowerCase(Locale.ROOT));
      return List.copyOf(h);
    }

    List<Config.Route> routes(String host) {
      List<Config.Route> out = new ArrayList<>();
      for (Config.Route r : routes) if (r.host().equalsIgnoreCase(host)) out.add(r);
      // prefixo mais longo primeiro (nginx avalia regex na ordem)
      out.sort(Comparator.comparingInt((Config.Route r) -> r.path().length()).reversed());
      return out;
    }

    /** Todas as rotas do host exigem certificado: o handshake pode exigir. */
    boolean certRequired(String host) {
      List<Config.Route> rs = routes(host);
      return !rs.isEmpty() && rs.stream().allMatch(Edge::mtls);
    }

    boolean hop() { return !layout.equals("l1"); }
  }

  static boolean mtls(Config.Route r) { return r.policy().equals("dpop+device+mtls"); }

  int run(List<String> argv) throws IOException {
    if (argv.isEmpty() || !argv.get(0).equals("render")) {
      throw new Args.UsageException("usage: possessio edge render --target envoy|nginx|kong|f5xc [--config possessio.yaml] [--out dir | --stdout]");
    }
    Args a = new Args(argv.subList(1, argv.size()), WITH_VALUE, SWITCHES);
    String target = a.get("target").orElseThrow(() -> new Args.UsageException("--target is required (" + String.join(", ", TARGETS) + ")"));
    if (!TARGETS.contains(target)) throw new Args.UsageException("unknown target " + target + " (" + String.join(", ", TARGETS) + ")");
    Path dir = a.get("dir").map(io.cwd()::resolve).orElse(io.cwd());
    Path file = dir.resolve(a.get("config").orElse("possessio.yaml"));
    if (!Files.exists(file)) throw new Args.UsageException(file + " not found; run possessio init first");
    Config config = Config.load(file, Stack.today(io.clock().instant()));
    checkCrl(config, file.getParent());
    Plan p = plan(config, a.get("ext-authz").orElse("grpc"), a.get("layout").orElse(config.layout()));
    Map<String, String> files = render(target, p);
    if (a.has("stdout")) {
      for (Map.Entry<String, String> e : files.entrySet()) {
        if (files.size() > 1) io.out().println("# ---- " + e.getKey());
        io.out().print(e.getValue());
      }
      return 0;
    }
    Path out = dir.resolve(a.get("out").orElse("edge/" + target));
    for (Map.Entry<String, String> e : files.entrySet()) {
      Path t = out.resolve(e.getKey());
      Files.createDirectories(t.getParent());
      Files.writeString(t, e.getValue(), StandardCharsets.UTF_8);
      io.out().println("wrote " + dir.relativize(t));
    }
    return 0;
  }

  /** A CRL publicada não pode ter Issuing Distribution Point: bordas com BoringSSL recusam todo certificado (BK-L20). */
  static void checkCrl(Config config, Path base) throws IOException {
    Optional<String> crl = Config.str(config.section("pki"), "crl");
    if (crl.isEmpty()) return;
    Path p = base.resolve(crl.get());
    if (!Files.exists(p)) return; // o doctor aponta a ausência; a borda pode ler a CRL de outro lugar
    try {
      CertificateFactory cf = CertificateFactory.getInstance("X.509");
      try (var in = Files.newInputStream(p)) {
        for (var c : cf.generateCRLs(in)) {
          if (((X509CRL) c).getExtensionValue("2.5.29.28") != null) {
            throw new Config.ConfigException(crl.get() + " has an Issuing Distribution Point extension; publish the CRL from "
                + "possessio-crl (without IDP), the edge would reject every device certificate");
          }
        }
      }
    } catch (CertificateException | CRLException e) {
      throw new Config.ConfigException(crl.get() + " is not a readable CRL: " + e.getMessage());
    }
  }

  static Plan plan(Config config, String extAuthz, String layout) {
    if (!extAuthz.equals("grpc") && !extAuthz.equals("http")) throw new Args.UsageException("--ext-authz must be grpc or http");
    if (!List.of("l1", "l2", "l3").contains(layout)) throw new Args.UsageException("--layout must be l1, l2 or l3");
    if (config.routes().isEmpty()) throw new Config.ConfigException("possessio.yaml has no routes to protect");
    for (Config.Route r : config.routes()) {
      if (!SAFE_HOST.matcher(r.host()).matches()) throw new Config.ConfigException("route host " + r.host() + " has characters the edge config cannot carry");
      if (!SAFE_PATH.matcher(r.path()).matches()) throw new Config.ConfigException("route path " + r.path() + " has characters the edge config cannot carry");
      if (r.upstream().isEmpty() || !r.upstream().matches("https?://[A-Za-z0-9.-]+(:[0-9]+)?/?")) {
        throw new Config.ConfigException("route " + r.host() + r.path() + ": upstream must be http(s)://host[:port]");
      }
    }
    Map<String, Object> e = config.section("edge");
    Map<String, Object> g = Config.section(e, "gate");
    String certHeader = Config.str(e, "certificateHeader").orElse("x-client-cert").toLowerCase(Locale.ROOT);
    if (!SAFE_HEADER.matcher(certHeader).matches() || certHeader.startsWith("possessio-") || certHeader.startsWith("x-possessio-")
        || certHeader.equals("x-forwarded-client-cert")) {
      // os de identidade o adaptador descarta sempre; o cabeçalho de certificado precisa de outro nome
      throw new Config.ConfigException("edge.certificateHeader " + certHeader + " is reserved; use a name like x-client-cert");
    }
    String pki = "/etc/possessio/pki/";
    String gateHost = Config.str(g, "host").orElse("gate.internal.example.com");
    return new Plan(config.routes(), integer(e, "listen", 8443),
        Config.str(e, "serverCert").orElse(pki + "edge-server.crt"),
        Config.str(e, "serverKey").orElse("/run/secrets/edge-server-key"),
        Config.str(e, "deviceCa").orElse(pki + "device-ca-bundle.crt"),
        Config.str(e, "crl").orElse(pki + "device.crl"),
        certHeader, gateHost, integer(g, "grpcPort", 9191), integer(g, "httpPort", 9001),
        Config.str(g, "sni").orElse(gateHost),
        Config.str(g, "hopCert").orElse(pki + "edge-hop.crt"),
        Config.str(g, "hopKey").orElse("/run/secrets/edge-hop-key"),
        Config.str(g, "ca").orElse(pki + "infra-root.crt"),
        extAuthz, layout,
        Config.str(e, "balancerSan").orElse("balancer.internal.example.com"),
        Config.str(e, "hopCa").orElse(pki + "hop-ca.crt"),
        Config.section(e, "f5xc"));
  }

  private static int integer(Map<String, Object> m, String key, int dflt) {
    Optional<String> v = Config.str(m, key);
    if (v.isEmpty()) return dflt;
    try {
      return Integer.parseInt(v.get());
    } catch (NumberFormatException ex) {
      throw new Config.ConfigException(key + " must be a number");
    }
  }

  static Map<String, String> render(String target, Plan p) {
    switch (target) {
      case "envoy": return Map.of("envoy.yaml", header("#") + Yaml.emit(envoy(p)));
      case "nginx": return Map.of("possessio.conf", nginx(p));
      case "kong": return kong(p);
      case "f5xc": return f5xc(p);
      default: throw new Args.UsageException("unknown target " + target);
    }
  }

  static String header(String comment) {
    return comment + " Generated by possessio edge render " + Cli.VERSION + ". Regenerate instead of editing by hand.\n";
  }

  // ---------------------------------------------------------------- Envoy (referência, BK-E49)

  static Map<String, Object> tlsContext(Plan p, String host) {
    Map<String, Object> validation = new LinkedHashMap<>();
    boolean require;
    if (p.hop()) {
      // L2/L3: o balanceador terminou o mTLS do aparelho; aqui só ele conecta, autenticado (BK-E41).
      validation.put("trusted_ca", Stack.map("filename", p.hopCa()));
      validation.put("match_typed_subject_alt_names", List.of(Stack.map("san_type", "DNS", "matcher", Stack.map("exact", p.balancerSan()))));
      require = true;
    } else {
      validation.put("trusted_ca", Stack.map("filename", p.deviceCa()));
      validation.put("crl", Stack.map("filename", p.crl()));
      validation.put("only_verify_leaf_cert_crl", true);
      require = p.certRequired(host);
    }
    return Stack.map(
        "@type", "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
        // certificado obrigatório no handshake só quando toda rota do host o exige; nas outras o gate exige por rota
        "require_client_certificate", require,
        "common_tls_context", Stack.map(
            "tls_params", Stack.map("tls_minimum_protocol_version", "TLSv1_2"),
            "alpn_protocols", List.of("h2", "http/1.1"),
            "tls_certificates", List.of(Stack.map(
                "certificate_chain", Stack.map("filename", p.serverCert()),
                "private_key", Stack.map("filename", p.serverKey()))),
            "validation_context", validation));
  }

  static Map<String, Object> envoy(Plan p) {
    List<Object> chains = new ArrayList<>();
    for (String host : p.hosts()) {
      Map<String, Object> hcm = new LinkedHashMap<>();
      hcm.put("@type", "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager");
      hcm.put("stat_prefix", "public_" + host.replace('.', '_').replace('-', '_'));
      hcm.put("use_remote_address", true);
      hcm.put("xff_num_trusted_hops", p.layout().equals("l3") ? 2L : p.hop() ? 1L : 0L);
      hcm.put("normalize_path", true);
      hcm.put("merge_slashes", false); // o gate recusa // (ST-08): não esconda do gate
      hcm.put("path_with_escaped_slashes_action", "KEEP_UNCHANGED");
      if (p.hop()) {
        hcm.put("forward_client_cert_details", "FORWARD_ONLY"); // XFCC do balanceador autenticado por mTLS
      } else {
        hcm.put("forward_client_cert_details", "SANITIZE_SET"); // XFCC do cliente descartado, o da borda escrito
        hcm.put("set_current_client_cert_details", Stack.map("cert", true, "uri", true));
      }
      List<Object> routes = new ArrayList<>();
      boolean anyMtls = false;
      for (Config.Route r : p.routes(host)) {
        Map<String, Object> route = new LinkedHashMap<>();
        route.put("match", r.path().equals("/") ? Stack.map("prefix", "/") : Stack.map("path_separated_prefix", r.path().replaceAll("/+$", "")));
        route.put("route", Stack.map("cluster", Stack.clusterName(r.upstream()), "timeout", "30s"));
        if (mtls(r) && !p.certRequired(host) && !p.hop()) {
          // rota que exige certificado num host misto: sem certificado verificado, 403 antes do gate
          anyMtls = true;
          route.put("typed_per_filter_config", Stack.map("envoy.filters.http.rbac", Stack.map(
              "@type", "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBACPerRoute",
              "rbac", Stack.map("rules", Stack.map("action", "ALLOW", "policies", Stack.map("client-certificate", Stack.map(
                  "permissions", List.of(Stack.map("any", true)),
                  "principals", List.of(Stack.map("authenticated", Stack.map())))))))));
        }
        routes.add(route);
      }
      hcm.put("route_config", Stack.map("name", host, "virtual_hosts", List.of(Stack.map(
          "name", host, "domains", List.of(host, host + ":" + p.listen()), "routes", routes))));
      List<Object> removals = new ArrayList<>();
      for (String h : Stack.IDENTITY_HEADERS) removals.add(Stack.map("remove", h));
      // S-0062: esta borda escreve o certificado no XFCC (fonte xfcc do gate); Client-Cert e Client-Cert-Chain da
      // RFC 9440 só podem ter vindo do cliente e saem antes do gate, mesmo que o gate também os descarte
      removals.add(Stack.map("remove", "client-cert"));
      removals.add(Stack.map("remove", "client-cert-chain"));
      List<Object> filters = new ArrayList<>();
      // BK-X13: identidade de fora sai antes do gate (o adaptador também descarta Possessio-* e X-Possessio-*)
      filters.add(Stack.map("name", "envoy.filters.http.header_mutation", "typed_config", Stack.map(
          "@type", "type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation",
          "mutations", Stack.map("request_mutations", removals))));
      if (anyMtls) {
        filters.add(Stack.map("name", "envoy.filters.http.rbac", "typed_config", Stack.map(
            "@type", "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC")));
      }
      filters.add(extAuthz(p));
      filters.add(Stack.map("name", "envoy.filters.http.router",
          "typed_config", Stack.map("@type", "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router")));
      hcm.put("http_filters", filters);
      chains.add(Stack.map(
          "filter_chain_match", Stack.map("server_names", List.of(host)),
          "transport_socket", Stack.map("name", "envoy.transport_sockets.tls", "typed_config", tlsContext(p, host)),
          "filters", List.of(Stack.map("name", "envoy.filters.network.http_connection_manager", "typed_config", hcm))));
    }
    Map<String, Object> publicListener = Stack.map(
        "name", "public",
        "address", Stack.map("socket_address", Stack.map("address", "0.0.0.0", "port_value", (long) p.listen())),
        "listener_filters", List.of(Stack.map("name", "envoy.filters.listener.tls_inspector", "typed_config",
            Stack.map("@type", "type.googleapis.com/envoy.extensions.filters.listener.tls_inspector.v3.TlsInspector"))),
        "filter_chains", chains);

    // BK-E46: saúde num listener próprio, sem mTLS, sem gate e sem proxy para o backend
    Map<String, Object> health = Stack.map(
        "name", "health",
        "address", Stack.map("socket_address", Stack.map("address", "0.0.0.0", "port_value", 8081L)),
        "filter_chains", List.of(Stack.map("filters", List.of(Stack.map(
            "name", "envoy.filters.network.http_connection_manager",
            "typed_config", Stack.map(
                "@type", "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
                "stat_prefix", "health",
                "route_config", Stack.map("virtual_hosts", List.of(Stack.map(
                    "name", "health", "domains", List.of("*"),
                    "routes", List.of(
                        Stack.map("match", Stack.map("path", "/healthz"), "direct_response", Stack.map("status", 200L)),
                        Stack.map("match", Stack.map("prefix", "/"), "direct_response", Stack.map("status", 404L)))))),
                "http_filters", List.of(Stack.map("name", "envoy.filters.http.router",
                    "typed_config", Stack.map("@type", "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router")))))))));

    List<Object> clusters = new ArrayList<>();
    Map<String, Object> gate = new LinkedHashMap<>();
    gate.put("name", "possessio_gate");
    gate.put("type", "STRICT_DNS");
    gate.put("connect_timeout", "0.25s");
    if (p.extAuthz().equals("grpc")) {
      gate.put("typed_extension_protocol_options", Stack.map("envoy.extensions.upstreams.http.v3.HttpProtocolOptions", Stack.map(
          "@type", "type.googleapis.com/envoy.extensions.upstreams.http.v3.HttpProtocolOptions",
          "explicit_http_config", Stack.map("http2_protocol_options", Stack.map()))));
    }
    long port = p.extAuthz().equals("grpc") ? p.gateGrpcPort() : p.gateHttpPort();
    gate.put("load_assignment", endpoints("possessio_gate", p.gateHost(), port));
    // BK-X20: a borda se autentica no gate com o certificado de salto (SAN URI = id em callers[])
    gate.put("transport_socket", Stack.map("name", "envoy.transport_sockets.tls", "typed_config", Stack.map(
        "@type", "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
        "sni", p.gateSni(),
        "common_tls_context", Stack.map(
            "tls_params", Stack.gateTlsParams(),
            "tls_certificates", List.of(Stack.map(
                "certificate_chain", Stack.map("filename", p.hopCert()),
                "private_key", Stack.map("filename", p.hopKey()))),
            "validation_context", Stack.map(
                "trusted_ca", Stack.map("filename", p.internalCa()),
                "match_typed_subject_alt_names", List.of(Stack.map("san_type", "DNS", "matcher", Stack.map("exact", p.gateSni()))))))));
    clusters.add(gate);
    Set<String> seen = new LinkedHashSet<>();
    for (Config.Route r : p.routes()) {
      if (!seen.add(r.upstream())) continue;
      String hostPort = r.upstream().replaceAll("^https?://", "").replaceAll("/.*$", "");
      String host = hostPort.contains(":") ? hostPort.substring(0, hostPort.lastIndexOf(':')) : hostPort;
      long up = hostPort.contains(":") ? Long.parseLong(hostPort.substring(hostPort.lastIndexOf(':') + 1)) : (r.upstream().startsWith("https") ? 443L : 80L);
      Map<String, Object> cluster = Stack.map("name", Stack.clusterName(r.upstream()), "type", "STRICT_DNS", "connect_timeout", "1s",
          "load_assignment", endpoints(Stack.clusterName(r.upstream()), host, up));
      if (r.upstream().startsWith("https")) {
        cluster.put("transport_socket", Stack.map("name", "envoy.transport_sockets.tls", "typed_config", Stack.map(
            "@type", "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.UpstreamTlsContext",
            "sni", host,
            "common_tls_context", Stack.map("validation_context", Stack.map(
                "trusted_ca", Stack.map("filename", p.internalCa()),
                "match_typed_subject_alt_names", List.of(Stack.map("san_type", "DNS", "matcher", Stack.map("exact", host))))))));
      }
      clusters.add(cluster);
    }
    return Stack.map(
        "admin", Stack.map("address", Stack.map("socket_address", Stack.map("address", "127.0.0.1", "port_value", 9901L))),
        "static_resources", Stack.map("listeners", List.of(publicListener, health), "clusters", clusters));
  }

  static Map<String, Object> extAuthz(Plan p) {
    Map<String, Object> c = new LinkedHashMap<>();
    c.put("@type", "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz");
    c.put("transport_api_version", "V3");
    c.put("failure_mode_allow", false); // BK-E32, BK-L21: gate fora do ar, erro ou tempo esgotado = recusa
    c.put("status_on_error", Stack.map("code", "ServiceUnavailable"));
    c.put("include_peer_certificate", false); // o certificado vai no XFCC que a borda acabou de escrever
    if (p.extAuthz().equals("grpc")) {
      c.put("grpc_service", Stack.map("envoy_grpc", Stack.map("cluster_name", "possessio_gate"), "timeout", "0.25s"));
    } else {
      // todos os cabeçalhos do cliente vão ao gate (Authorization, DPoP, Cookie, XFCC que a borda escreveu)
      c.put("allowed_headers", Stack.map("patterns", List.of(Stack.map("safe_regex", Stack.map("regex", ".*")))));
      c.put("http_service", Stack.map(
          "server_uri", Stack.map("uri", "https://" + p.gateHost() + ":" + p.gateHttpPort(), "cluster", "possessio_gate", "timeout", "0.25s"),
          "path_prefix", "/v1/authz",
          "authorization_response", Stack.map(
              "allowed_upstream_headers", Stack.map("patterns", List.of(Stack.map("exact", "possessio-context"), Stack.map("prefix", "x-possessio-"))),
              "allowed_client_headers", Stack.map("patterns", List.of(Stack.map("exact", "www-authenticate"), Stack.map("exact", "retry-after"),
                  Stack.map("exact", "dpop-nonce"), Stack.map("prefix", "secure-session-"), Stack.map("exact", "content-type"))))));
    }
    return Stack.map("name", "envoy.filters.http.ext_authz", "typed_config", c);
  }

  private static Map<String, Object> endpoints(String name, String host, long port) {
    return Stack.map("cluster_name", name, "endpoints", List.of(Stack.map("lb_endpoints", List.of(Stack.map(
        "endpoint", Stack.map("address", Stack.map("socket_address", Stack.map("address", host, "port_value", port))))))));
  }

  // ---------------------------------------------------------------- nginx (auth_request, BK-E30)

  /** Cabeçalhos de resposta do gate que o nginx devolve ao cliente numa recusa (o nginx não copia cabeçalhos dinâmicos). */
  static final List<String> NGINX_DENY_HEADERS = List.of("www-authenticate", "retry-after", "dpop-nonce", "secure-session-challenge");

  /** Status que o gate e as extensões usam numa recusa (go/gate/README.md §1). */
  static final List<Integer> DENY_STATUSES = List.of(400, 401, 403, 404, 405, 413, 415, 503);

  static String var(String header) { return "$possessio_" + header.replace('-', '_'); }

  static String nginx(Plan p) {
    if (p.hop()) throw new Config.ConfigException("nginx target renders layout l1 only; behind a balancer use --target envoy --layout l2");
    StringBuilder s = new StringBuilder(header("#"));
    s.append("# Include inside http {}. nginx >= 1.25.1. The gate's edge.certificateSource must be \"header\" and edge.certificateHeader \"").append(p.certificateHeader()).append("\"\n");
    s.append("# and this nginx must be declared as an edge caller (callers[].edge) with its hop certificate.\n\n");
    s.append("# Certificate identity only from a certificate this nginx verified (BK-E11).\n");
    s.append("map $ssl_client_verify $possessio_client_cert {\n    SUCCESS $ssl_client_escaped_cert;\n    default \"\";\n}\n\n");
    s.append("upstream possessio_gate {\n    server ").append(p.gateHost()).append(':').append(p.gateHttpPort()).append(";\n    keepalive 16;\n}\n");
    Set<String> ups = new LinkedHashSet<>();
    for (Config.Route r : p.routes()) {
      if (!ups.add(r.upstream())) continue;
      s.append("\nupstream ").append(Stack.clusterName(r.upstream())).append(" {\n    server ")
          .append(r.upstream().replaceAll("^https?://", "").replaceAll("/$", "")).append(";\n    keepalive 16;\n}\n");
    }
    for (String host : p.hosts()) {
      boolean required = p.certRequired(host);
      s.append("\nserver {\n");
      s.append("    listen ").append(p.listen()).append(" ssl;\n    http2 on;\n    server_name ").append(host).append(";\n\n");
      s.append("    ssl_protocols TLSv1.2 TLSv1.3;\n");
      s.append("    ssl_certificate ").append(p.serverCert()).append(";\n    ssl_certificate_key ").append(p.serverKey()).append(";\n");
      s.append("    # device CA (root and intermediates) and the CRL published by possessio-crl, without IDP\n");
      s.append("    ssl_client_certificate ").append(p.deviceCa()).append(";\n    ssl_crl ").append(p.crl()).append(";\n");
      s.append("    ssl_verify_client ").append(required ? "on" : "optional").append(";\n    ssl_verify_depth 3;\n");
      s.append("    merge_slashes off; # the gate refuses // (ST-08)\n\n");
      // subpedido ao adaptador
      s.append("    location = /_possessio_auth {\n        internal;\n");
      s.append("        proxy_pass https://possessio_gate/v1/auth-request;\n");
      s.append("        proxy_pass_request_body off;\n        proxy_set_header Content-Length \"\";\n");
      s.append("        proxy_set_header X-Original-URI $request_uri;\n        proxy_set_header X-Original-Method $request_method;\n");
      s.append("        proxy_set_header X-Original-Host $host;\n");
      s.append("        # XFCC never goes to the gate from nginx; the certificate goes in the configured header, from the TLS above\n");
      s.append("        proxy_set_header X-Forwarded-Client-Cert \"\";\n");
      s.append("        proxy_set_header ").append(title(p.certificateHeader())).append(" $possessio_client_cert;\n");
      s.append("        proxy_http_version 1.1;\n        proxy_set_header Connection \"\";\n");
      s.append("        proxy_ssl_certificate ").append(p.hopCert()).append(";\n        proxy_ssl_certificate_key ").append(p.hopKey()).append(";\n");
      s.append("        proxy_ssl_trusted_certificate ").append(p.internalCa()).append(";\n        proxy_ssl_verify on;\n");
      s.append("        # S-0057 (BK-PQ04): the gate refuses anything but TLS 1.3 with hybrid key exchange (needs OpenSSL >= 3.5)\n");
      s.append("        proxy_ssl_protocols TLSv1.3;\n        proxy_ssl_conf_command Groups X25519MLKEM768;\n");
      s.append("        proxy_ssl_name ").append(p.gateSni()).append(";\n        proxy_ssl_server_name on;\n");
      s.append("        proxy_connect_timeout 250ms;\n        proxy_send_timeout 250ms;\n        proxy_read_timeout 250ms;\n    }\n\n");
      // recusa: o status real vem em possessio-status, o corpo em possessio-body
      s.append("    location @possessio_denied {\n        default_type application/json;\n");
      for (String h : NGINX_DENY_HEADERS) s.append("        add_header ").append(title(h)).append(' ').append(var(h)).append(" always;\n");
      for (int st : DENY_STATUSES) {
        s.append("        if ($possessio_status = ").append(st).append(") { return ").append(st).append(" $possessio_body; }\n");
      }
      s.append("        # a status the gate never sends: refuse as unavailable\n");
      s.append("        return 503 '{\"error\":\"temporarily_unavailable\",\"reason\":\"unavailable.GATE\"}';\n    }\n\n");
      s.append("    # auth_request turns any adapter error or timeout into 500: refuse with 503, never allow (BK-E32)\n");
      s.append("    location @possessio_unavailable {\n        default_type application/json;\n        add_header Retry-After 5 always;\n");
      s.append("        return 503 '{\"error\":\"temporarily_unavailable\",\"reason\":\"unavailable.GATE\"}';\n    }\n");
      for (Config.Route r : p.routes(host)) {
        String path = r.path().replaceAll("/+$", "");
        s.append("\n    # ").append(r.policy()).append(", mode ").append(r.mode().id()).append(" (the mode is applied by the gate)\n");
        s.append("    location ").append(path.isEmpty() ? "/" : "~ ^" + path.replace(".", "\\.") + "(?:/|$)").append(" {\n");
        if (mtls(r) && !required) {
          s.append("        if ($ssl_client_verify != SUCCESS) { return 403 '{\"error\":\"forbidden\"}'; }\n");
        }
        s.append("        auth_request /_possessio_auth;\n");
        s.append("        auth_request_set $possessio_status $upstream_http_possessio_status;\n");
        s.append("        auth_request_set $possessio_body $upstream_http_possessio_body;\n");
        s.append("        auth_request_set $possessio_context $upstream_http_possessio_context;\n");
        for (String h : NGINX_DENY_HEADERS) {
          s.append("        auth_request_set ").append(var(h)).append(" $upstream_http_").append(h.replace('-', '_')).append(";\n");
        }
        s.append("        error_page 401 403 = @possessio_denied;\n        error_page 500 = @possessio_unavailable;\n\n");
        s.append("        # identity from outside never reaches the backend (BK-X13); the gate's assertion is written over it\n");
        s.append("        proxy_set_header Possessio-Context $possessio_context;\n");
        for (String h : Stack.IDENTITY_HEADERS) if (!h.equals("possessio-context")) s.append("        proxy_set_header ").append(title(h)).append(" \"\";\n");
        s.append("        proxy_set_header X-Forwarded-Client-Cert \"\";\n");
        s.append("        proxy_set_header ").append(title(p.certificateHeader())).append(" \"\";\n");
        s.append("        proxy_set_header Host $host;\n        proxy_set_header X-Forwarded-For $remote_addr;\n");
        s.append("        proxy_http_version 1.1;\n        proxy_set_header Connection \"\";\n");
        s.append("        proxy_pass ").append(r.upstream().startsWith("https") ? "https://" : "http://").append(Stack.clusterName(r.upstream())).append(";\n");
        if (r.upstream().startsWith("https")) {
          s.append("        proxy_ssl_trusted_certificate ").append(p.internalCa()).append(";\n        proxy_ssl_verify on;\n");
          s.append("        proxy_ssl_name ").append(r.upstream().replaceAll("^https://", "").replaceAll("[:/].*$", "")).append(";\n");
        }
        s.append("    }\n");
      }
      if (p.routes(host).stream().noneMatch(r -> r.path().equals("/"))) {
        s.append("\n    location / {\n        return 404;\n    }\n");
      }
      s.append("}\n");
    }
    return s.toString();
  }

  /** Nome de cabeçalho com a caixa usual (só estética; HTTP não diferencia). */
  static String title(String lower) {
    StringBuilder b = new StringBuilder();
    for (String part : lower.split("-")) {
      if (b.length() > 0) b.append('-');
      b.append(part.isEmpty() ? "" : Character.toUpperCase(part.charAt(0)) + part.substring(1));
    }
    return b.toString();
  }

  // ---------------------------------------------------------------- Kong (plugin Lua, S-0023)

  static Map<String, String> kong(Plan p) {
    if (p.hop()) throw new Config.ConfigException("kong target renders layout l1 only");
    Map<String, String> out = new LinkedHashMap<>();
    StringBuilder conf = new StringBuilder(header("#"));
    conf.append("# Append to kong.conf. Kong OSS has no client certificate plugin: these directives make Kong's nginx ask for\n");
    conf.append("# and verify the device certificate; the possessio plugin forwards only a verified one (S-0023).\n");
    conf.append("proxy_listen = 0.0.0.0:").append(p.listen()).append(" ssl http2\n");
    conf.append("ssl_cert = ").append(p.serverCert()).append('\n');
    conf.append("ssl_cert_key = ").append(p.serverKey()).append('\n');
    conf.append("ssl_protocols = TLSv1.2 TLSv1.3\n");
    conf.append("nginx_proxy_ssl_verify_client = optional\n");
    conf.append("nginx_proxy_ssl_client_certificate = ").append(p.deviceCa()).append('\n');
    conf.append("nginx_proxy_ssl_crl = ").append(p.crl()).append('\n');
    conf.append("nginx_proxy_ssl_verify_depth = 3\n");
    conf.append("plugins = bundled,possessio\n");
    conf.append("lua_package_path = /opt/possessio/kong/?.lua;;\n");
    conf.append("# S-0057 (BK-PQ04): hybrid key exchange first when the plugin calls the gate (OpenSSL >= 3.5). The gate in strict\n");
    conf.append("# mode refuses classical key exchange; if this Kong has no ML-KEM, run the gate with POSSESSIO_GATE_TLS_PQ=prefer.\n");
    conf.append("nginx_http_lua_ssl_conf_command = Groups X25519MLKEM768:X25519:P-256\n");
    conf.append("# no Server/Via headers to the client\n");
    conf.append("headers = off\n");
    out.put("kong.conf", conf.toString());

    List<Object> services = new ArrayList<>();
    Map<String, List<Object>> routesByUpstream = new LinkedHashMap<>();
    List<String> mixed = new ArrayList<>();
    for (Config.Route r : p.routes()) {
      if (mtls(r)) mixed.add(r.host() + r.path());
      routesByUpstream.computeIfAbsent(r.upstream(), k -> new ArrayList<>()).add(Stack.map(
          "name", Stack.routeId(r), "hosts", List.of(r.host()), "paths", List.of(r.path()), "protocols", List.of("https"),
          "strip_path", false, "preserve_host", true));
    }
    for (Map.Entry<String, List<Object>> e : routesByUpstream.entrySet()) {
      services.add(Stack.map("name", Stack.clusterName(e.getKey()), "url", e.getKey().replaceAll("/$", ""), "routes", e.getValue()));
    }
    Map<String, Object> plugin = Stack.map("name", "possessio", "config", Stack.map(
        "adapter_url", "https://" + p.gateHost() + ":" + p.gateHttpPort() + "/v1/check",
        "timeout_ms", 250L,
        "client_cert_path", p.hopCert(),
        "client_key_path", p.hopKey(),
        "ssl_verify", true,
        "forward_client_cert", true,
        "send_body", false));
    StringBuilder yml = new StringBuilder(header("#"));
    yml.append("# decK declarative configuration. The possessio plugin is global: every route asks the gate.\n");
    if (!mixed.isEmpty()) {
      yml.append("# Routes that require a device certificate (").append(String.join(", ", mixed))
          .append("): Kong cannot require it per route at the handshake; the gate refuses them without one (dpop+device+mtls).\n");
    }
    yml.append(Yaml.emit(Stack.map("_format_version", "3.0", "services", services, "plugins", List.of(plugin))));
    out.put("kong.yml", yml.toString());
    return out;
  }

  // ---------------------------------------------------------------- F5 Distributed Cloud

  static Map<String, String> f5xc(Plan p) {
    String ns = Config.str(p.f5xc(), "namespace").orElse("possessio");
    String origin = Config.str(p.f5xc(), "originHost").orElse("edge-proxy.internal.example.com");
    int originPort = integer(p.f5xc(), "originPort", 8443);
    String caName = Config.str(p.f5xc(), "trustedCaName").orElse("possessio-device-ca");
    String certName = Config.str(p.f5xc(), "certificateName").orElse("possessio-edge-server");
    String hopName = Config.str(p.f5xc(), "originClientCertificateName").orElse("possessio-xc-hop");
    boolean required = p.hosts().stream().allMatch(p::certRequired);
    List<String> remove = new ArrayList<>(Stack.IDENTITY_HEADERS);
    Map<String, Object> lb = Stack.map(
        "metadata", Stack.map("name", "possessio-edge", "namespace", ns),
        "spec", Stack.map(
            "domains", new ArrayList<Object>(p.hosts()),
            "https", Stack.map(
                "port", 443L,
                "http_redirect", true,
                "add_hsts", true,
                "tls_cert_params", Stack.map(
                    "tls_config", Stack.map("default_security", Stack.map()),
                    "certificates", List.of(Stack.map("namespace", ns, "name", certName)),
                    "use_mtls", Stack.map(
                        "trusted_ca", Stack.map("namespace", ns, "name", caName),
                        "client_certificate_optional", !required,
                        "xfcc_options", Stack.map("xfcc_header_elements", List.of("XFCC_CERT", "XFCC_URI"))))),
            "default_route_pools", List.of(Stack.map("pool", Stack.map("namespace", ns, "name", "possessio-edge-proxy"), "weight", 1L, "priority", 1L)),
            "request_headers_to_remove", new ArrayList<Object>(remove)));
    Map<String, Object> pool = Stack.map(
        "metadata", Stack.map("name", "possessio-edge-proxy", "namespace", ns),
        "spec", Stack.map(
            "origin_servers", List.of(Stack.map("private_name", Stack.map("dns_name", origin))),
            "port", (long) originPort,
            "use_tls", Stack.map(
                "tls_config", Stack.map("default_security", Stack.map()),
                "sni", origin,
                "use_mtls", Stack.map("tls_certificates", List.of(Stack.map("namespace", ns, "name", hopName)))),
            "endpoint_selection", "LOCAL_PREFERRED",
            "loadbalancer_algorithm", "LB_OVERRIDE"));
    Map<String, String> out = new LinkedHashMap<>();
    out.put("http_loadbalancer.json", JsonOut.write(lb) + "\n");
    out.put("origin_pool.json", JsonOut.write(pool) + "\n");
    // o proxy atrás do XC: Envoy de referência no layout L2 (XFCC só do XC autenticado por mTLS, BK-E41)
    Plan behind = new Plan(p.routes(), originPort, p.serverCert(), p.serverKey(), p.deviceCa(), p.crl(), p.certificateHeader(),
        p.gateHost(), p.gateGrpcPort(), p.gateHttpPort(), p.gateSni(), p.hopCert(), p.hopKey(), p.internalCa(), p.extAuthz(), "l2",
        Config.str(p.f5xc(), "originClientSan").orElse("xc-hop.internal.example.com"), p.hopCa(), p.f5xc());
    out.put("envoy-behind-xc.yaml", header("#") + Yaml.emit(envoy(behind)));
    out.put("MANUAL-STEPS.md", f5xcManual(p, ns, caName, certName, hopName, required));
    return out;
  }

  static String f5xcManual(Plan p, String ns, String caName, String certName, String hopName, boolean required) {
    return "<!-- " + header("").strip() + " -->\n"
        + "# F5 Distributed Cloud: what this render does not do\n\n"
        + "The JSON objects follow the public `views.http_loadbalancer` and `views.origin_pool` schemas; check the field names\n"
        + "against the API version of your tenant before `POST /api/config/namespaces/" + ns + "/http_loadbalancers`.\n\n"
        + "1. Upload the device CA bundle as the trusted CA object `" + caName + "` and the edge server certificate as `" + certName + "`.\n"
        + "2. Revocation: load the CRL published by `possessio-crl` (without Issuing Distribution Point) into the trusted CA object if\n"
        + "   your tenant supports CRLs on mTLS. If it does not, revocation happens only at the gate (device registry, cache <= 60 s);\n"
        + "   record that as a deviation in `ARCHITECTURE.md`.\n"
        + "3. Create the client certificate object `" + hopName + "` that XC presents to the origin, issued by `" + p.hopCa() + "`, and\n"
        + "   put its SAN in `edge.f5xc.originClientSan` so `envoy-behind-xc.yaml` accepts only XC (BK-E41).\n"
        + "4. XC has no external authorization call to the gate: the decision happens at the Envoy behind it (`envoy-behind-xc.yaml`,\n"
        + "   `FORWARD_ONLY`), which trusts XFCC only over that hop mTLS. Do not point the origin pool at the backend directly.\n"
        + "5. Check that XC replaces a client-sent `x-forwarded-client-cert` when mTLS XFCC is on. If your tenant appends instead,\n"
        + "   the gate refuses with `cert.XFCC_MULTIPLE` (fails closed). XFCC is an optional adapter: set `edge.certificateSource` to\n"
        + "   `xfcc` in the gate configuration (the default is the RFC 9440 `Client-Cert`), and `edge.xfccBy` if XC writes `By`.\n"
        + "6. Client certificate " + (required ? "required on every host." : "optional at the handshake: routes with `dpop+device+mtls` are refused by the gate without one.") + "\n"
        + "7. Health checks of the origin pool use the Envoy health listener (port 8081), outside mTLS (BK-E46).\n";
  }
}
