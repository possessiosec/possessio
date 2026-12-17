<%@ page import="java.util.*,java.net.*,java.nio.charset.StandardCharsets" contentType="application/json" %><%--
Copyright 2026 Under Protection
SPDX-License-Identifier: AGPL-3.0-only
Diz por quais leituras deste runtime o token do laboratório aparece no pedido recebido.
--%><%!
static final String NEEDLE = System.getenv("NEEDLE");
interface F { String f(String s) throws Exception; }
static final Map<String, F> TRIES = new LinkedHashMap<>();
static {
  TRIES.put("url", s -> URLDecoder.decode(s, StandardCharsets.UTF_8));
  TRIES.put("b64", s -> new String(Base64.getDecoder().decode(s), StandardCharsets.UTF_8));
  TRIES.put("b64url", s -> new String(Base64.getUrlDecoder().decode(s), StandardCharsets.UTF_8));
  TRIES.put("b64mime", s -> new String(Base64.getMimeDecoder().decode(s), StandardCharsets.UTF_8));
}
%><%
List<String[]> vals = new ArrayList<>();
Set<String> hit = new TreeSet<>();
for (Map.Entry<String, String[]> e : request.getParameterMap().entrySet()) {
  vals.add(new String[]{"param", e.getKey()});
  for (String v : e.getValue()) vals.add(new String[]{"param", v});
}
if (request.getCookies() != null) for (Cookie c : request.getCookies()) vals.add(new String[]{"cookie", c.getValue()});
for (String n : Collections.list(request.getHeaderNames())) if (!n.equalsIgnoreCase("cookie"))
  for (String v : Collections.list(request.getHeaders(n))) vals.add(new String[]{"header", v});
Object uri = request.getAttribute("jakarta.servlet.error.request_uri");
vals.add(new String[]{"path", uri == null ? request.getRequestURI() : uri.toString()});
try { vals.add(new String[]{"raw", new String(request.getInputStream().readAllBytes(), StandardCharsets.UTF_8)}); } catch (Exception x) { }
for (int depth = 0; depth < 3; depth++) {
  List<String[]> next = new ArrayList<>();
  for (String[] hv : vals) {
    if (hv[1].contains(NEEDLE)) { hit.add(hv[0]); continue; }
    if (hv[1].length() < 24) continue;
    for (Map.Entry<String, F> t : TRIES.entrySet()) try {
      String d = t.getValue().f(hv[1]);
      if (!d.equals(hv[1])) next.add(new String[]{hv[0] + ">" + t.getKey(), d});
    } catch (Exception x) { }
  }
  vals = next;
}
StringBuilder b = new StringBuilder("[");
for (String h : hit) b.append(b.length() > 1 ? "," : "").append('"').append(h).append('"');
out.print(b.append("]"));
%>
