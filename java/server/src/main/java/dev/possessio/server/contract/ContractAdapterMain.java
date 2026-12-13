// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only
package dev.possessio.server.contract;

import dev.possessio.server.Json;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;

/**
 * Adaptador de linha de comando do contrato (protocolo em spec/contract/README.md): lê um caso
 * JSON por linha no stdin e responde uma linha {@code {"id":...,"outcomes":[...]}} no stdout,
 * usando a Possessio. Serve de referência para o runner neutro {@code tools/contract/run.ts}.
 */
public final class ContractAdapterMain {
  private ContractAdapterMain() {}

  public static void main(String[] args) throws Exception {
    PrintStream out = new PrintStream(System.out, true, StandardCharsets.UTF_8);
    BufferedReader in = new BufferedReader(new InputStreamReader(System.in, StandardCharsets.UTF_8));
    Adapter adapter = new PossessioAdapter();
    for (String line; (line = in.readLine()) != null; ) {
      if (line.isBlank()) continue;
      Map<String, Object> c = Json.parseObject(line);
      out.println(toJson((String) c.get("id"), ContractSuite.execute(c, adapter)));
    }
  }

  static String toJson(String id, List<Outcome> outcomes) {
    StringBuilder sb = new StringBuilder("{\"id\":").append(str(id)).append(",\"outcomes\":[");
    for (int i = 0; i < outcomes.size(); i++) {
      Outcome o = outcomes.get(i);
      if (i > 0) sb.append(',');
      sb.append("{\"ok\":").append(o.ok()).append(",\"value\":").append(str(o.value())).append(",\"reason\":").append(str(o.reason())).append('}');
    }
    return sb.append("]}").toString();
  }

  private static String str(String s) {
    if (s == null) return "null";
    StringBuilder sb = new StringBuilder("\"");
    for (char ch : s.toCharArray()) {
      if (ch == '"' || ch == '\\') sb.append('\\').append(ch);
      else if (ch < 0x20) sb.append(String.format("\\u%04x", (int) ch));
      else sb.append(ch);
    }
    return sb.append('"').toString();
  }
}
