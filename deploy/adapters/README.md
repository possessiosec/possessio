# Gateway-side adapter files

**English** · [Português (Brasil)](README.pt-BR.md)

Files that run inside a gateway and call the Possessio gate. They translate and never decide (S-0001, S-0023);
the wire contracts, the mapping per gateway and the limits are in [`spec/suite/adapters.md`](../../spec/suite/adapters.md).

| Path | Gateway | Test |
|---|---|---|
| `kong/kong/plugins/possessio/` | Kong (Lua plugin calling `POST /v1/check`; install on `lua_package_path`, enable with `plugins = bundled,possessio`) | `cd deploy/adapters/kong && luajit spec/handler_test.lua` |
| `sensedia/possessio-callout.js` | Sensedia and other HTTP-callout gateways (mapping core, ES5) | `bun test deploy/adapters/sensedia` |
| `sensedia/sensedia-interceptor.js` | Sensedia custom JavaScript interceptor (example; check the `$call`/`$http` names against your platform version) | none (needs a tenant) |

Envoy and nginx need no code on the gateway: `possessio edge render --target envoy|nginx` writes their configuration.
