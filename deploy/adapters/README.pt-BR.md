# Arquivos de adaptador do lado do gateway

[English](README.md) · **Português (Brasil)**

Arquivos que rodam dentro de um gateway e chamam o gate do Possessio. Traduzem e nunca decidem (S-0001, S-0023);
os contratos de fio, o mapeamento por gateway e os limites estão em [`spec/suite/adapters.pt-BR.md`](../../spec/suite/adapters.pt-BR.md).

| Caminho | Gateway | Teste |
|---|---|---|
| `kong/kong/plugins/possessio/` | Kong (plugin Lua que chama `POST /v1/check`; instale no `lua_package_path` e ligue com `plugins = bundled,possessio`) | `cd deploy/adapters/kong && luajit spec/handler_test.lua` |
| `sensedia/possessio-callout.js` | Sensedia e outros gateways de callout HTTP (núcleo do mapeamento, ES5) | `bun test deploy/adapters/sensedia` |
| `sensedia/sensedia-interceptor.js` | Interceptor JavaScript customizado do Sensedia (exemplo; confira os nomes de `$call`/`$http` na versão da sua plataforma) | nenhum (precisa de um tenant) |

Envoy e nginx não precisam de código no gateway: `possessio edge render --target envoy|nginx` escreve a configuração deles.
