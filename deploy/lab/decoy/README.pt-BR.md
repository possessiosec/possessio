# Laboratório das iscas

[English](README.md) · **Português (Brasil)**

Iscas ocultas que a borda insere nas páginas HTML (page-insertion.pt-BR.md §3, §10). Não precisa de contêiner:

```bash
cd go && go run ./cmd/possessio-decoylab -users 50 -out decoylab.json
```

O lab sobe um backend legado de brinquedo, uma zona de engano de brinquedo, o servidor ext_proc do `possessio-decoy` por gRPC e uma borda que o conduz como o Envoy faz (modo estático, `mode_override`, mutação de cabeçalho e de corpo, nova escolha de rota com `possessio-deceive-divert`). Roda duas vezes, em `observe` e em `enforce`, e sai com 1 se alguma verificação falhar. O que ele confere:

- usuários comuns, que seguem só links visíveis e reenviam todo campo oculto sem mudar (navegador, gerenciador de senhas e leitor de tela ao mesmo tempo), não disparam nada e nunca são desviados;
- o backend nunca vê um campo isca, e os campos ocultos verdadeiros continuam chegando;
- a página tem as quatro iscas, os bytes originais estão intactos e na ordem, nenhum script ou estilo foi acrescentado, SRI e CSP ficam intactos, o `Cache-Control` virou `private` e o `ETag` fraco; a página gzip volta recodificada com as iscas; as iscas mudam de cliente para cliente;
- uma página de 3,4 MB, uma em brotli, uma sem `</body>` e uma resposta JSON passam byte a byte;
- um atacante (todo href, todo caminho em comentário, a chave do comentário como token, campos tentadores trocados) dispara os quatro tipos; um link repassado a outra máquina é registrado como emitido para outro cliente;
- em `observe` ninguém é desviado; em `enforce` o atacante cai na zona, fica nela, e a zona sabe qual isca foi tocada.

Para rodar o serviço:

```bash
possessio-decoy keygen > decoy.keys && chmod 600 decoy.keys
possessio-decoy check -config deploy/lab/decoy/decoy.json -keys decoy.keys
possessio-decoy serve -config deploy/lab/decoy/decoy.json -keys decoy.keys -mode-file decoy-mode.json
```

O `decoy-mode.json` traz `{"mode":"observe"}`, `{"mode":"enforce"}` ou `{"mode":"off"}` e é relido a cada 10 segundos. Para girar a chave, ponha a nova na primeira linha do `decoy.keys` e mantenha a antiga embaixo até passarem `token_days`. O trecho do Envoy está em [envoy-decoy.yaml](envoy-decoy.yaml).
