# A leitura do gate contra decodificadores reais

[English](README.md) · **Português (Brasil)**

O gate recusa um token vinculado achado fora do `Authorization` (`token.OUTSIDE_AUTHORIZATION`). Isso só vale se o gate lê o pedido como o backend lê. Este laboratório confere.

Cada caso é um pedido sorteado que leva um token vinculado num de dez lugares (valor da query, nome na query, caminho, cookie, cookie em pedaços, cabeçalho, formulário, JSON, multipart, texto), embrulhado por zero a três codificações sorteadas, às vezes com bytes trocados, comprimido ou em UTF-16. Os mesmos bytes vão para quatro backends reais e para o gate real numa rota em `monitor`:

| Backend | O que lê |
|---|---|
| PHP 8.4 | `$_GET`, `$_POST`, `$_COOKIE`, cabeçalhos, caminho, corpo cru, `json_decode` |
| Node 24, Express 5 | `qs`, `body-parser`, `cookie-parser`, `multer`, cabeçalhos, caminho, corpo cru |
| Python 3.13, Flask 3 | `request.args`, `form`, `files`, `cookies`, JSON, cabeçalhos, caminho, corpo cru |
| Java 21, Tomcat 11 | `getParameterMap`, cookies, cabeçalhos, caminho, corpo cru |

Depois, cada backend aplica os próprios decodificadores de percent-encoding, base64 e JSON a cada valor lido, até mais duas vezes. **Falha** é o pedido em que ao menos um backend termina com o token na mão e o gate repassou. Qualquer falha reprova a rodada.

```sh
deploy/lab/decoders/run.sh 20000 20261217   # casos, semente
```

O token é novo a cada rodada, então a semente repete o embrulho e o lugar, não os bytes exatos.

**O que não cobre.** Codificações inventadas pela aplicação (hexadecimal, cifra, compressão dentro de um valor), valores que a aplicação junta de lugares diferentes, corpos maiores que o que a borda manda ao gate e outros runtimes. O backend que responde com erro conta como quem não leu o token.
