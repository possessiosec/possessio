# Cookies do legado endurecidos na borda (`BK-CK`)

[English](cookie-flags.md) · **Português (Brasil)**

Decisão: [S-0065](adr/S-0065-cookie-flags.pt-BR.md). Código: `go/cookieflags/`. Testes: `go/cookieflags/cookieflags_test.go`.
Lean: `formal/PossessioFormal/Suite/CookieFlags.lean`.

## 1. Por quê

Muita aplicação web legada põe o cookie de sessão sem `Secure`, `HttpOnly` ou `SameSite`. Um script injetado na página
lê a sessão, um pedido vindo de outro site a carrega, e um trecho em HTTP puro a expõe. O RFC 6265bis define os
atributos e como os navegadores os tratam. A borda vê todo `Set-Cookie` a caminho do navegador e pode acrescentar o
que falta sem tocar na aplicação nem no cliente: o cliente continua usando o mesmo site ou app, sem instalar nada e sem
pergunta nova.

## 2. Regras

| ID | Regra |
| --- | --- |
| BK-CK01 | O bloco `cookies`: `mode` (`off`, `observe` padrão, `enforce`), `secure` (padrão true), `httpOnly` (padrão true), `sameSite` (`lax` padrão, `strict`, ou `keep` para não acrescentar), `paths` (caminho exato ou prefixo terminado em `/`; vazio cobre todos), `exempt` (nome do cookie → lista de `secure`, `httpOnly`, `sameSite`). Membro desconhecido, `sameSite` `none` e qualquer outro valor são recusados. |
| BK-CK02 | O atributo que falta entra no fim do `Set-Cookie`. Nome, valor e todo atributo que a aplicação escreveu ficam byte a byte. |
| BK-CK03 | `Secure` entra com `secure` ligado, e sempre que o cookie diz `SameSite=None` sem `Secure` (o navegador o descartaria, RFC 6265bis §5.6), mesmo com exceção de `Secure`. |
| BK-CK04 | `observe` nunca muda a resposta; aponta, por nome de cookie, o que o `enforce` acrescentaria. Valor de cookie nunca é registrado. |
| BK-CK05 | `exempt` deixa o atributo fora do cookie nomeado: `httpOnly` para o cookie que o JavaScript da página lê (token CSRF), `sameSite` para o cookie que precisa voltar num POST de outro site (retorno do pagamento ou do provedor de identidade). |
| BK-CK06 | Só os caminhos configurados são tocados, e o endurecimento vai rota por rota: observar, ler o relatório, isentar o que precisa, ligar o enforce. |
| BK-CK07 | Cookie `__Host-` sem `Secure`, `Path=/` e sem `Domain`, cookie `__Secure-` sem `Secure` e `Set-Cookie` mal formado são apontados; a borda só acrescenta `Secure` e nunca reescreve `Path` nem `Domain`. O mal formado fica como está. |
| BK-CK08 | O `SameSite` que a aplicação escolheu nunca muda, nem para um mais forte. |

## 3. Onde roda

O pacote é uma função pura sobre a lista de `Set-Cookie` da resposta. Roda no processador de cabeçalhos de resposta da
borda, o mesmo que acrescenta a CSP adaptativa (S-0054, CSP adaptativa); enquanto esse processador não
estiver na main, o pacote e os testes estão prontos e a política não está ligada ao tráfego.

## 4. Ameaças

| ID | Ameaça | Mitigação | Regras | Risco |
| --- | --- | --- | --- | --- |
| ST-920 | O endurecimento quebra o legado: um script deixa de ler o cookie CSRF, o retorno do pagamento perde a sessão | `observe` por padrão, caminho a caminho, exceções por cookie e atributo, `SameSite` escolhido nunca muda | BK-CK04, BK-CK05, BK-CK06, BK-CK08 | Baixo |
| ST-921 | O cookie de sessão é lido por script injetado, mandado de outro site ou por HTTP puro | `HttpOnly`, `SameSite=Lax` e `Secure` acrescentados na borda | BK-CK02, BK-CK03 | Baixo |
| ST-922 | A reescrita corrompe o cookie (valor mudado, atributo duplicado) e desloga o cliente | Nome, valor e atributos existentes byte a byte; só os que faltam entram; mal formado fica intocado | BK-CK02, BK-CK07 | Baixo |
| ST-923 | O relatório da observação vaza valor de sessão no log | Só nome do cookie e atributos; nunca o valor | BK-CK04 | Baixo |

## 5. Fora do escopo

- Renomear cookie para o prefixo `__Host-`: muda o nome que a aplicação lê.
- `Partitioned` (CHIPS): só faz sentido em cookie de terceiro, que aplicação protegida não põe.
- Cookie escrito por JavaScript (`document.cookie`): nunca passa pela borda como `Set-Cookie`.
