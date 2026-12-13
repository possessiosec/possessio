# Rollout sem quebrar versões existentes do app

[English](../rollout.md) · **Português (Brasil)** · [Español](../es/rollout.md) · [简体中文](../zh-Hans/rollout.md)

Versões antigas do app ficam instaladas por meses. Elas mandam tokens bearer simples e nenhum certificado de cliente. Um rollout seguro deixa essas versões funcionando enquanto as novas ficam protegidas, e depois fecha a porta em etapas que você controla.

A regra que vale em **todas** as fases: um token vinculado nunca é aceito sem a sua prova (anti-downgrade, `BK-S1`). Essa regra nunca quebra versões antigas, porque elas nunca recebem tokens vinculados.

## Fases do DPoP

| Fase | App | IdP | Servidor de recurso | Critério de saída |
|---|---|---|---|---|
| 0. Preparar | Publique a biblioteca com DPoP **desligado** (modo legado) | Sem mudança | Suba o validador em modo observação: registre o que falharia, não recuse nada | Logs do validador sem falso positivo no tráfego real |
| 1. Vincular clientes novos | Versão nova liga o DPoP | Aceita proofs DPoP; devolve tokens vinculados a quem manda proof | Valida proofs quando presentes; aplica anti-downgrade aos tokens vinculados; ainda aceita tokens bearer sem vínculo | Motivos de recusa entendidos; problemas de `htu` e de relógio corrigidos |
| 2. Exigir nas versões novas | Igual | Exige DPoP no registro de cliente novo (ou na versão do app) | Igual | Maioria dos usuários ativos em versões com DPoP |
| 3. Impor | Força a atualização das versões antigas | Para de emitir tokens sem vínculo para clientes mobile | Recusa tokens sem vínculo nas rotas protegidas | Tráfego legado abaixo do seu limite |

Use um **registro de cliente separado** (`client_id`) para as versões com DPoP, onde o IdP permitir. Assim a fase 2 vira mudança de configuração em vez de código.

Ligue o nonce obrigatório só depois que a fase 1 estiver estável. Ele acrescenta uma ida e volta por origem nova e por janela de nonce.

## Acrescentando mTLS

O mTLS vem depois que o DPoP estiver imposto, por cima dele.

| Fase | App | Infraestrutura | Critério de saída |
|---|---|---|---|
| 4. Matricular | Versão nova faz a matrícula em segundo plano depois do login e guarda o certificado, mas continua chamando o hostname antigo | CA de dispositivos e matrícula no ar; hostname mTLS disponível | Taxa de sucesso da matrícula por modelo de aparelho e versão do sistema |
| 5. Usar mTLS | Clientes matriculados chamam o hostname mTLS; os não matriculados ficam no antigo | Gateway confere o certificado apresentado contra o cadastro de aparelhos; opcionalmente o IdP também grava `cnf.x5t#S256` | Falhas de handshake e sucesso da renovação entendidos |
| 6. Impor | Clientes que não conseguem se matricular seguem a sua política (por exemplo, funções restritas) | Rotas sensíveis só no hostname mTLS | Política para aparelhos sem chave em hardware decidida |

Mantenha os hostnames separados durante toda a transição, para que versões antigas nunca recebam um pedido de certificado de cliente.

## Feature flags

Os dois clientes deixam cada camada opcional em tempo de execução: `dpop: nil` / `mtls: nil` em Swift, sem `.dpop()` / `.mtls()` em Kotlin. Controle isso por configuração remota, para desligar uma camada numa versão do app, do sistema ou num modelo de aparelho sem publicar versão nova. Ao desligar o DPoP de um cliente, garanta também que ele receba tokens sem vínculo, ou o anti-downgrade vai recusá-lo.

## O que monitorar

- Recusas por `DPoPValidationException.Reason` e `TokenBindingException.Reason`, por versão do app.
- Proporção de repetições por `use_dpop_nonce` e por correção de relógio.
- Distribuição de `KeyProtection` (chave em hardware ou em software).
- `KeyLostException` e erros de Keychain (restaurações, reinstalações).
- Falhas de matrícula, renovação e handshake, por modelo de aparelho.
- Latência da assinatura do proof em aparelhos Android de entrada com StrongBox.
