# Laboratório de atestação: App Attest de um iPhone físico

[English](README.md)

O App Attest não existe no simulador. Este laboratório pede uma atestação a um iPhone físico pelo SDK
(`PossessioBridge.AppAttestAttestor`) e confere o objeto com o verificador de produção (`go/attest`) contra a raiz
fixada da Apple.

## O que roda

1. `possessio-attestlab challenge` emite 32 bytes aleatórios.
2. O app em `ios/` (um arquivo) cria uma chave P-256, calcula o thumbprint do JWK, calcula
   `SHA-256("possessio-attest-v1.<desafio>.<jkt>.-")` como o servidor faz e chama o atestador do SDK, que chama
   `DCAppAttestService.generateKey` e `attestKey`. Ele grava o objeto, o id da chave, o desafio e o thumbprint em
   `Documents/attest.json`.
3. O Mac copia o arquivo e `possessio-attestlab verify` roda `AppAttestVerifier.Verify`: cadeia até a raiz fixada,
   nonce, id da chave, hash do id do app, contador, ambiente. Depois repete a verificação com outro desafio e com
   outro bundle id; as duas têm de ser recusadas.

O `run.sh` faz os três passos. Precisa de um time pago do Apple Developer Program (time pessoal não assina o
entitlement do App Attest), Xcode, xcodegen e o telefone plugado, desbloqueado e em Modo Desenvolvedor.

## Execuções guardadas

Duas atestações de 2026-12-09, iPhone 17 Pro, iOS 27.2.1. Só os resumos da verificação (`*.verify.json`) estão em
`results/`: o objeto de atestação traz o App ID (Team ID da Apple e bundle) no recibo e no certificado da Apple,
então o `run.sh` grava o `*.attest.json` só na máquina e o `.gitignore` o deixa fora do repositório.

| Arquivo | Entitlement | Verificador estrito (só produção) | Com `-allow-development` |
|---|---|---|---|
| `20261209-iphone-prod` | `production` | aceita, ambiente `production` | não precisa |
| `20261209-iphone-dev` | `development` | recusada, motivo `environment` | aceita, ambiente `development` |

Nas duas: outro desafio é recusado (`nonce`), outro thumbprint de chave DPoP é recusado (`nonce`), outro bundle id
é recusado (`rpId`), e o mesmo objeto seis meses depois é recusado (`chain`), porque o certificado que a Apple
emite para a chave atestada dura pouco. Para repetir a conferência com o seu time pago: rode o `run.sh` com
`ATTESTLAB_TEAM` e `ATTESTLAB_DEVICE` e depois `possessio-attestlab verify -team "$ATTESTLAB_TEAM" -bundle <bundle>
-in results/<execução>.attest.json` na gravação local. Nenhum teste da lane `go` refaz uma gravação.

A raiz fixada (`AppleAppAttestationSHA256` em `go/attest/roots.go`) foi comparada de novo em 2026-12-09 com o
certificado servido em `https://www.apple.com/certificateauthority/Apple_App_Attestation_Root_CA.pem`: mesmo
SHA-256, `1cb9823b…6242c932`.

## O que isto não mostra

- Um telefone, uma versão do iOS, um time. Mostra que o verificador aceita o que um aparelho real produz e recusa
  as quatro variações acima; não é um estudo de aparelhos.
- O objeto chegou ao verificador como arquivo. O serviço de matrícula (`possessio-enroll`) usa o mesmo
  verificador, mas este laboratório não passa pela interface HTTP dele.
- A chave DPoP aqui é uma chave de software criada para a execução. Ligar a chave atestada a uma chave DPoP do
  Secure Enclave é trabalho do SDK e este app não exercita isso.
- Nenhuma asserção (`generateAssertion`) é pedida, então a conferência do contador roda só sobre o zero da
  atestação.
- A Key Attestation do Android não tem execução guardada de aparelho físico.
