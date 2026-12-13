# KMS virtual (chaves em software) e migração para KMS ou HSM de nuvem

[English](software-kms.md) · **Português (Brasil)**

Decisão: [S-0045](adr/S-0045-software-kms.pt-BR.md). Código: `go/keys` (`softkms.go`, `risk.go`, `gcpkms.go`, `azurekv.go`, `ocikms.go`, `migrate.go`), `go/cmd/possessio-keys`, `go/console/keys.go`, `deploy/container/lib/software-risk.sh`, `deploy/container/software-kms-risk.txt`. Regras `BK-KM01..KM35`, ameaças ST-470 a ST-482.

Três chaves assinam pela suíte: a da asserção do gate, a da CA de aparelhos (step-ca ou a PKI em Go) e a do plano de controle, que assina os pacotes do sync. Em produção elas ficam num KMS ou HSM (BK-H40). O KMS virtual deixa uma implantação pequena, um teste ou uma homologação rodar com as chaves em software no servidor da proteção, depois que alguém lê o risco e concorda, e dá um caminho de saída para KMS ou HSM de nuvem sem parada.

## 1. KMS virtual

| Regra | Texto |
| --- | --- |
| BK-KM01 | `softkms:` guarda uma chave P-256 num arquivo cifrado com AES-256-GCM, sob uma chave derivada por PBKDF2-SHA-256 (600 000 iterações, sal de 16 bytes) de uma senha lida de arquivo montado (20 caracteres ou mais). O uso da chave (`gate-assertion`, `pki-ca`, `sync`), o kid e a data de criação são os dados adicionais da AEAD. O arquivo é gravado de forma atômica (temporário no mesmo diretório, fsync, link para o nome final, fsync do diretório), com modo 0600, nunca é sobrescrito e é recusado se grupo ou outros puderem ler; o diretório das chaves precisa ter modo 0700. O envelope e o aceite são lidos com `jsonstrict` (membro duplicado ou desconhecido recusado). |
| BK-KM02 | O assinante em software assina no processo e nunca expõe a privada (sem `Private()`); `keys.IsSoftware` informa. Arquivo de uso diferente do `purpose=` pedido é recusado. |
| BK-KM03 | O texto do risco (`keys.RiskTitle`, `keys.RiskText`) diz, em palavras simples, quem pode copiar a chave, que a cópia não deixa rastro e que chave que viveu em software é rotacionada, nunca importada. O instalador mostra `deploy/container/software-kms-risk.txt`, igual byte a byte ao texto da biblioteca (teste). O aceite guarda o SHA-256 do texto: quando o texto muda, o aceite deixa de valer. |
| BK-KM04 | Fora do laboratório, `softkms:` só abre com `risk=` apontando para um aceite (`possessio-software-key-risk/1`: quem, quando em UTC, por `installer`, `console` ou `cli`, backend `softkms` ou `vault-local`, usos) que cubra o uso da chave e o texto atual. Aceite gravável por grupo ou outros é recusado; campo desconhecido também. |
| BK-KM05 | O gate registra um aviso com o kid a cada partida enquanto a chave da asserção estiver em software fora do laboratório. |
| BK-KM06 | O instalador oferece, para a chave do gate, KMS ou HSM de nuvem (recomendado, referência a uma chave já criada), o Vault local (KMS virtual, marcado NÃO RECOMENDADO EM PRODUÇÃO) ou o Vault da empresa. O Vault local mostra o risco inteiro num alerta grande e só segue depois que a pessoa digita `DE ACORDO` e diz quem está aceitando; sem terminal, exige `POSSESSIO_ACCEPT_SOFTWARE_KEY=DE_ACORDO` e `POSSESSIO_RISK_BY`. O aceite vai para `/etc/possessio/risk/software-risk.json` e para o registro da instalação, e fica fora do arquivo de respostas reaproveitável: outra máquina precisa de outro aceite. O resumo mostra a chave em amarelo. |
| BK-KM07 | `possessio-keys retire` tira um uso do aceite (apagando o arquivo quando não sobra nenhum) e sobrescreve com zeros, depois apaga, o arquivo da chave daquele uso. Em SSD e sistemas de arquivos com cópia na escrita sobrescrever não garante apagar: por isso a chave é rotacionada, nunca reaproveitada. |

## 2. Destinos

| Regra | Texto |
| --- | --- |
| BK-KM10 | `go/keys` assina pelo Google Cloud KMS e Cloud HSM (`gcpkms:`), Azure Key Vault e Managed HSM (`azurekv:`), OCI Vault (`ocikms:`, assinatura de requisição da OCI com a chave de API) e AWS KMS (`awskms:`, já existente). Só biblioteca padrão, só HTTPS, versão da chave fixa na referência; toda assinatura remota é conferida com a pública lida na partida antes de ser usada. |
| BK-KM11 | Chave que o provedor diz importada é recusada (`importJob` do Cloud KMS, origem da versão na OCI diferente de `INTERNAL`); chave do Azure marcada como exportável é recusada; com `require-hsm=1`, chave fora de HSM é recusada. Cada assinante diz onde a chave está (`hsm`, `software`, `kms-fips`). |
| BK-KM12 | Credenciais de nuvem só de arquivo montado (`token-file=`, `credentials-file=`, `api-key-file=`, este recusado se grupo ou outros puderem ler) ou do endereço fixo de metadados do provedor; nunca de variável de ambiente nem da linha de comando. |

## 3. Migração

| Regra | Texto |
| --- | --- |
| BK-KM20 | `keys.MigrationPlan` (mostrado pela console e pelo `possessio-keys plan`) monta, por provedor (AWS, Google Cloud, OCI, Azure), nível (`kms`, `hsm`) e chave, os passos: criar chave nova e não exportável no destino, dar só assinar e ler a pública, conferir, rotacionar, aposentar a chave em software. Nenhum plano importa material. As lacunas são ditas: o AWS KMS guarda chave assimétrica só nos próprios HSMs, não num armazenamento personalizado do CloudHSM, então o CloudHSM só aparece para a chave da CA pelo PKCS#11 do step-ca; o step-ca não tem conector para a OCI. |
| BK-KM21 | `possessio-keys migrate check` abre a chave atual e a nova, manda a nova assinar e recusa (saída 3) destino com a mesma pública da origem (importação), destino em software deste processo ou, com `--want-hsm`, destino fora de HSM. Toda conferência vai para o registro. |
| BK-KM22 | Rotação sem parada: na chave da asserção, os verificadores confiam na pública nova e na atual antes de o gate trocar, e a antiga sai depois de dois minutos (asserção vive no máximo 30 s); na chave da CA, uma intermediária nova assinada pela raiz passa a ser confiável junto da atual, a emissão vai para ela e a antiga sai depois que o último certificado dela vence; na chave do sync, a raiz delega para a chave nova enquanto a delegação antiga ainda vale, e uma raiz que estava em software é trocada nas `roots` do piso local com as duas presentes durante a convivência. |
| BK-KM23 | `possessio-keys csr` monta o pedido da intermediária nova assinado pela chave de destino, sem a chave sair do provedor. |

## 4. Console

| Regra | Texto |
| --- | --- |
| BK-KM30 | A tela "Chaves de assinatura" lê, só leitura, o aceite (`-keys-risk`) e, opcionalmente, o cabeçalho dos arquivos `.softkms` (`-keys-dir`); a console monta só `/etc/possessio/risk`, nunca os arquivos das chaves. |
| BK-KM31 | Enquanto houver chave em software, `/api/session` leva `software_keys` e todas as telas mostram um banner vermelho fixo, com link para a tela das chaves; com o aceite ausente ou desatualizado, o banner diz isso. |
| BK-KM32 | Escolher o KMS virtual na console mostra o texto inteiro do risco, exige admin, a marca "Estou de acordo com o risco" e o hash do texto que a página mostrou; a console grava operador, usos, backend e hash do texto na trilha assinada e devolve os comandos para um admin rodar como root no servidor. A console não grava nada no servidor (decisão de 2026-12-01). |
| BK-KM33 | Aceite gravado no servidor (instalador ou `possessio-keys`) entra na trilha assinada da console uma vez, com quem, quando e onde foi aceito. |
| BK-KM34 | O wizard de migração tem uma aba por provedor, monta o plano com os nomes do operador (só letras, números e `._:/@=+-`) e oferece o plano como arquivo que começa com `exit 0`, para que rodar por engano não faça nada. |
| BK-KM35 | A tela das chaves e o plano dizem que chave que viveu em software é rotacionada, nunca importada. |

## 5. Ameaças

| ID | Ameaça | Mitigação | Regras |
| --- | --- | --- | --- |
| ST-470 | Root no servidor da proteção, ou leitura da memória do processo, copia uma chave em software sem deixar rastro e assina asserções, certificados de aparelho ou pacotes de qualquer lugar | Risco aceito, só depois de lido e com concordância; banner em todas as telas da console; aviso do gate a cada partida; plano para ir a KMS ou HSM e rotacionar | BK-KM03, BK-KM04, BK-KM05, BK-KM31 |
| ST-471 | Backup, snapshot da VM ou disco descartado guarda o arquivo da chave e a senha juntos | Senha em arquivo separado; o texto do risco cita backup e snapshot; rotação depois da migração | BK-KM01, BK-KM03, BK-KM22 |
| ST-472 | Um arquivo de chave é usado para outro uso (a chave do sync assina asserção) | Uso nos dados da AEAD e no aceite; `purpose=` conferido | BK-KM01, BK-KM02 |
| ST-473 | Arquivo de chave roubado é aberto adivinhando senha fraca fora de linha | PBKDF2-SHA-256 com 600 000 iterações; mínimo de 20 caracteres; senha gerada com 36 bytes aleatórios | BK-KM01 |
| ST-474 | Chaves em software rodam sem ninguém ter aceitado, com aceite de um texto antigo, ou com o nome de outra pessoa | Gate recusa sem aceite que cubra o uso e o texto atual; aceite não gravável por outros; concordância digitada e nome no instalador; passkey de admin na console; trilha assinada | BK-KM03, BK-KM04, BK-KM06, BK-KM32, BK-KM33 |
| ST-475 | O operador "migra" importando a chave em software no HSM e acredita estar seguro | Nenhum plano importa; a conferência recusa a mesma pública; chaves importadas recusadas pelos assinantes | BK-KM11, BK-KM20, BK-KM21 |
| ST-476 | O destino guarda a chave em software do provedor ou exportável enquanto o operador acredita que está em HSM | `require-hsm=1`; chave do Azure exportável recusada; proteção informada pela conferência | BK-KM11, BK-KM21 |
| ST-477 | Credenciais de nuvem vazam por variável de ambiente ou linha de comando | Só arquivo e endereço fixo de metadados | BK-KM12 |
| ST-478 | A rotação tranca clientes: verificadores recusam a chave nova, ou aparelhos com o certificado antigo são recusados | Convivência em todo plano: as duas chaves ou intermediárias confiáveis até a antiga não ter uso válido | BK-KM22 |
| ST-479 | Uma console comprometida aceita o risco sozinha ou esconde o banner | A console não grava nada no servidor; o gate exige o aceite do servidor; o banner lê o arquivo do servidor; passkey de admin para o aceite na console | BK-KM30, BK-KM31, BK-KM32 |
| ST-480 | Um parâmetro do plano injeta comando de shell no arquivo gerado | Parâmetros limitados a letras, números e `._:/@=+-`; o resto vira marcador; o arquivo começa com `exit 0` | BK-KM34 |
| ST-481 | Um endpoint do KMS adulterado ou mal roteado devolve assinatura de outra chave ou versão | Versão fixa; assinatura conferida com a pública lida na partida; só HTTPS | BK-KM10 |
| ST-482 | A chave em software fica no disco depois da migração | `retire` sobrescreve e apaga o arquivo e tira o uso do aceite; rotação em vez de reaproveitar, porque apagar em SSD não é garantido | BK-KM07 |

## 6. Lacunas conhecidas

- Assinar pacotes do sync com referência de KMS (`sync sign --key-ref`) ainda não existe em Go; até lá a chave do sync fica no KMS virtual ou é assinada fora.
- O instalador oferece o Vault local como KMS virtual para a chave do gate; o arquivo de chave cifrado (`softkms`) e as chaves da CA e do sync são preparados pela console ou pelo `possessio-keys` depois da instalação.
- A CA interna de mTLS que o instalador gera (`/etc/possessio/ca`) é chave em arquivo e ainda não entra nesta tela.
- O texto do risco existe só em português (a versão aceita); a interface em inglês diz isso.
- Os assinantes de nuvem foram testados contra imitações locais de cada API, não contra os serviços reais.
