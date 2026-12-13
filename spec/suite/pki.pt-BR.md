# Enrollment, registry e PKI de dispositivos

[English](pki.md) · **Português (Brasil)**

> Rascunho 0.2.0 · 2026-11-28 · `possessio-pki` implementado em `go/pki` (§6); matrícula e registro implementados em `go/enroll`, ver [enroll.pt-BR.md](enroll.pt-BR.md). Decisões: [S-0005](adr/S-0005-pki-by-packaging.pt-BR.md), [S-0006](adr/S-0006-registry-single-writer.pt-BR.md).

## 1. Por quê

O mTLS para dispositivos precisa de uma CA que emita certificados de curta duração a partir de CSRs cujas chaves foram geradas em hardware, de um registry que vincule cada certificado e chave DPoP a um dispositivo e a um usuário, e de uma revogação que o edge realmente aplique. Escrever uma CA está fora de questão. A suíte empacota step-ca (padrão) ou EJBCA e adiciona apenas o que falta nelas para este uso: enrollment condicionado a attestation, o registry, a sobreposição de CAs, uma CRL que o edge aceita e um inventário que avisa antes de qualquer item expirar.

## 2. Enrollment (`possessio-enroll`)

Notas de implementação e as regras BK-A18, BK-A19, BK-A34 e BK-A35 achadas ao construí-la: [enroll.pt-BR.md](enroll.pt-BR.md).

| ID | Regra |
|---|---|
| BK-A10 | O enrollment aceita um CSR PKCS#10 (RFC 2986) assinado por uma chave gerada no hardware do dispositivo, com attestation da plataforma (App Attest ou DeviceCheck no iOS, Key Attestation e Play Integrity no Android) vinculada a um challenge do servidor. Sem attestation válida, a requisição é recusada ou, por configuração, emitida em um nível reduzido que o gate consegue distinguir. |
| BK-A11 | O challenge é de uso único, com ≥ 16 bytes aleatórios, válido por ≤ 5 min, solicitado com um proof DPoP e registrado com esse `jkt`; a attestation e o CSR devem cobri-lo. |
| BK-A12 | O certificado carrega apenas um `device_id` opaco (subject e SAN URI `urn:possessio:device:<id>`, namespace configurável); nunca nome, CPF/CNPJ, e-mail ou telefone. |
| BK-A13 | A validade é curta e configurável (padrão 30 dias), com jitter (± 10 %), e nunca termina depois da intermediária emissora. |
| BK-A14 | A renovação usa uma nova chave, apresentada com o certificado atual via mTLS e um proof DPoP da sessão; o certificado antigo é revogado após um período de carência (padrão 10 min). |
| BK-A15 | O enrollment de um dispositivo para um usuário que já teve dispositivo, inclusive revogado, exige step-up (passkey ou outro fator escolhido pela implantação) e notifica os demais dispositivos. A implantação pode exigir step-up também no primeiro dispositivo; sem isso o primeiro enrollment é confiança no primeiro uso. |
| BK-A16 | Um `device_id` tem de 16 a 64 caracteres de `A-Z a-z 0-9 _ -` e não é feito só de dígitos, para que CPF, CNPJ, telefone ou número de cartão nunca passem por um. O namespace é um prefixo de URN absoluto terminado em `:`. |
| BK-A17 | O `possessio-enroll` confere todo certificado que a CA devolve contra o perfil de dispositivo antes de entregá-lo ao aparelho: subject exatamente `CN=<device_id>`; o único SAN é a URI da BK-A12; nenhum SAN de e-mail, DNS ou IP; `basicConstraints` CA falso; `keyUsage` crítico só com `digitalSignature`; `extendedKeyUsage` só `clientAuth`; a chave pública é a do CSR; validade dentro da BK-A13 e nunca depois da emissora. Divergência revoga o certificado e recusa o enrollment, para que um template da CA que mudou não vaze dado nem amplie o que um certificado de dispositivo pode fazer. |

## 3. Registry

| ID | Regra |
|---|---|
| BK-A30 | O `possessio-enroll` é o único escritor dos registros de dispositivo. O gate e as extensões do IdP apenas leem; escrevem somente observações de binding (`jkt` visto em `/token`) por meio de uma chamada append-only que não pode alterar o estado de um dispositivo. |
| BK-A31 | Um registro de dispositivo contém `device_id`, `sub`, o `jkt` atual e o anterior, serial do certificado e `x5t#S256`, nível de attestation, estado (`active`, `suspended`, `revoked`) e timestamps. Sessões DBSC e credenciais de passkey ficam em tabelas separadas e nunca são mescladas com dispositivos. |
| BK-A32 | Toda escrita é auditada em um log append-only (quem, o quê, antes, depois, id da requisição), exportado para o SIEM; o log não contém tokens, proofs nem certificados. |
| BK-A33 | Os leitores mantêm registros em cache por no máximo 60 s; uma indisponibilidade do registry faz as rotas em `enforce` falharem de forma fechada (BK-X5). |

## 4. Empacotamento da CA (`possessio-pki`)

| ID | Regra |
|---|---|
| BK-A20 | Padrão: step-ca com um provisioner restrito ao `possessio-enroll` (somente esse serviço pode solicitar emissão). Opção enterprise: EJBCA, com OCSP. Ambas rodam com as chaves da CA em um HSM ou em um KMS de nuvem (PKCS#11, AWS KMS, Azure Key Vault, Google Cloud KMS; o suporte por CA é **provável** e fixado na matriz de compatibilidade). |
| BK-A21 | Duas intermediárias de dispositivos são confiadas em sobreposição o tempo todo. Rotação: publicar a nova intermediária em todos os trust stores, aguardar uma vida útil completa de certificado, trocar a emissão e continuar confiando na antiga até que o último certificado dela expire. |
| BK-A22 | A raiz fica offline; sua cerimônia é M-of-N e documentada; ela assina apenas intermediárias. |
| BK-A23 | A CRL não tem a extensão Issuing Distribution Point, porque edges baseados em BoringSSL rejeitam todos os certificados quando ela está presente (**confirmado** no laboratório com Envoy). O step-ca sempre adiciona um IDP crítico à CRL que gera e não tem opção para omiti-lo (**verificado** no código-fonte, `authority/tls.go`, novembro de 2026); por isso, com o step-ca, a CRL da própria CA fica desligada e nunca é entregue a um edge. Se a CA empacotada não consegue omiti-la, um signer `possessio-crl` na zona de PKI monta a CRL e a assina com a mesma chave da intermediária, pelo mesmo HSM/KMS; a chave nunca é copiada para fora. Reassinar com outra chave não é permitido. |
| BK-A24 | A CRL é publicada pelo menos a cada hora, com `nextUpdate` ≤ 24 h; o edge a atualiza pelo menos a cada hora e gera alarme quando ela é mais antiga que o `nextUpdate`. |
| BK-A26 | Certificados de dispositivo e certificados de infraestrutura (mTLS entre hops de edge, proxy, gate e backend) vêm de CAs separadas, com chaves separadas. Os edges confiam apenas na CA de dispositivos para autenticação de cliente vinda da internet; os hops confiam apenas na CA de infraestrutura, fixada no peer esperado. Nenhum componente recebe uma chave privada de CA nem uma chave privada de dispositivo (custódia de chaves em [architecture.md §11](architecture.pt-BR.md)). |
| BK-A27 | Uma CRL montada pelo `possessio-crl` é X.509 v2 só com `cRLNumber` e `authorityKeyIdentifier`, ambos não críticos; sem IDP, sem indicador de delta, sem outra extensão. É assinada pela intermediária cujos certificados ela lista, por um signer que nunca expõe a chave (PKCS#11 ou KMS atrás da JCA), com ECDSA SHA-256/384 ou RSA SHA-256. O certificado emissor precisa ter `keyUsage` `cRLSign`. `nextUpdate − thisUpdate` ≤ 24 h. O `cRLNumber` de cada intermediária só cresce: o `BuildCRL` não guarda estado, e quem guarda o contador é o publicador, `pki.CRLPublisher`, com chave no identificador da chave da intermediária (o AKI da CRL dela), num `CRLNumberStore` (arquivo JSON estrito 0600 com gravação atômica, ou a tabela `possessio_crl_numbers` no PostgreSQL do cadastro, sem `DELETE` para o papel e com gatilho que recusa número menor). O próximo número é reservado antes de assinar, número menor ou igual é recusado (`ErrCRLNumberRegression`), e duas publicações simultâneas nunca saem com o mesmo número (mutex mais compare-and-set no armazenamento). (Decisão C, 2026-11-29, ST-193.) Entradas já expiradas podem sair. Cada uma das duas intermediárias em sobreposição tem a sua CRL. |
| BK-A28 | A checagem de CRL (usada pelo `possessio doctor` e pelo monitor do lado do edge) aponta como erro: CRL ilegível, emissor fora das intermediárias confiadas, assinatura inválida, IDP presente, qualquer extensão crítica, `nextUpdate` ausente ou no passado, `nextUpdate − thisUpdate` > 24 h; como aviso: `thisUpdate` com mais de 1 h (publicação atrasada, BK-A24), menos de 1 h até o `nextUpdate`. Contra o último registro visto da mesma intermediária (`InspectCRLAgainst`; o monitor do edge é o `CRLMonitor`, com `CRLNumberStore` próprio, separado do do publicador), também como erro: `CRL_NUMBER_REGRESSION` (`cRLNumber` menor), `CRL_NUMBER_REPEATED` (mesmo número com outro `tbsCertList`, quando o resumo anterior é conhecido) e `NO_CRL_NUMBER`; a mesma CRL baixada de novo passa, e só uma CRL que passa em todas as checagens move o estado do monitor, para uma forjada não o envenenar. O `possessio doctor` não guarda estado entre execuções: a checagem `crl.number` falha com CRL sem `cRLNumber` positivo ou com duas CRLs diferentes da mesma intermediária no arquivo publicado; a regressão contra a publicação anterior fica com o publicador e o monitor do edge. |
| BK-A29 | A checagem de sobreposição aponta como erro: menos de duas intermediárias de dispositivo confiadas, intermediária emissora não confiada, intermediária emissora vencendo antes de uma vida útil completa de certificado a partir de agora (os certificados sairiam encurtados); como aviso: a próxima intermediária publicada há menos de uma vida útil de certificado, a intermediária mais antiga vencendo em menos de duas vidas úteis (hora de preparar uma nova). A emissão só troca para a próxima intermediária depois de ela estar confiada por uma vida útil completa, e a antiga só sai dos trust stores depois que vence o último certificado que ela emitiu. |
| BK-A25 | O OCSP é opcional e oferecido apenas com uma CA que o implemente (EJBCA); edges que suportam só CRL mantêm a CRL. |

## 5. Inventário e alarmes

| ID | Regra |
|---|---|
| BK-A40 | O tempo real de revogação é o TTL do cache do registry (≤ 60 s) para DPoP e binding, mais o intervalo de atualização da CRL para o handshake TLS. Ambos são reportados por `possessio doctor`. |
| BK-A41 | Um inventário lista todo item que expira, com responsável e data: raiz, intermediárias, certificados de servidor do edge e seus pins, certificados de mTLS entre hops, chaves de assertion do gate, chaves HMAC de nonce, chaves JWKS, credenciais do serviço de enrollment. |
| BK-A42 | Alarmes em 60, 30 e 7 dias antes da expiração, e para qualquer item sem responsável. A renovação é automatizada onde o item permitir e ensaiada em staging antes da produção. |
| BK-A43 | Cada item gera o alarme do limite mais próximo que já cruzou: `notice` em 60 dias, `warning` em 30, `critical` em 7 e quando já venceu. Um item sem responsável gera alarme próprio, seja qual for a data. O relatório é determinístico para um dado instante, então um alarme é o mesmo em staging e em produção. |
| BK-A44 | O `possessio doctor` reporta a janela de revogação como dois números: vínculo (TTL do cache do registry, ≤ 60 s) e handshake (intervalo de publicação da CRL mais o intervalo de atualização do edge); TTL de cache acima de 60 s, ou intervalo de publicação ou de atualização acima de 1 h, é erro. |

## 6. Interfaces (`possessio-pki`, `go/pki`, S-0015 §14)

Custódia das chaves (decisão do mantenedor, 2026-11-29): o assinador da CRL e o provisioner do step-ca assinam por um `crypto.Signer` genérico sobre um KMS ou HSM de rede (`pki.CryptoCaSigner`, `pki.NewStepCaIssuer`); um HSM só PKCS#11 recebe um proxy de KMS na frente. Sem cgo e sem PKCS#11 em processo. A implementação prevista é o `go/keys` (AWS KMS, Vault Transit; chave em arquivo só no laboratório), por um adaptador para `crypto.Signer`. O material da chave nunca chega à PKI (BK-A20, BK-A23).

Os outros módulos dependem só destes tipos; step-ca, EJBCA ou uma CA de nuvem ficam atrás deles.

| Tipo | Usado por | O que faz | Regras |
|---|---|---|---|
| `CaSigner` | `possessio-crl`, testes | Assina bytes com a chave de uma intermediária e devolve o certificado dela; nunca expõe a chave. `CryptoCaSigner` envolve qualquer `crypto.Signer` (KMS ou HSM de rede; software só nos testes) | BK-A20, BK-A23 |
| `DeviceCertificateIssuer` | `possessio-enroll` | `issue(csr, deviceId, validity)` e `revoke(serial, reason)`. `StepCaIssuer` fala com o step-ca por um provisioner JWK reservado ao serviço de enrollment | BK-A20 |
| `DeviceProfile` | `possessio-enroll`, gate | `deviceUri`, `deviceIdOf(cert)`, `validity(now, issuer, random)`, `check(cert, deviceId, csrKey, issuer, now)` | BK-A12, BK-A13, BK-A16, BK-A17 |
| `BuildCRL` | `possessio-crl` | Monta e assina uma CRL sem IDP a partir de itens `RevokedEntry` | BK-A23, BK-A27 |
| `InspectCRL` | CLI `doctor`, monitor do edge | Inspeciona uma CRL contra as intermediárias confiadas | BK-A24, BK-A28 |
| `CRLPublisher`, `CRLNumberStore` | `possessio-crl` | Guarda o último `cRLNumber` por intermediária, reserva o próximo antes de assinar, recusa menor ou igual; armazenamentos: `FileCRLNumberStore`, `enroll.PostgresCRLNumberStore` | BK-A27 |
| `InspectCRLAgainst`, `CRLMonitor` | monitor do edge | `InspectCRL` mais a comparação com o último número visto por intermediária | BK-A28 |
| `CheckOverlap` | CLI `doctor`, operação | Confere as duas intermediárias de dispositivo e os passos da rotação | BK-A21, BK-A29 |
| `Inventory` | operação, CLI | Lista os itens que expiram e calcula os alarmes | BK-A41..A43 |
| `RevocationWindow` | CLI `doctor` | Reporta o tempo real de revogação | BK-A40, BK-A44 |
| `CaJSONFragment` | CLI `init` | Gera o provisioner do step-ca e o template de certificado de dispositivo | BK-A12, BK-A13, BK-A20, BK-A23 |

## 7. Critérios de aceitação

1. Um CSR sem attestation é recusado (ou emitido no nível reduzido, quando assim configurado) (BK-A10).
2. Nenhum certificado contém dados pessoais (BK-A12).
3. Um certificado de qualquer uma das intermediárias em sobreposição passa no edge; rotacionar a emissão não quebra nenhum dispositivo (BK-A21).
4. A CRL publicada não tem IDP e o edge aceita certificados com ela carregada (BK-A23).
5. O gate não consegue alterar o estado de um dispositivo; a tentativa é recusada e auditada (BK-A30).
6. Um item a 30 dias da expiração gera um alarme (BK-A42).
7. Um certificado com SAN de e-mail, EKU a mais ou validade além da emissora é recusado pela checagem de perfil (BK-A17).
8. Uma CRL do `possessio-crl` é lida pelo JDK e pelo OpenSSL, verifica com a chave pública da intermediária e não tem IDP (BK-A27).
