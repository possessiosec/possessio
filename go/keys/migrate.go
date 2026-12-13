// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package keys

import (
	"crypto/ecdsa"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// Migração do KMS virtual para KMS ou HSM de nuvem (S-0045, BK-KM20..KM29). O plano é texto e comandos: a console
// e o possessio-keys mostram, um administrador executa (decisão de 2026-12-01: a console confere e gera arquivo e
// comando, quem aplica é um admin no servidor). Nada aqui chama a nuvem.
//
// Regra de honestidade (BK-KM21): chave que viveu em software não é importada no destino, porque pode já ter
// sido copiada. O destino gera uma chave nova, não exportável, e a migração é uma rotação. CheckMigration recusa
// destino com a mesma chave pública da origem (sinal de importação) e destino que se declara importado.

// Provider é um destino de migração.
type Provider struct {
	ID    string   `json:"id"`
	Label string   `json:"label"`
	Tiers []string `json:"tiers"` // "kms" (chave gerenciada pelo serviço) e/ou "hsm" (HSM dedicado ou nível HSM)
}

// Providers são os quatro destinos, um wizard para cada.
var Providers = []Provider{
	{"aws", "AWS KMS / CloudHSM", []string{"kms", "hsm"}},
	{"gcp", "Google Cloud KMS / Cloud HSM", []string{"kms", "hsm"}},
	{"oci", "OCI Vault", []string{"kms", "hsm"}},
	{"azure", "Azure Key Vault / Managed HSM", []string{"kms", "hsm"}},
}

// Step é um passo do plano. Where diz onde roda: "nuvem" (console do provedor ou CLI dele), "servidor" (máquina
// da proteção, como root), "verificadores" (quem confere a assinatura) ou "raiz" (a chave raiz, fora de linha).
type Step struct {
	Title    string   `json:"title"`
	Where    string   `json:"where"`
	Text     string   `json:"text"`
	Commands []string `json:"commands,omitempty"`
}

// Plan é o roteiro de uma chave (um uso) para um provedor.
type Plan struct {
	Provider  string   `json:"provider"`
	Tier      string   `json:"tier"`
	Purpose   string   `json:"purpose"`
	Spec      string   `json:"spec"`      // referência da chave nova para o Possessio
	Supported bool     `json:"supported"` // false: o caminho tem uma lacuna dita em Limits
	Steps     []Step   `json:"steps"`
	Limits    []string `json:"limits"`
}

// PlanParams são os nomes do ambiente de destino; vazio vira um marcador <...> no comando.
type PlanParams map[string]string

var paramRE = regexp.MustCompile(`^[A-Za-z0-9._:/@=+-]{1,256}$`)

func (p PlanParams) get(k, placeholder string) string {
	if v := p[k]; v != "" && paramRE.MatchString(v) {
		return v
	}
	return "<" + placeholder + ">"
}

// PlanParamNames lista os parâmetros que cada provedor usa (a console monta o formulário com eles).
func PlanParamNames(provider string) []string {
	switch provider {
	case "aws":
		return []string{"region", "account", "principal-arn"}
	case "gcp":
		return []string{"project", "location", "keyring", "service-account"}
	case "oci":
		return []string{"compartment", "vault-management-endpoint", "vault-crypto-endpoint", "group", "tenancy", "user", "fingerprint"}
	case "azure":
		return []string{"resource-group", "location", "vault", "hsm", "principal-id"}
	}
	return nil
}

var purposeLabel = map[string]string{
	PurposeGateAssertion: "assinatura das asserções do gate",
	PurposePKICA:         "chave da CA intermediária de aparelhos (step-ca / PKI)",
	PurposeSync:          "chave do plano de controle que assina os pacotes do sync",
}

// PurposeLabel é a descrição curta do uso.
func PurposeLabel(p string) string { return purposeLabel[p] }

// MigrationPlan monta o roteiro. Erro só para provedor, nível ou uso desconhecido.
func MigrationPlan(provider, tier, purpose string, p PlanParams) (*Plan, error) {
	if !validPurpose(purpose) {
		return nil, fmt.Errorf("%w: uso %q", ErrSpec, purpose)
	}
	if tier != "kms" && tier != "hsm" {
		return nil, fmt.Errorf("%w: nível %q (kms ou hsm)", ErrSpec, tier)
	}
	name := "possessio-" + purpose
	pl := &Plan{Provider: provider, Tier: tier, Purpose: purpose, Supported: true}
	var create []Step
	var stepca string // referência do step-ca para a chave da CA
	switch provider {
	case "aws":
		region := p.get("region", "região")
		if tier == "hsm" {
			pl.Limits = append(pl.Limits,
				"O AWS KMS não guarda chave assimétrica num armazenamento personalizado do CloudHSM (só chaves simétricas). "+
					"Para assinatura, o CloudHSM só é alcançável por PKCS#11, e o Possessio não carrega PKCS#11 no processo (sem cgo, S-0015 §14).",
				"Caminho recomendado: AWS KMS comum. As chaves do KMS já ficam em HSMs FIPS 140-3 nível 3 do próprio serviço, não exportáveis.")
			if purpose == PurposePKICA {
				pl.Limits = append(pl.Limits, "Para a chave da CA, o step-ca fala PKCS#11 (imagem com suporte a HSM e a biblioteca do CloudHSM): "+
					"é a única chave que pode ir ao CloudHSM direto.")
				create = append(create, Step{"Criar a chave no CloudHSM", "nuvem",
					"No cluster do CloudHSM, crie um par EC P-256 com o atributo não extraível (CKA_EXTRACTABLE=false) pelo utilitário do CloudHSM, rotulado " + name + ".",
					[]string{"cloudhsm-cli key generate-asymmetric-pair ec --curve prime256v1 --public-label " + name + "-pub --private-label " + name +
						" --private-attributes sign=true extractable=false"}})
				stepca = "pkcs11:token=<token>;object=" + name + "?module-path=/opt/cloudhsm/lib/libcloudhsm_pkcs11.so&pin-source=/run/secrets/cloudhsm-pin"
				pl.Spec = "(a chave da CA fica no step-ca por PKCS#11; o Possessio não abre esta chave)"
			} else {
				pl.Supported = false
				pl.Spec = "(sem caminho direto: use o nível kms)"
			}
			break
		}
		create = append(create,
			Step{"Criar a chave no AWS KMS", "nuvem", "Chave ECC_NIST_P256 de assinatura, origem AWS_KMS (gerada dentro do KMS, não exportável).",
				[]string{
					"aws kms create-key --region " + region + " --key-spec ECC_NIST_P256 --key-usage SIGN_VERIFY --origin AWS_KMS --description \"Possessio " + purpose + "\"",
					"aws kms create-alias --region " + region + " --alias-name alias/" + name + " --target-key-id <KeyId devolvido acima>",
				}},
			Step{"Dar só Sign e GetPublicKey ao serviço", "nuvem",
				"Política mínima na chave: o papel do serviço pode kms:Sign e kms:GetPublicKey, mais nada. Modelo em deploy/hardening/secrets/aws-kms-key-policy.json.",
				[]string{"aws kms put-key-policy --region " + region + " --key-id alias/" + name + " --policy-name default --policy file://aws-kms-key-policy.json"}})
		pl.Spec = "awskms:key-id=alias/" + name + ";region=" + region
		stepca = "awskms:key-id=alias/" + name + ";region=" + region
	case "gcp":
		project, loc, ring := p.get("project", "projeto"), p.get("location", "local"), p.get("keyring", "chaveiro")
		sa := p.get("service-account", "conta-de-serviço")
		level := "software"
		if tier == "hsm" {
			level = "hsm"
		}
		create = append(create,
			Step{"Criar a chave no Cloud KMS", "nuvem", "Chave de assinatura EC P-256, gerada no serviço (nível " + level + "). Chave assimétrica do Cloud KMS nunca sai do serviço.",
				[]string{
					"gcloud kms keyrings create " + ring + " --project " + project + " --location " + loc,
					"gcloud kms keys create " + name + " --project " + project + " --location " + loc + " --keyring " + ring +
						" --purpose asymmetric-signing --default-algorithm ec-sign-p256-sha256 --protection-level " + level,
				}},
			Step{"Dar só assinar e ler a pública à conta de serviço", "nuvem", "Papéis mínimos na chave: assinar/verificar e ver metadados.",
				[]string{
					"gcloud kms keys add-iam-policy-binding " + name + " --project " + project + " --location " + loc + " --keyring " + ring +
						" --member serviceAccount:" + sa + " --role roles/cloudkms.signerVerifier",
					"gcloud kms keys add-iam-policy-binding " + name + " --project " + project + " --location " + loc + " --keyring " + ring +
						" --member serviceAccount:" + sa + " --role roles/cloudkms.viewer",
				}})
		ver := "projects/" + project + "/locations/" + loc + "/keyRings/" + ring + "/cryptoKeys/" + name + "/cryptoKeyVersions/1"
		pl.Spec = "gcpkms:name=" + ver
		if tier == "hsm" {
			pl.Spec += ";require-hsm=1"
		}
		stepca = "cloudkms:" + ver
	case "oci":
		comp, mgmt, cryp := p.get("compartment", "compartimento"), p.get("vault-management-endpoint", "endpoint de gerência do cofre"), p.get("vault-crypto-endpoint", "endpoint de criptografia do cofre")
		mode := "SOFTWARE"
		if tier == "hsm" {
			mode = "HSM"
		}
		create = append(create,
			Step{"Criar a chave no OCI Vault", "nuvem", "Chave ECDSA P-256 gerada no cofre, modo de proteção " + mode + ". Não importe material de fora.",
				[]string{
					"oci kms management key create --compartment-id " + comp + " --display-name " + name +
						" --key-shape '{\"algorithm\":\"ECDSA\",\"length\":32,\"curveId\":\"NIST_P256\"}' --protection-mode " + mode + " --endpoint " + mgmt,
					"oci kms management key-version list --key-id <OCID da chave> --endpoint " + mgmt,
				}},
			Step{"Dar só uso da chave ao grupo do serviço", "nuvem", "Política mínima: o grupo do usuário de serviço pode usar (assinar) esta chave e nada mais.",
				[]string{"Allow group " + p.get("group", "grupo-do-serviço") + " to use keys in compartment <nome> where target.key.id = '<OCID da chave>'"}})
		pl.Spec = "ocikms:crypto-endpoint=" + cryp + ";management-endpoint=" + mgmt + ";key-id=<OCID da chave>;key-version-id=<OCID da versão>;tenancy=" +
			p.get("tenancy", "OCID do tenancy") + ";user=" + p.get("user", "OCID do usuário") + ";fingerprint=" + p.get("fingerprint", "impressão da chave de API") +
			";api-key-file=/run/secrets/oci-api-key.pem"
		if tier == "hsm" {
			pl.Spec += ";require-hsm=1"
		}
		if purpose == PurposePKICA {
			pl.Limits = append(pl.Limits, "O step-ca não tem conector para o OCI Vault. Para a chave da CA, emita pela PKI em Go (go/pki, assinante "+
				"crypto.Signer sobre ocikms) ou use o cliente PKCS#11 do OCI Dedicated KMS no step-ca. Sem isso, a CA continua no step-ca com outro destino.")
		}
	case "azure":
		rg, loc := p.get("resource-group", "grupo de recursos"), p.get("location", "local")
		prin := p.get("principal-id", "id da identidade do serviço")
		if tier == "hsm" {
			hsm := p.get("hsm", "nome do Managed HSM")
			create = append(create,
				Step{"Criar a chave no Managed HSM", "nuvem", "Chave EC-HSM P-256 só para assinar, gerada no HSM e não exportável (sem política de liberação).",
					[]string{"az keyvault key create --hsm-name " + hsm + " --name " + name + " --kty EC-HSM --curve P-256 --ops sign verify"}},
				Step{"Dar só uso criptográfico desta chave", "nuvem", "Papel local do HSM restrito à chave.",
					[]string{"az keyvault role assignment create --hsm-name " + hsm + " --role \"Managed HSM Crypto User\" --assignee " + prin + " --scope /keys/" + name}})
			pl.Spec = "azurekv:vault=https://" + hsm + ".managedhsm.azure.net;key=" + name + ";version=<versão de 32 hex>;require-hsm=1"
			stepca = "azurekms:name=" + name + ";vault=" + hsm + ";hsm=true"
		} else {
			vault := p.get("vault", "nome do cofre")
			create = append(create,
				Step{"Criar o cofre Premium e a chave", "nuvem", "Cofre Premium com proteção contra exclusão e RBAC; chave EC-HSM P-256 (o Premium guarda em HSM), não exportável.",
					[]string{
						"az keyvault create --name " + vault + " --resource-group " + rg + " --location " + loc + " --sku premium --enable-purge-protection true --enable-rbac-authorization true",
						"az keyvault key create --vault-name " + vault + " --name " + name + " --kty EC-HSM --curve P-256 --ops sign verify",
					}},
				Step{"Dar só uso criptográfico desta chave", "nuvem", "Papel restrito à chave.",
					[]string{"az role assignment create --role \"Key Vault Crypto User\" --assignee " + prin + " --scope <id da chave>"}})
			pl.Spec = "azurekv:vault=https://" + vault + ".vault.azure.net;key=" + name + ";version=<versão de 32 hex>"
			stepca = "azurekms:name=" + name + ";vault=" + vault
		}
	default:
		return nil, fmt.Errorf("%w: provedor %q (aws, gcp, oci, azure)", ErrSpec, provider)
	}
	pl.Steps = append(pl.Steps, Step{"Antes de começar", "servidor",
		"A chave atual (" + PurposeLabel(purpose) + ") viveu em software. Ela não vai para a nuvem: o destino gera uma chave nova e esta é aposentada. " +
			"Nada para de funcionar durante a troca: as duas chaves valem juntas por um período curto.", nil})
	pl.Steps = append(pl.Steps, create...)
	if pl.Supported && pl.Spec != "" && !strings.HasPrefix(pl.Spec, "(") {
		pl.Steps = append(pl.Steps, Step{"Conferir a chave nova no servidor", "servidor",
			"Abre a chave nova, assina e confere um teste, mostra onde ela está guardada (HSM ou software do provedor) e recusa se for a mesma chave da origem (importada).",
			[]string{"possessio-keys migrate check --purpose " + purpose + " --from '<referência atual softkms:...>' --to '" + pl.Spec + "'"}})
	}
	pl.Steps = append(pl.Steps, rotation(purpose, pl.Spec, stepca, provider)...)
	pl.Steps = append(pl.Steps, Step{"Aposentar a chave em software", "servidor",
		"Depois do período de convivência: apague o arquivo cifrado e a senha, e tire este uso do aceite de risco. Se não sobrar nenhum uso em software, o aviso some da console.",
		[]string{
			"possessio-keys retire --purpose " + purpose + " --risk /etc/possessio/risk/software-risk.json --file /etc/possessio/keys/" + purpose + ".softkms",
		}})
	return pl, nil
}

// rotation são os passos de troca sem parada, por uso.
func rotation(purpose, spec, stepca, provider string) []Step {
	switch purpose {
	case PurposeGateAssertion:
		return []Step{
			{"Publicar a pública nova aos verificadores", "verificadores",
				"Acrescente a chave pública nova (JWK que o check imprime) à lista de chaves confiáveis de cada backend que confere o Possessio-Context, " +
					"mantendo a atual. Só siga quando todos tiverem as duas.", nil},
			{"Trocar a chave do gate", "servidor",
				"Aponte o gate para a chave nova e reinicie uma réplica por vez. A asserção vale no máximo 30 s: as emitidas com a chave antiga seguem aceitas pelos verificadores.",
				[]string{"sed -i '/^POSSESSIO_GATE_ASSERTION_KEY=/d' /etc/possessio/host.env && echo 'POSSESSIO_GATE_ASSERTION_KEY=" + spec + "' >> /etc/possessio/host.env",
					"/opt/possessio/current/deploy/hardening/compose/start.sh gate"}},
			{"Tirar a pública antiga dos verificadores", "verificadores", "Passados 2 minutos sem erro, remova a chave antiga da lista dos verificadores.", nil},
		}
	case PurposePKICA:
		s := []Step{
			{"Pedir o certificado da intermediária nova", "servidor",
				"Gera o pedido (CSR) assinado pela chave nova, sem ela sair do provedor.",
				[]string{"possessio-keys csr --key '" + spec + "' --subject 'CN=Possessio Device Intermediate <ano>' --out intermediaria-nova.csr"}},
			{"Assinar com a raiz", "raiz", "A raiz (fora de linha) emite a intermediária nova a partir do CSR. Validade igual à da atual.", nil},
			{"Confiar nas duas intermediárias", "servidor",
				"Acrescente a intermediária nova ao pacote de CAs de aparelho da borda (device-ca.crt), junto da atual, e recarregue a borda. Aparelhos com certificado antigo continuam entrando.",
				[]string{"cat intermediaria-nova.crt >> /etc/possessio/pki/envoy/device-ca.crt", "docker restart $(docker ps -q --filter label=possessio.component=envoy)"}},
		}
		if stepca != "" {
			s = append(s, Step{"Emitir pela chave nova", "servidor",
				"No ca.json do step-ca, troque o bloco kms e a chave da intermediária para a nova e reinicie o step-ca. Os certificados novos saem da intermediária nova; os antigos valem até vencer.",
				[]string{"step-ca kms: \"key\": \"" + stepca + "\""}})
		} else {
			s = append(s, Step{"Emitir pela chave nova", "servidor",
				"Este provedor não tem conector no step-ca: a emissão passa para a PKI em Go (go/pki com crypto.Signer sobre a referência nova).", nil})
		}
		s = append(s, Step{"Fechar a convivência", "servidor",
			"Quando o último certificado emitido pela intermediária antiga vencer (os de aparelho são curtos), publique a última CRL dela e retire-a do device-ca.crt.", nil})
		return s
	case PurposeSync:
		return []Step{
			{"Delegar para a chave nova", "raiz",
				"A raiz assina uma delegação nova (nbf/exp) para a pública da chave nova. As duas delegações valem juntas até a antiga vencer; o gate aceita pacotes de qualquer uma.", nil},
			{"Assinar os próximos pacotes com a chave nova", "servidor",
				"A partir daqui, o comando de assinatura do sync usa a referência nova em vez do arquivo. Pendência conhecida: a assinatura do sync em Go com referência de KMS ainda não existe; até lá, mantenha a chave do sync no KMS virtual ou assine fora.",
				[]string{"possessio sync sign --key-ref '" + spec + "' ..."}},
			{"Se a raiz também estava em software", "servidor",
				"Acrescente a pública da raiz nova em roots do piso local de cada gate, mantendo a antiga; depois que a nova estiver delegando, retire a antiga do piso.", nil},
		}
	}
	return nil
}

// MigrationCheck é o resultado de conferir a chave de destino contra a de origem.
type MigrationCheck struct {
	OK         bool     `json:"ok"`
	Kid        string   `json:"kid"`
	Protection string   `json:"protection"`
	Problems   []string `json:"problems,omitempty"`
	Notes      []string `json:"notes,omitempty"`
}

// CheckMigration confere o destino: não pode ser a mesma chave da origem (importação), não pode estar em
// software deste processo, e com wantHSM precisa estar em HSM.
func CheckMigration(from, to *ecdsa.PublicKey, toSigner Signer, wantHSM bool) MigrationCheck {
	c := MigrationCheck{OK: true, Kid: toSigner.KeyID(), Protection: ProtectionOf(toSigner)}
	if from != nil && to != nil && from.Equal(to) {
		c.OK = false
		c.Problems = append(c.Problems, "a chave de destino é a mesma da origem: foi importada. Chave que viveu em software pode já ter sido copiada; gere uma nova no destino")
	}
	switch c.Protection {
	case ProtectionSoftware:
		if IsSoftware(toSigner) {
			c.OK = false
			c.Problems = append(c.Problems, "o destino é software neste processo, não um KMS")
		} else if wantHSM {
			c.OK = false
			c.Problems = append(c.Problems, "o destino guarda a chave em software do provedor; pedido HSM")
		} else {
			c.Notes = append(c.Notes, "a chave fica no software do KMS do provedor (não exportável); para HSM use o nível hsm")
		}
	case ProtectionImported, ProtectionExternal:
		c.OK = false
		c.Problems = append(c.Problems, "o provedor diz que a chave veio de fora ("+c.Protection+")")
	case ProtectionUnknown:
		c.Notes = append(c.Notes, "o provedor não informa onde a chave está pela API usada")
	}
	sort.Strings(c.Notes)
	return c
}

// PlanText é o plano em texto: o arquivo que a console oferece para baixar e o que o possessio-keys plan imprime.
// Linhas de explicação começam com #; as demais são comandos, na ordem.
func PlanText(pl *Plan) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Migração da chave de %s para %s (%s)\n", PurposeLabel(pl.Purpose), pl.Provider, pl.Tier)
	fmt.Fprintf(&b, "# Referência nova: %s\n", pl.Spec)
	if !pl.Supported {
		b.WriteString("# ATENÇÃO: este caminho tem lacuna; leia os limites antes de começar.\n")
	}
	for _, l := range pl.Limits {
		fmt.Fprintf(&b, "# Limite: %s\n", l)
	}
	for i, s := range pl.Steps {
		fmt.Fprintf(&b, "\n# %d. %s [%s]\n# %s\n", i+1, s.Title, s.Where, s.Text)
		for _, c := range s.Commands {
			b.WriteString(c + "\n")
		}
	}
	return b.String()
}
