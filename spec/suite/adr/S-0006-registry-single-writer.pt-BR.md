# S-0006 · Registro de dispositivos com um único escritor

[English](S-0006-registry-single-writer.md) · **Português (Brasil)**

- Status: **aceito** pelo mantenedor em 2026-11-27 · proposto em 2026-11-27
- Contexto: quando o binding é aplicado por meio do registro, e não por um thumbprint de certificado no token, o registro passa a ser o alvo de quem ataca. Um cache desatualizado é o verdadeiro atraso de revogação.
- Decisão: somente `possessio-enroll` altera o estado dos dispositivos; o gate e as extensões do IdP acrescentam observações de binding por meio de uma chamada que não pode alterar estado; toda escrita é auditada em modo append-only; os leitores mantêm cache por no máximo 60 s e falham de forma fechada quando o registro está indisponível. Dispositivos, sessões DBSC e credenciais de passkey ficam em tabelas separadas (BK-A30..A33).
- Alternativas rejeitadas: deixar o gate registrar dispositivos no primeiro contato (confiança no primeiro uso para quem chegar primeiro); uma única tabela para todos os bindings (revogar um revogaria os outros).
- Consequências: a disponibilidade do enrollment importa apenas para dispositivos novos; a latência de revogação é limitada e reportada (BK-A40).
