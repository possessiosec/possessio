# S-0001 · Um serviço de decisão, adapters de enforcement finos

[English](S-0001-decision-service-thin-adapters.md) · **Português (Brasil)**

- Status: **aceito** pelo mantenedor em 2026-11-27 · proposto em 2026-11-27
- Contexto: APIs legadas ficam atrás de vários tipos de proxies e gateways (Envoy, nginx, Kong, API gateways comerciais). Reimplementar DPoP e binding em cada um é a forma como as implementações divergem, e a divergência em um validador significa que um deles falha aberto. A biblioteca já tem uma suíte de contrato com motivos de rejeição estáveis.
- Decisão: a decisão é tomada apenas pelo `possessio-gate` ou pelo `possessio-server` embarcado no mesmo processo. Toda integração com proxy ou gateway é um adapter que mapeia sua requisição para a API de check e aplica o veredito, sem lógica de validação própria. Todos os adapters e o gate passam pelo mesmo contrato (BK-X30). Quatro perfis de implantação (sidecar, central, embarcado, reverse proxy) compartilham esse núcleo.
- Alternativas rejeitadas: plugins nativos com validação própria por gateway (divergência, N revisões de segurança); um proxy específico da Possessio que substitui o edge da organização (barreira de adoção, reinvenção da terminação TLS); validar apenas no backend (exige mudanças no código que se quer evitar tocar).
- Consequências: um hop extra nos perfis A e B (metas na arquitetura §5, a serem medidas); o gate se torna uma dependência tier-0, então deve falhar fechado e escalar horizontalmente com um cache compartilhado (BK-X5, BK-E44); a atualização de um gateway reexecuta o contrato (BK-E33).
