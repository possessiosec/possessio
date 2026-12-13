# S-0005 · PKI por packaging, dois intermediates, CRL sem IDP

[English](S-0005-pki-by-packaging.md) · **Português (Brasil)**

- Status: **aceito** pelo mantenedor em 2026-11-27 · proposto em 2026-11-27
- Contexto: o mTLS de dispositivo precisa de certificados de vida curta, sobreposição durante a rotação da CA e uma lista de revogação que o edge aceite. Edges baseados em BoringSSL rejeitam todos os certificados quando a CRL tem um Issuing Distribution Point. Escrever uma CA está fora do escopo de um projeto pequeno.
- Decisão: empacotar o step-ca (padrão) ou o EJBCA (enterprise, com OCSP), com chaves da CA em HSM ou KMS, um provisioner usável apenas pelo `possessio-enroll`, dois intermediates de dispositivo confiados em sobreposição e uma CRL sem IDP. Se a CA não puder omitir o IDP, o `possessio-crl` monta a CRL e a assina com a mesma chave do intermediate, pelo mesmo HSM/KMS (BK-A20..A25).
- Alternativas rejeitadas: uma CA própria da Possessio (nova superfície criptográfica); reassinar a CRL da CA com outra chave (uma segunda chave capaz de revogar, e o edge precisaria confiar nela); apenas OCSP (muitos edges tratam mal o OCSP de cliente ou não o suportam).
- Consequências: o `possessio-crl` detém direito de assinatura sobre a chave do intermediate e fica na zona de PKI; o step-ca não consegue omitir o IDP (sempre adiciona um IDP crítico; **verificado** no código-fonte em 2026-11-28), então o `possessio-crl` é necessário com o step-ca e a CRL da própria CA fica desligada.
