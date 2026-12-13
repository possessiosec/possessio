/* Copyright 2026 Under Protection
 * SPDX-License-Identifier: (BSD-2-Clause OR GPL-2.0-only)
 *
 * Upatch possessio-edge-exec (S-0053, BK-PB04, ameaça ST-620): Envoy, gate e WAF nunca executam outro programa.
 * Um exploit de rede que ganha código num deles (falha desconhecida na pilha HTTP/2, por exemplo) não abre shell:
 * o exec volta com EPERM antes de o novo programa carregar. Mesmo efeito da política possessio-*-exec do Tetragon,
 * só que recusando o exec em vez de matar o processo depois.
 */
#include "possessio-edge.h"

SEC("lsm/bprm_check_security")
int BPF_PROG(possessio_edge_exec, struct linux_binprm *bprm, int ret)
{
	if (ret) /* outro programa já recusou: mantém a recusa com um valor que o verificador aceita */
		return -EPERM;
	return edge_verdict();
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
