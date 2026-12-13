/* Copyright 2026 Under Protection
 * SPDX-License-Identifier: (BSD-2-Clause OR GPL-2.0-only)
 *
 * Upatch possessio-legacy-web-exec (S-0053, BK-PB09, ameaça ST-627): o servidor web legado e tudo que descende dele
 * só executam os programas da lista. Um web shell ou uma injeção de comando não abre shell, não baixa o segundo
 * estágio e não roda interpretador: o exec volta com EPERM antes de o programa carregar.
 *
 * A lista entra na compilação, pelo nome do arquivo executável (o alvo do link: /bin/sh no Debian é dash):
 *   -DPOSSESSIO_LEGACY_EXEC_ALLOW='{ "dash", "ping", "sendmail" }'
 * Lista vazia (o padrão) barra todo exec. Aplicações que usam mail() do PHP, logs por pipe (rotatelogs) ou CGI
 * precisam do shell e do programa na lista: com "dash" liberado, "sh -c 'ping x; id'" ainda roda o ping e o id volta
 * com EPERM, porque o id não está na lista.
 */
#include "possessio-legacy-web.h"

#ifndef POSSESSIO_LEGACY_EXEC_ALLOW
#define POSSESSIO_LEGACY_EXEC_ALLOW { "" } /* nome vazio nunca casa com um executável */
#endif

static const char allow[][NAME] = POSSESSIO_LEGACY_EXEC_ALLOW;

static __always_inline int allowed(const char *n)
{
	for (int i = 0; i < (int)(sizeof(allow) / sizeof(allow[0])) && i < 16; i++) {
		int eq = allow[i][0] != 0;

		for (int j = 0; j < NAME && eq; j++) {
			if (allow[i][j] != n[j])
				eq = 0;
			else if (!n[j])
				break;
		}
		if (eq)
			return 1;
	}
	return 0;
}

SEC("lsm/bprm_check_security")
int BPF_PROG(possessio_legacy_web_exec, struct linux_binprm *bprm, int ret)
{
	char n[NAME] = {};
	int deny = 0;

	if (ret) /* outro programa já recusou: mantém a recusa com um valor que o verificador aceita */
		return -EPERM;
	if (in_web_lineage()) {
		const unsigned char *p = BPF_CORE_READ(bprm, file, f_path.dentry, d_name.name);

		deny = !p || bpf_probe_read_kernel_str(n, sizeof(n), p) <= 0 || !allowed(n);
	}
	asm volatile("" : "+r"(deny)); /* um só desvio até a saída: ver possessio-edge.h */
	if (deny)
		return -EPERM;
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
