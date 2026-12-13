/* Copyright 2026 Under Protection
 * SPDX-License-Identifier: (BSD-2-Clause OR GPL-2.0-only)
 *
 * Base protegida no servidor web legado (S-0053, BK-PB09): o que as upatches possessio-legacy-web-* reconhecem como
 * "processo do servidor web" e seus descendentes. O critério é o nome do executável (mm->exe_file) do processo atual
 * e de até oito ancestrais: um web shell que roda "sh -c 'id'" faz o exec a partir do sh, filho do apache2, e a
 * linhagem pega o caso. Nada aqui é do sensor do Possessio, que não carrega eBPF e continua igual neste host.
 */
#ifndef POSSESSIO_LEGACY_WEB_H
#define POSSESSIO_LEGACY_WEB_H

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

#define EPERM 1
#define NAME 16
#define DEPTH 8

static __always_inline int prefix(const char *a, const char *lit, int n)
{
	for (int i = 0; i < n; i++)
		if (a[i] != lit[i])
			return 0;
	return 1;
}

/* apache2, httpd, nginx, lighttpd, php-fpm* e php-cgi* (o sufixo de versão varia por distribuição). */
static __always_inline int is_web_name(const char *n)
{
	return prefix(n, "apache2", 8) || prefix(n, "httpd", 6) || prefix(n, "nginx", 6) || prefix(n, "lighttpd", 9) ||
	       prefix(n, "php-fpm", 7) || prefix(n, "php-cgi", 7);
}

static __always_inline int exe_name(struct task_struct *t, char *n)
{
	const unsigned char *p = BPF_CORE_READ(t, mm, exe_file, f_path.dentry, d_name.name);

	return p && bpf_probe_read_kernel_str(n, NAME, p) > 0;
}

/* 1 quando o processo atual é o servidor web ou descende dele (até DEPTH níveis). */
static __always_inline int in_web_lineage(void)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
	char n[NAME];

	for (int i = 0; i < DEPTH && t; i++) {
		__builtin_memset(n, 0, sizeof(n));
		if (!exe_name(t, n)) /* threads do kernel e o swapper não têm mm: fim da linhagem */
			return 0;
		if (is_web_name(n))
			return 1;
		t = BPF_CORE_READ(t, real_parent);
	}
	return 0;
}

#endif
