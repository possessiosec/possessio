/* Copyright 2026 Under Protection
 * SPDX-License-Identifier: (BSD-2-Clause OR GPL-2.0-only)
 *
 * Base protegida (S-0053, BK-PB04): o que as duas upatches da suíte reconhecem como "processo da borda".
 * O critério é o nome do arquivo do executável (mm->exe_file), não o comm: um atacante com código no Envoy troca o
 * comm com prctl(PR_SET_NAME) sem executar nada, mas não troca o executável sem passar pelo exec que a upatch barra.
 */
#ifndef POSSESSIO_EDGE_H
#define POSSESSIO_EDGE_H

#include "vmlinux.h"
#include <bpf/bpf_helpers.h>
#include <bpf/bpf_core_read.h>
#include <bpf/bpf_endian.h>
#include <bpf/bpf_tracing.h>

#define EPERM 1

static __always_inline int name_eq(const char *a, const char *lit, int n)
{
	for (int i = 0; i < n; i++)
		if (a[i] != lit[i])
			return 0;
	return 1;
}

/* 1 quando o processo atual é envoy, possessio-gate ou possessio-waf. */
static __always_inline int is_edge_process(void)
{
	struct task_struct *t = (struct task_struct *)bpf_get_current_task_btf();
	const unsigned char *p = BPF_CORE_READ(t, mm, exe_file, f_path.dentry, d_name.name);
	char n[16] = {};

	if (!p || bpf_probe_read_kernel_str(n, sizeof(n), p) < 0)
		return 0;
	return name_eq(n, "envoy", 6) || name_eq(n, "possessio-gate", 15) || name_eq(n, "possessio-waf", 14);
}

/* -EPERM para o processo da borda, 0 para os outros. A barreira impede o clang de trocar o desvio por uma negação
 * aritmética, que o verificador não consegue limitar ao intervalo [-4095, 0] exigido de um programa LSM. */
static __always_inline int edge_verdict(void)
{
	int hit = is_edge_process();

	asm volatile("" : "+r"(hit));
	if (hit)
		return -EPERM;
	return 0;
}

#endif
