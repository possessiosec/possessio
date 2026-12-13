/* Copyright 2026 Under Protection
 * SPDX-License-Identifier: (BSD-2-Clause OR GPL-2.0-only)
 *
 * Upatch possessio-legacy-web-egress (S-0053, BK-PB09, ameaça ST-628): o servidor web legado e seus descendentes só
 * abrem conexão para o loopback, as redes privadas (10/8, 172.16/12, 192.168/16: banco, cache, a ponta do Possessio)
 * e os destinos da lista. Um shell reverso ou o download do segundo estágio para a internet volta com EPERM no
 * connect. IPv6 só para ::1. O resolvedor de DNS conta como destino: um resolvedor público precisa entrar na lista.
 *
 *   -DPOSSESSIO_LEGACY_EGRESS_EXTRA='{ {0xc8b10a0a, 32} }'   (endereço em ordem de host, prefixo; até 16)
 *   -DPOSSESSIO_LEGACY_EGRESS_NO_PRIVATE                       (tira as redes privadas: só loopback e a lista)
 */
#include "possessio-legacy-web.h"

#define AF_INET 2
#define AF_INET6 10

struct cidr { __u32 addr; __u32 len; };

#ifndef POSSESSIO_LEGACY_EGRESS_EXTRA
#define POSSESSIO_LEGACY_EGRESS_EXTRA { { 0, 33 } } /* nenhum extra: len 33 nunca casa */
#endif

static const struct cidr allow[] = {
	{ 0x7f000000, 8 }, /* 127.0.0.0/8 */
#ifndef POSSESSIO_LEGACY_EGRESS_NO_PRIVATE
	{ 0x0a000000, 8 },  /* 10.0.0.0/8 */
	{ 0xac100000, 12 }, /* 172.16.0.0/12 */
	{ 0xc0a80000, 16 }, /* 192.168.0.0/16 */
#endif
};
static const struct cidr extra[] = POSSESSIO_LEGACY_EGRESS_EXTRA;

static __always_inline int in_list(__u32 a, const struct cidr *l, int n)
{
	for (int i = 0; i < n && i < 16; i++) {
		if (l[i].len > 32)
			continue;
		__u32 m = l[i].len ? ~0U << (32 - l[i].len) : 0;
		if ((a & m) == (l[i].addr & m))
			return 1;
	}
	return 0;
}

SEC("lsm/socket_connect")
int BPF_PROG(possessio_legacy_web_egress, struct socket *sock, struct sockaddr *address, int addrlen, int ret)
{
	int deny = 0;

	if (ret) /* outro programa já recusou: mantém a recusa com um valor que o verificador aceita */
		return -EPERM;
	if (!in_web_lineage())
		return 0;
	__u16 fam = BPF_CORE_READ(address, sa_family);
	if (fam == AF_INET) {
		struct sockaddr_in *in = (struct sockaddr_in *)address;
		__u32 a = bpf_ntohl(BPF_CORE_READ(in, sin_addr.s_addr));
		deny = !in_list(a, allow, sizeof(allow) / sizeof(allow[0])) && !in_list(a, extra, sizeof(extra) / sizeof(extra[0]));
	} else if (fam == AF_INET6) {
		struct sockaddr_in6 *in6 = (struct sockaddr_in6 *)address;
		__u32 w[4] = {};
		bpf_probe_read_kernel(w, sizeof(w), &in6->sin6_addr);
		deny = !(!w[0] && !w[1] && !w[2] && bpf_ntohl(w[3]) == 1);
	} /* AF_UNIX (socket do php-fpm, do banco local): fora do escopo */
	asm volatile("" : "+r"(deny)); /* um só desvio até a saída: ver possessio-edge.h */
	if (deny)
		return -EPERM;
	return 0;
}

char LICENSE[] SEC("license") = "Dual BSD/GPL";
