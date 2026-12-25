// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build unix

package gate

import (
	"net"
	"syscall"
)

// alive diz se o outro lado ainda não fechou uma conexão ociosa. Ociosa e saudável ela não tem nada para ler: fim de
// arquivo, erro ou dado inesperado (em TLS, o aviso de encerramento) a descartam. Só espia, sem esperar.
func alive(c net.Conn) bool {
	sc, ok := c.(syscall.Conn)
	if !ok {
		return true
	}
	rc, err := sc.SyscallConn()
	if err != nil {
		return false
	}
	idle := false
	err = rc.Read(func(fd uintptr) bool {
		_, _, e := syscall.Recvfrom(int(fd), make([]byte, 1), syscall.MSG_PEEK|syscall.MSG_DONTWAIT)
		idle = e == syscall.EAGAIN || e == syscall.EWOULDBLOCK
		return true
	})
	return err == nil && idle
}
