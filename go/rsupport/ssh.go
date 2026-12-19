// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package rsupport

import (
	"bytes"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"net"
	"path"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// Key exchanges whose reply carries the host key in clear in message 31,
// which lets the support tool check it inside the stream (protocol.md).
var kexAlgorithms = []string{"mlkem768x25519-sha256", "curve25519-sha256", "curve25519-sha256@libssh.org"}

// permClientKey é a extensão das Permissions em que o PublicKeyCallback devolve a impressão digital da chave que
// aceitou. A decisão vale só pelo que o handshake devolve: serveSSH confere que a conexão autenticada traz a chave do
// cliente da sessão, e o callback não guarda estado (ele roda também para chaves só oferecidas, sem assinatura).
const permClientKey = "possessio-client-key"

// refusedKey é a recusa do PublicKeyCallback; o AuthLogCallback a conta e registra.
type refusedKey struct{ fp, user string }

func (e *refusedKey) Error() string { return fmt.Sprintf("key %s for user %q", e.fp, e.user) }

// serverConfig devolve a configuração da conexão e a impressão digital da chave do cliente que ela aceita ("" se a
// sessão não tem chave: nenhuma é aceita).
func (b *Bridge) serverConfig(s *session) (*ssh.ServerConfig, string) {
	b.mu.Lock()
	client := s.client
	b.mu.Unlock()
	want := ""
	if client != nil {
		want = ssh.FingerprintSHA256(client)
	}
	cfg := &ssh.ServerConfig{
		Config:        ssh.Config{KeyExchanges: kexAlgorithms},
		MaxAuthTries:  3,
		ServerVersion: "SSH-2.0-PossessioSupport",
		PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
			if client != nil && meta.User() == Account && subtle.ConstantTimeCompare(key.Marshal(), client.Marshal()) == 1 {
				return &ssh.Permissions{Extensions: map[string]string{permClientKey: want}}, nil
			}
			return nil, &refusedKey{fp: ssh.FingerprintSHA256(key), user: clipName(meta.User())}
		},
		AuthLogCallback: func(_ ssh.ConnMetadata, method string, err error) {
			var r *refusedKey
			if method == "publickey" && errors.As(err, &r) {
				b.countRefusedKey(s, r)
			}
		},
	}
	cfg.AddHostKey(s.signer)
	return cfg, want
}

// countRefusedKey conta a tentativa com chave recusada e registra as 20 primeiras e uma a cada 100 depois.
func (b *Bridge) countRefusedKey(s *session, r *refusedKey) {
	b.mu.Lock()
	s.info.BadKeys++
	n := s.info.BadKeys
	b.mu.Unlock()
	if n <= 20 || n%100 == 0 {
		_ = s.rec.Mark("refused", 0, fmt.Sprintf("%s (%d so far)", r.Error(), n))
	}
}

func clipName(u string) string {
	if len(u) > 40 {
		return u[:40]
	}
	return u
}

// serveSSH runs one SSH connection over the WebSocket.
func (b *Bridge) serveSSH(s *session, c net.Conn) {
	defer func() { _ = c.Close() }()
	b.mu.Lock()
	if s.ending || len(s.conns) >= b.cfg.MaxConns {
		b.mu.Unlock()
		return
	}
	b.mu.Unlock()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second)) // handshake and authentication
	cfg, want := b.serverConfig(s)
	sc, chans, reqs, err := ssh.NewServerConn(c, cfg)
	if err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})
	// só segue a conexão cuja autenticação provou a chave do cliente, e se essa ainda é a chave da sessão
	var proved string
	if sc.Permissions != nil {
		proved = sc.Permissions.Extensions[permClientKey]
	}
	b.mu.Lock()
	still := s.client != nil && ssh.FingerprintSHA256(s.client) == want
	if s.ending || want == "" || proved != want || !still {
		b.mu.Unlock()
		_ = sc.Close()
		return
	}
	s.conns[sc] = struct{}{}
	if s.codeT != nil { // the access code is used: the session now lasts its duration
		s.codeT.Stop()
		s.codeT = nil
	}
	s.info.Connected = true
	b.mu.Unlock()
	_ = s.rec.Mark("connect", 0, "support signed in with "+proved)
	defer func() {
		b.mu.Lock()
		delete(s.conns, sc)
		b.mu.Unlock()
		_ = s.rec.Mark("disconnect", 0, "connection closed")
	}()
	go ssh.DiscardRequests(reqs) // no port forwarding of any kind
	for nc := range chans {
		if nc.ChannelType() != "session" {
			_ = nc.Reject(ssh.Prohibited, "only sessions")
			continue
		}
		ch, creqs, err := nc.Accept()
		if err != nil {
			continue
		}
		b.mu.Lock()
		s.nextCh++
		id := s.nextCh
		b.mu.Unlock()
		go b.serveChannel(s, id, ch, creqs)
	}
}

type ptyRequest struct {
	Term          string
	Cols, Rows    uint32
	Width, Height uint32
	Modes         string
}

func (b *Bridge) serveChannel(s *session, id int, ch ssh.Channel, reqs <-chan *ssh.Request) {
	defer func() { _ = ch.Close() }()
	var term string
	var size *winsize
	var running *proc
	var mu sync.Mutex
	started := false
	for req := range reqs {
		switch req.Type {
		case "pty-req":
			var p ptyRequest
			if ssh.Unmarshal(req.Payload, &p) != nil || started {
				_ = req.Reply(false, nil)
				continue
			}
			term, size = p.Term, &winsize{Cols: p.Cols, Rows: p.Rows}
			_ = req.Reply(true, nil)
		case "window-change":
			var w struct{ Cols, Rows, Width, Height uint32 }
			if ssh.Unmarshal(req.Payload, &w) == nil {
				mu.Lock()
				if running != nil {
					running.resize(winsize{Cols: w.Cols, Rows: w.Rows})
				}
				mu.Unlock()
			}
		case "shell", "exec":
			if started {
				_ = req.Reply(false, nil)
				continue
			}
			command := ""
			if req.Type == "exec" {
				var e struct{ Command string }
				if ssh.Unmarshal(req.Payload, &e) != nil || len(e.Command) > 64*1024 {
					_ = req.Reply(false, nil)
					continue
				}
				command = e.Command
			}
			started = true
			_ = req.Reply(true, nil)
			go func() {
				code := b.runCommand(s, id, ch, command, req.Type == "shell", term, size, func(p *proc) {
					mu.Lock()
					running = p
					mu.Unlock()
				})
				_, _ = ch.SendRequest("exit-status", false, ssh.Marshal(struct{ Status uint32 }{exitStatus(code)}))
				_ = ch.CloseWrite()
				_ = ch.Close()
			}()
		default: // env, subsystem (no sftp), x11, agent forwarding: refused
			if req.WantReply {
				_ = req.Reply(false, nil)
			}
		}
	}
}

// sudoTarget splits "sudo [-flags] cmd..." into the command after sudo.
// ok is false when the line does not start with sudo; complex is true when
// sudo gets options this screen does not understand (then the whole line is
// what the administrator approves).
func sudoTarget(cmd string) (rest string, ok bool) {
	t := strings.TrimSpace(cmd)
	if t != "sudo" && !strings.HasPrefix(t, "sudo ") && !strings.HasPrefix(t, "sudo\t") {
		return "", false
	}
	t = strings.TrimSpace(t[4:])
	for strings.HasPrefix(t, "-") {
		f := strings.Fields(t)
		if f[0] == "--" {
			t = strings.TrimSpace(t[2:])
			break
		}
		if strings.ContainsAny(f[0][1:], "ugCDhprTU") { // options with a value, or that change identity: kept for review
			return strings.TrimSpace(cmd), true
		}
		t = strings.TrimSpace(t[len(f[0]):])
	}
	return t, true
}

// runCommand records the command, applies the level's rule for sudo, runs it
// and records its output. It returns the exit status.
func (b *Bridge) runCommand(s *session, id int, ch ssh.Channel, command string, shell bool, term string, size *winsize, setRunning func(*proc)) int {
	ident := s.ident
	argv := []string{shellPath(), "-c", command}
	kind := "cmd"
	if shell {
		argv, kind, command = []string{shellPath(), "-l"}, "shell", "interactive shell"
	}
	level, gen := b.effective(s)
	if !shell {
		elevReason, elevCmd, isElev := elevateArgs(command)
		rest, isSudo := sudoTarget(command)
		needAsk := false
		var r *Request
		switch {
		case isElev:
			if level == LevelFull {
				_ = s.rec.Mark("info", id, "possessio-elevate with sudo already open: "+command)
				if elevCmd == "" {
					_, _ = fmt.Fprintln(ch, "possessio-support: sudo is already open for everything in this session.")
					return 0
				}
				argv, command = []string{shellPath(), "-c", "sudo " + elevCmd}, "sudo "+elevCmd
				break
			}
			needAsk, r = true, &Request{Kind: "elevate", Reason: elevReason, Command: elevCmd}
		case isSudo && level == LevelRead:
			needAsk, r = true, &Request{Kind: "command", Command: rest}
		case isSudo && level == LevelAdjust && path.Base(firstWord(rest)) != "possessioctl":
			needAsk, r = true, &Request{Kind: "command", Command: rest}
		}
		if needAsk {
			decision, err := b.ask(s, id, ch, r)
			if err != nil || decision == DecideRefuse || decision == decideExpired || decision == "" {
				_, _ = fmt.Fprintln(ch.Stderr(), "possessio-support: the administrator did not approve ("+decision+").")
				return 1
			}
			if r.Command == "" { // an elevation asked without a command
				_, _ = fmt.Fprintln(ch, "possessio-support: approved ("+decision+"). sudo works for everything until it ends.")
				return 0
			}
			ident = b.cfg.System.Root()
			argv = []string{shellPath(), "-c", r.Command}
			kind, command = "cmd-root", r.Command
			_, gen = b.effective(s) // an elevation granted now must not count as revoked
		}
	}
	// Nothing runs unrecorded: the mark is on disk before the process starts.
	if err := s.rec.Mark(kind, id, command); err != nil {
		_, _ = fmt.Fprintln(ch.Stderr(), "possessio-support: the session recording failed; the command was not run.")
		go b.end(s, "recording_failed", "")
		return 1
	}
	b.mu.Lock()
	if s.ending {
		b.mu.Unlock()
		return 1
	}
	s.commands++
	b.mu.Unlock()
	p, err := start(ident, argv, term, size)
	if err != nil {
		_ = s.rec.Mark("exit", id, "could not start: "+err.Error())
		_, _ = fmt.Fprintln(ch.Stderr(), "possessio-support: could not start the command:", err)
		return 127
	}
	b.mu.Lock()
	s.procs[p] = struct{}{}
	stale := s.ending || s.elevGen != gen // revoked between the screen and the start: it does not run
	b.mu.Unlock()
	if stale {
		p.killTree()
	}
	setRunning(p)
	defer func() {
		b.mu.Lock()
		delete(s.procs, p)
		b.mu.Unlock()
	}()
	fail := func() { p.kill(); go b.end(s, "recording_failed", "") }
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); _, _ = io.Copy(&recWriter{dst: ch, rec: s.rec, ch: id, fail: fail}, p.stdout) }()
	if p.stderr != nil {
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, _ = io.Copy(&recWriter{dst: ch.Stderr(), rec: s.rec, ch: id, fail: fail}, p.stderr)
		}()
	}
	go func() {
		var in io.Writer = p.stdin
		if shell {
			in = &inputRecorder{dst: p.stdin, rec: s.rec, ch: id, fail: fail}
		}
		_, _ = io.Copy(in, ch)
		if p.tty == nil {
			_ = p.stdin.Close()
		}
	}()
	wg.Wait()
	code := p.wait()
	_ = s.rec.Mark("exit", id, fmt.Sprintf("status %d", code))
	return code
}

func firstWord(s string) string {
	f := strings.Fields(s)
	if len(f) == 0 {
		return ""
	}
	return f[0]
}

// ask records a request and waits for the administrator's decision.
func (b *Bridge) ask(s *session, ch int, out ssh.Channel, r *Request) (string, error) {
	b.mu.Lock()
	if s.ending {
		b.mu.Unlock()
		return "", ErrNone
	}
	s.nextReq++
	r.ID, r.At, r.Channel, r.Status, r.done = s.nextReq, b.cfg.Now().UTC(), ch, "pending", make(chan string, 1)
	s.pending[r.ID] = r
	b.mu.Unlock()
	what := r.Command
	if r.Kind == "elevate" {
		what = fmt.Sprintf("elevate reason=%q command=%q", r.Reason, r.Command)
	}
	if err := s.rec.Mark("request", ch, fmt.Sprintf("#%d %s", r.ID, what)); err != nil {
		return "", err
	}
	_, _ = fmt.Fprintf(out.Stderr(), "possessio-support: request #%d sent to the administrator; waiting for a decision (up to %s)...\n", r.ID, b.cfg.ApprovalTimeout)
	t := time.NewTimer(b.cfg.ApprovalTimeout)
	defer t.Stop()
	select {
	case d := <-r.done:
		return d, nil
	case <-t.C:
		b.mu.Lock()
		if s.pending[r.ID] == r {
			delete(s.pending, r.ID)
			r.Status = decideExpired
			b.mu.Unlock()
			_ = s.rec.Mark("decision", ch, fmt.Sprintf("#%d expired (refused)", r.ID))
			return decideExpired, nil
		}
		b.mu.Unlock()
		return <-r.done, nil // decided at the last moment
	case <-s.ended:
		return "", ErrNone
	}
}

// elevateArgs reads `possessio-elevate "<reason>" [command]`: the reason is
// one word or a quoted string, the rest of the line is the command.
func elevateArgs(cmd string) (reason, command string, ok bool) {
	t := strings.TrimSpace(cmd)
	const name = "possessio-elevate"
	if t != name && !strings.HasPrefix(t, name+" ") {
		return "", "", false
	}
	t = strings.TrimSpace(t[len(name):])
	if t == "" {
		return "", "", true
	}
	if q := t[0]; q == '"' || q == '\'' {
		if end := strings.IndexByte(t[1:], q); end >= 0 {
			return t[1 : end+1], strings.TrimSpace(t[end+2:]), true
		}
		return t[1:], "", true
	}
	f := strings.SplitN(t, " ", 2)
	if len(f) == 2 {
		return f[0], strings.TrimSpace(f[1]), true
	}
	return f[0], "", true
}

// recWriter records before forwarding: output that could not be recorded
// never reaches support, and the command is killed.
type recWriter struct {
	dst  io.Writer
	rec  *Recorder
	ch   int
	fail func()
}

func (w *recWriter) Write(b []byte) (int, error) {
	if err := w.rec.Output(w.ch, b); err != nil {
		w.fail()
		return 0, err
	}
	return w.dst.Write(b)
}

// inputRecorder records what support types in a shell, and each line as a
// "typed" command for the live tab.
type inputRecorder struct {
	dst  io.Writer
	rec  *Recorder
	ch   int
	fail func()
	line bytes.Buffer
}

func (w *inputRecorder) Write(b []byte) (int, error) {
	if err := w.rec.Input(w.ch, b); err != nil {
		w.fail()
		return 0, err
	}
	for _, c := range b {
		switch {
		case c == '\r' || c == '\n':
			if w.line.Len() > 0 {
				if err := w.rec.Mark("typed", w.ch, w.line.String()); err != nil {
					w.fail()
					return 0, err
				}
				w.line.Reset()
			}
		case c == 0x7f || c == 0x08:
			if n := w.line.Len(); n > 0 {
				w.line.Truncate(n - 1)
			}
		case c >= 0x20 && w.line.Len() < 4096:
			w.line.WriteByte(c)
		}
	}
	return w.dst.Write(b)
}

// exitStatus is the exit code as SSH carries it: 0..255, and 255 for anything outside (a killed command, an error).
func exitStatus(code int) uint32 {
	if code < 0 || code > 255 {
		return 255
	}
	return uint32(code)
}
