// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

//go:build linux

package heal

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"possessio/sensor/internal/fim"
	"possessio/sensor/internal/strictjson"
)

const atSymlinkNofollow = 0x100

// LinuxFS is the privileged file system access of possessio-heal (BK-N236).
// Every path is reached from "/" one component at a time with openat and
// O_NOFOLLOW, so a symbolic link or a directory swapped by an attacker who
// owns the web root can never redirect a write, a rename or a read outside
// the declared root; a link is handled as a link. The quarantine is a
// root-owned 0700 directory on the same file system (a rename, never a copy).
type LinuxFS struct {
	QuarantineDir string
	Now           func() time.Time
	seq           uint64
	cache         map[cacheKey]string
}

type cacheKey struct {
	dev, ino     uint64
	size         int64
	mtime, ctime int64
}

func sysOpen(dfd int, name string, flags int, mode uint32) (int, error) {
	for {
		fd, err := syscall.Openat(dfd, name, flags|syscall.O_CLOEXEC, mode)
		if err != syscall.EINTR {
			return fd, err
		}
	}
}

// openDirAbs opens an absolute directory without following any link on the
// way: the configured root must be its real path.
func openDirAbs(p string) (int, error) {
	if !cleanAbs(p) {
		return -1, errors.New("heal: not a clean absolute path")
	}
	fd, err := syscall.Open("/", syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	for _, c := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if c == "" {
			continue
		}
		nfd, err := sysOpen(fd, c, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
		_ = syscall.Close(fd) // descritor do passo anterior
		if err != nil {
			return -1, errors.New("heal: " + p + ": " + err.Error() + " (a link on the way is refused)")
		}
		fd = nfd
	}
	return fd, nil
}

// parent opens the directory that holds root/rel, component by component.
func parent(root, rel string) (int, string, error) {
	if !CleanRel(rel) {
		return -1, "", errors.New("heal: not a clean relative path")
	}
	fd, err := openDirAbs(root)
	if err != nil {
		return -1, "", err
	}
	dir := path.Dir(rel)
	if dir != "." {
		for _, c := range strings.Split(dir, "/") {
			nfd, err := sysOpen(fd, c, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
			_ = syscall.Close(fd) // descritor do passo anterior
			if err != nil {
				return -1, "", errors.New("heal: " + rel + ": " + err.Error())
			}
			fd = nfd
		}
	}
	return fd, path.Base(rel), nil
}

// procPath names an entry of an open directory through /proc/self/fd, so
// the final component is looked up in that directory and nowhere else;
// Lstat, Readlink and Symlink on it never follow the final component.
func procPath(dfd int, name string) string {
	return "/proc/self/fd/" + strconv.Itoa(dfd) + "/" + name
}

func typeOf(st *syscall.Stat_t) string {
	switch st.Mode & syscall.S_IFMT {
	case syscall.S_IFDIR:
		return fim.TypeDir
	case syscall.S_IFREG:
		return fim.TypeFile
	case syscall.S_IFLNK:
		return fim.TypeSymlink
	}
	return fim.TypeOther
}

// Scan implements FS.
func (l *LinuxFS) Scan(root string, maxNodes int, maxHash int64) ([]Node, error) {
	fd, err := openDirAbs(root)
	if err != nil {
		return nil, err
	}
	defer func() { _ = syscall.Close(fd) }() // só leitura
	if l.cache == nil {
		l.cache = map[cacheKey]string{}
	}
	seen := map[cacheKey]bool{}
	var out []Node
	err = l.walk(fd, "", &out, maxNodes, maxHash, seen)
	for k := range l.cache {
		if !seen[k] {
			delete(l.cache, k)
		}
	}
	return out, err
}

func (l *LinuxFS) walk(dfd int, prefix string, out *[]Node, maxNodes int, maxHash int64, seen map[cacheKey]bool) error {
	dup, err := syscall.Dup(dfd)
	if err != nil {
		return err
	}
	d := os.NewFile(uintptr(dup), "dir")
	names, err := d.Readdirnames(-1)
	_ = d.Close() // cópia do descritor, só leitura
	if err != nil {
		return err
	}
	sort.Strings(names)
	for _, name := range names {
		if len(*out) >= maxNodes {
			return errors.New("heal: more entries than the budget")
		}
		rel := name
		if prefix != "" {
			rel = prefix + "/" + name
		}
		var st syscall.Stat_t
		if err := syscall.Lstat(procPath(dfd, name), &st); err != nil {
			continue // vanished between listing and stat
		}
		n := Node{Path: rel, Type: typeOf(&st), Size: st.Size, Mode: uint32(st.Mode) & 0o7777, UID: int(st.Uid), GID: int(st.Gid)}
		switch n.Type {
		case fim.TypeSymlink:
			n.Target, _ = os.Readlink(procPath(dfd, name))
		case fim.TypeDir:
			cfd, err := sysOpen(dfd, name, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
			if err != nil {
				n.Type = fim.TypeOther // swapped for something else: treated as not listed
				break
			}
			*out = append(*out, n)
			err = l.walk(cfd, rel, out, maxNodes, maxHash, seen)
			_ = syscall.Close(cfd) // só leitura
			if err != nil {
				return err
			}
			continue
		case fim.TypeFile:
			if n.Size <= maxHash {
				n.SHA256 = l.hashAt(dfd, name, maxHash, seen)
			}
		}
		*out = append(*out, n)
	}
	return nil
}

// hashAt opens the file without following a link and hashes it, reusing the
// previous hash while device, inode, size and both times are unchanged (a
// change of content always moves ctime, which only root can set back).
func (l *LinuxFS) hashAt(dfd int, name string, max int64, seen map[cacheKey]bool) string {
	fd, err := sysOpen(dfd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return ""
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() { _ = f.Close() }() // só leitura
	var st syscall.Stat_t
	if syscall.Fstat(fd, &st) != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG || st.Size > max {
		return ""
	}
	// Dev e Ino são uint64 no Stat_t de linux/amd64, 386, arm e arm64 (os alvos de build.sh), sem conversão.
	k := cacheKey{st.Dev, st.Ino, st.Size, st.Mtim.Nano(), st.Ctim.Nano()}
	seen[k] = true
	if h, ok := l.cache[k]; ok {
		return h
	}
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, max+1)); err != nil {
		return ""
	}
	s := hex.EncodeToString(h.Sum(nil))
	l.cache[k] = s
	return s
}

func (l *LinuxFS) now() time.Time {
	if l.Now != nil {
		return l.Now()
	}
	return time.Now()
}

// Quarantine implements FS (BK-N235): a rename into the quarantine directory
// and a record next to it; nothing is copied or deleted.
func (l *LinuxFS) Quarantine(root, rel string, rec Record) (string, error) {
	dfd, name, err := parent(root, rel)
	if err != nil {
		return "", err
	}
	defer func() { _ = syscall.Close(dfd) }() // diretório pai
	qfd, err := openDirAbs(l.QuarantineDir)
	if err != nil {
		return "", err
	}
	defer func() { _ = syscall.Close(qfd) }() // quarentena
	var st syscall.Stat_t
	if err := syscall.Lstat(procPath(dfd, name), &st); err != nil {
		return "", err
	}
	rec.Type, rec.Size, rec.Mode, rec.UID, rec.GID = typeOf(&st), st.Size, uint32(st.Mode)&0o7777, int(st.Uid), int(st.Gid)
	if rec.Type == fim.TypeSymlink {
		rec.Target, _ = os.Readlink(procPath(dfd, name))
	}
	q := QuarantineName(l.now(), atomic.AddUint64(&l.seq, 1), root, rel)
	if err := syscall.Renameat(dfd, name, qfd, q); err != nil {
		if err == syscall.EXDEV {
			return "", errors.New("heal: quarantine is on another file system; refusing to copy")
		}
		return "", err
	}
	b, _ := strictjson.Marshal(rec)
	rfd, err := sysOpen(qfd, q+".json", syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return q, err
	}
	f := os.NewFile(uintptr(rfd), q)
	_, werr := f.Write(append(b, '\n'))
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	return q, werr
}

func randomName() string {
	var b [8]byte
	_, _ = io.ReadFull(rand.Reader, b[:]) // crypto/rand não falha em Linux suportado
	return ".possessio-heal-" + hex.EncodeToString(b[:])
}

// WriteFile implements FS (BK-N237): a temporary file in the same directory,
// owner and mode set on the descriptor, synced, renamed over, then hashed
// again from disk.
func (l *LinuxFS) WriteFile(root, rel string, content io.Reader, sha string, mode uint32, uid, gid int) error {
	dfd, name, err := parent(root, rel)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(dfd) }() // diretório pai
	tmp := randomName()
	fd, err := sysOpen(dfd, tmp, syscall.O_WRONLY|syscall.O_CREAT|syscall.O_EXCL|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	h := sha256.New()
	_, cerr := io.Copy(io.MultiWriter(f, h), io.LimitReader(content, MaxCopyBytes+1))
	if cerr == nil && hex.EncodeToString(h.Sum(nil)) != sha {
		cerr = ErrVerify
	}
	if cerr == nil {
		cerr = syscall.Fchown(fd, uid, gid)
	}
	if cerr == nil {
		cerr = syscall.Fchmod(fd, mode&0o7777) // depois do chown, que limpa setuid
	}
	if cerr == nil {
		cerr = f.Sync()
	}
	if err := f.Close(); cerr == nil {
		cerr = err
	}
	if cerr == nil {
		cerr = syscall.Renameat(dfd, tmp, dfd, name)
	}
	if cerr != nil {
		_ = syscall.Unlinkat(dfd, tmp) // o temporário não fica na raiz
		return cerr
	}
	got := l.hashAt(dfd, name, MaxCopyBytes, map[cacheKey]bool{})
	if got != sha {
		return ErrVerify
	}
	return nil
}

// Mkdir implements FS.
func (l *LinuxFS) Mkdir(root, rel string, mode uint32, uid, gid int) error {
	dfd, name, err := parent(root, rel)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(dfd) }() // diretório pai
	if err := syscall.Mkdirat(dfd, name, 0o700); err != nil && err != syscall.EEXIST {
		return err
	}
	return setMetaAt(dfd, name, mode, uid, gid)
}

// Symlink implements FS: the link is created as a link, never followed.
func (l *LinuxFS) Symlink(root, rel, target string, uid, gid int) error {
	dfd, name, err := parent(root, rel)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(dfd) }() // diretório pai
	if err := os.Symlink(target, procPath(dfd, name)); err != nil {
		return err
	}
	return syscall.Fchownat(dfd, name, uid, gid, atSymlinkNofollow)
}

// SetMeta implements FS.
func (l *LinuxFS) SetMeta(root, rel string, mode uint32, uid, gid int) error {
	dfd, name, err := parent(root, rel)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(dfd) }() // diretório pai
	return setMetaAt(dfd, name, mode, uid, gid)
}

func setMetaAt(dfd int, name string, mode uint32, uid, gid int) error {
	fd, err := sysOpen(dfd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(fd) }() // só metadados
	if err := syscall.Fchown(fd, uid, gid); err != nil {
		return err
	}
	return syscall.Fchmod(fd, mode&0o7777)
}

// Read implements FS.
func (l *LinuxFS) Read(root, rel string, max int64) ([]byte, error) {
	dfd, name, err := parent(root, rel)
	if err != nil {
		return nil, err
	}
	defer func() { _ = syscall.Close(dfd) }() // diretório pai
	fd, err := sysOpen(dfd, name, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer func() { _ = f.Close() }() // só leitura
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil || st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return nil, errors.New("heal: not a regular file")
	}
	if st.Size > max {
		return nil, errors.New("heal: larger than the limit")
	}
	return io.ReadAll(io.LimitReader(f, max))
}

// PrepareQuarantine creates the quarantine (root-owned, 0700) when missing
// and checks it is a real directory on the same file system as every root
// (BK-N235).
func PrepareQuarantine(q string, roots []Root) error {
	if err := os.MkdirAll(q, 0o700); err != nil {
		return err
	}
	qfd, err := openDirAbs(q)
	if err != nil {
		return err
	}
	defer func() { _ = syscall.Close(qfd) }() // só leitura
	if err := syscall.Fchmod(qfd, 0o700); err != nil {
		return err
	}
	var qs syscall.Stat_t
	if err := syscall.Fstat(qfd, &qs); err != nil {
		return err
	}
	if qs.Uid != 0 && os.Geteuid() == 0 {
		return errors.New("heal: quarantine must be owned by root")
	}
	for _, r := range roots {
		rfd, err := openDirAbs(r.Path)
		if err != nil {
			return err
		}
		var rs syscall.Stat_t
		err = syscall.Fstat(rfd, &rs)
		_ = syscall.Close(rfd) // só leitura
		if err != nil {
			return err
		}
		if rs.Dev != qs.Dev {
			return errors.New("heal: quarantine and " + r.Path + " are on different file systems; a move must be a rename")
		}
	}
	return nil
}

// NewFS returns the Linux file system access with its quarantine.
func NewFS(quarantine string) (FS, error) { return &LinuxFS{QuarantineDir: quarantine}, nil }

// maxQuarantineRecords bounds one look into the quarantine.
const maxQuarantineRecords = 100000

// QuarantinedFiles implements FS: the records of moved regular files, by
// hash. Records are root-owned files of the 0700 quarantine; their content
// is still checked against the hash when read.
func (l *LinuxFS) QuarantinedFiles() (map[string]string, error) {
	qfd, err := openDirAbs(l.QuarantineDir)
	if err != nil {
		return nil, err
	}
	defer func() { _ = syscall.Close(qfd) }() // só leitura
	dup, err := syscall.Dup(qfd)
	if err != nil {
		return nil, err
	}
	d := os.NewFile(uintptr(dup), "quarantine")
	names, err := d.Readdirnames(maxQuarantineRecords * 2)
	_ = d.Close() // cópia do descritor, só leitura
	if err != nil && len(names) == 0 {
		return nil, err
	}
	out := map[string]string{}
	for _, n := range names {
		if !strings.HasSuffix(n, ".json") || len(out) >= maxQuarantineRecords {
			continue
		}
		fd, err := sysOpen(qfd, n, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
		if err != nil {
			continue
		}
		f := os.NewFile(uintptr(fd), n)
		b, _ := io.ReadAll(io.LimitReader(f, 64<<10))
		_ = f.Close() // só leitura
		var r Record
		if strictjson.Lenient(b, &r) == nil && r.Type == fim.TypeFile && validSHA(r.SHA256) {
			out[r.SHA256] = strings.TrimSuffix(n, ".json")
		}
	}
	return out, nil
}

// ReadQuarantined implements FS.
func (l *LinuxFS) ReadQuarantined(name string, max int64) ([]byte, error) {
	if strings.ContainsAny(name, "/\x00") || name == "" || name == "." || name == ".." {
		return nil, errors.New("heal: not a quarantine name")
	}
	return l.Read(l.QuarantineDir, name, max)
}
