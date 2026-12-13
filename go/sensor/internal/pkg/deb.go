// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package pkg

import (
	"archive/tar"
	"bytes"
	"fmt"
	"io"
	"strings"
)

// Deb writes a Debian binary package (ar with debian-binary,
// control.tar.gz and data.tar.gz), readable by dpkg since Debian 6. It carries no md5sums: dpkg >= 1.16.3
// generates the sums at unpack.
func Deb(w io.Writer, s Spec) error {
	a, err := s.check()
	if err != nil {
		return err
	}
	var data bytes.Buffer
	z := gz(&data, s.Time)
	tb := newTar(z, s.Time, tar.FormatGNU)
	tb.dir("./", 0o755)
	// Sem md5sums: o arquivo é opcional e o dpkg >= 1.16.3 (Debian 8, Ubuntu 14.04 em diante) gera as somas
	// no unpack (deb-md5sums(5)). Decisão do mantenedor em 2026-11-29: o pacote não leva MD5.
	var conf strings.Builder
	for _, f := range s.entries(true) {
		name := "." + f.Dst
		if f.Dir {
			tb.dir(name+"/", f.Mode)
		} else {
			tb.file(name, f.Mode, f.Body, nil)
			if f.Config {
				conf.WriteString(f.Dst + "\n")
			}
		}
	}
	if err := tb.finish(false); err != nil {
		return err
	}
	if err := z.Close(); err != nil {
		return err
	}

	var ctl bytes.Buffer
	desc := s.Summary
	for _, l := range strings.Split(strings.TrimSpace(s.Description), "\n") {
		if strings.TrimSpace(l) == "" {
			l = "."
		}
		desc += "\n " + l
	}
	fmt.Fprintf(&ctl, "Package: %s\nVersion: %s-%s\nArchitecture: %s\nMaintainer: %s\nInstalled-Size: %d\nSection: admin\nPriority: optional\nHomepage: %s\nDescription: %s\n",
		s.Name, s.Version, s.Release, a.Deb, s.Maintainer, (s.size()+1023)/1024, s.URL, desc)
	var control bytes.Buffer
	cz := gz(&control, s.Time)
	ct := newTar(cz, s.Time, tar.FormatGNU)
	ct.dir("./", 0o755)
	ct.file("./control", 0o644, ctl.Bytes(), nil)
	if conf.Len() > 0 {
		ct.file("./conffiles", 0o644, []byte(conf.String()), nil)
	}
	if s.PostInstall != "" {
		ct.file("./postinst", 0o755, []byte(s.PostInstall), nil)
	}
	if s.PreRemove != "" {
		ct.file("./prerm", 0o755, []byte(s.PreRemove), nil)
	}
	if err := ct.finish(false); err != nil {
		return err
	}
	if err := cz.Close(); err != nil {
		return err
	}

	if _, err := io.WriteString(w, "!<arch>\n"); err != nil {
		return err
	}
	mt := s.Time.Unix()
	for _, m := range []struct {
		name string
		body []byte
	}{{"debian-binary", []byte("2.0\n")}, {"control.tar.gz", control.Bytes()}, {"data.tar.gz", data.Bytes()}} {
		hdr := fmt.Sprintf("%-16s%-12d%-6d%-6d%-8s%-10d`\n", m.name, mt, 0, 0, "100644", len(m.body))
		if _, err := io.WriteString(w, hdr); err != nil {
			return err
		}
		if _, err := w.Write(m.body); err != nil {
			return err
		}
		if len(m.body)%2 == 1 {
			if _, err := w.Write([]byte("\n")); err != nil {
				return err
			}
		}
	}
	return nil
}
