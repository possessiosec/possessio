// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package discover

import (
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func w(t *testing.T, p, s string) {
	if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func snapshot(t *testing.T, dir string) map[string]string {
	m := map[string]string{}
	// Lido por os.DirFS: o caminho visitado e o lido são o mesmo, sem corrida entre o Walk e o ReadFile (G122).
	fsys := os.DirFS(dir)
	if err := fs.WalkDir(fsys, ".", func(rel string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		b, _ := fs.ReadFile(fsys, rel)
		m[filepath.Join(dir, rel)] = string(b) + info.ModTime().String()
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	return m
}

// NT-18 (BK-N30)
func TestNT18Nginx(t *testing.T) {
	d := t.TempDir()
	w(t, filepath.Join(d, "nginx.conf"), `
# root /commented/out;
http {
    access_log /var/log/nginx/access.log main;
    error_log  /var/log/nginx/error.log warn;
    include conf.d/*.conf;
}`)
	w(t, filepath.Join(d, "conf.d", "app.conf"), `
server {
    listen 80;
    root   "/srv/www/app";
    access_log off;
    access_log syslog:server=10.0.0.1;
    location /api { root /srv/www/api; }
}`)
	before := snapshot(t, d)
	p, err := Nginx(filepath.Join(d, "nginx.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.Roots, []string{"/srv/www/api", "/srv/www/app"}) {
		t.Fatalf("roots %v", p.Roots)
	}
	if !reflect.DeepEqual(p.Logs, []string{"/var/log/nginx/access.log", "/var/log/nginx/error.log"}) {
		t.Fatalf("logs %v", p.Logs)
	}
	if !reflect.DeepEqual(before, snapshot(t, d)) {
		t.Fatal("discovery changed a file")
	}
}

// NT-18 (BK-N30)
func TestNT18Apache(t *testing.T) {
	d := t.TempDir()
	w(t, filepath.Join(d, "conf", "httpd.conf"), `
ServerRoot "`+d+`"
DocumentRoot "/var/www/html"
ErrorLog logs/error_log
CustomLog "logs/access_log" combined
CustomLog "|/usr/sbin/rotatelogs /x 86400" common
IncludeOptional conf.d/*.conf
`)
	w(t, filepath.Join(d, "conf.d", "vhost.conf"), `
<VirtualHost *:80>
  DocumentRoot /var/www/shop
  CustomLog /var/log/httpd/shop_access.log combined
</VirtualHost>`)
	p, err := Apache(filepath.Join(d, "conf", "httpd.conf"))
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(p.Roots, []string{"/var/www/html", "/var/www/shop"}) {
		t.Fatalf("roots %v", p.Roots)
	}
	want := []string{filepath.Join(d, "logs", "access_log"), filepath.Join(d, "logs", "error_log"), "/var/log/httpd/shop_access.log"}
	if !reflect.DeepEqual(p.Logs, want) {
		t.Fatalf("logs %v want %v", p.Logs, want)
	}
}

func TestIncludeLoopTerminates(t *testing.T) {
	d := t.TempDir()
	w(t, filepath.Join(d, "a.conf"), "include b.conf;\nroot /a;")
	w(t, filepath.Join(d, "b.conf"), "include a.conf;\nroot /b;")
	p, err := Nginx(filepath.Join(d, "a.conf"))
	if err != nil || len(p.Roots) != 2 {
		t.Fatalf("got %v %v", p, err)
	}
}
