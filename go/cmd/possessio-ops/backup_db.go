// Copyright 2026 Under Protection
// SPDX-License-Identifier: AGPL-3.0-only

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"

	"possessiosec.com/possessio/go/backup"
)

// The database is reached inside its own container, as the postgres account
// over the local socket (peer): no password travels and no port is opened.
const dbTimeout = 10 * time.Minute

var (
	containerRe = regexp.MustCompile(`^[0-9a-f]{12,64}$`)
	dbNameRe    = regexp.MustCompile(`^[a-z_][a-z0-9_]{0,62}$`)
	scramRe     = regexp.MustCompile(`(SCRAM-SHA-256\$|md5)[^\s'"]+`)
	componentRe = regexp.MustCompile(`^[a-z][a-z0-9-]{0,30}$`)
)

// limited keeps up to max bytes and remembers that there were more.
type limited struct {
	b    bytes.Buffer
	max  int
	over bool
}

func (l *limited) Write(p []byte) (int, error) {
	if l.b.Len()+len(p) > l.max {
		l.over = true
		return 0, backup.ErrDumpLimit
	}
	return l.b.Write(p)
}

// dbScript is every command run against the database. The text is constant and
// the values reach it only as quoted variables, already checked by a pattern.
const dbScript = `set -eu
pg() { docker exec -u 70:70 "$PG_ID" "$@"; }
load() { docker exec -i -u 70:70 "$PG_ID" psql -X -q -v ON_ERROR_STOP=1 -v VERBOSITY=terse -v SHOW_CONTEXT=never -h /var/run/postgresql -U postgres "$@"; }
case "$PG_OP" in
  find) docker ps -q --no-trunc --filter "label=possessio.component=$PG_NAME" --filter status=running ;;
  names) pg psql -X -h /var/run/postgresql -U postgres -d postgres -Atc "SELECT datname FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres' ORDER BY 1" ;;
  roles) pg pg_dumpall -h /var/run/postgresql -U postgres --roles-only ;;
  dump) pg pg_dump -h /var/run/postgresql -U postgres --clean --if-exists -d "$PG_NAME" ;;
  exists) load -d postgres -Atc "SELECT count(*) FROM pg_database WHERE datname = '$PG_NAME'" ;;
  create) load -d postgres -c "CREATE DATABASE \"$PG_NAME\"" ;;
  filled) load -d "$PG_NAME" -Atc "SELECT count(*) FROM pg_catalog.pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema') AND pg_catalog.query_to_xml(pg_catalog.format('SELECT 1 AS r FROM %I.%I LIMIT 1', schemaname, tablename), false, true, '')::text LIKE '%<r>%'" ;;
  drop) load -d postgres -c "DROP DATABASE IF EXISTS \"$PG_NAME\"" ;;
  load) load -d "$PG_NAME" -1 -o /dev/null ;;
esac`

func docker(ctx context.Context, in io.Reader, max int, op, id, name string) ([]byte, error) {
	c := exec.CommandContext(ctx, "sh", "-c", dbScript)
	c.Env = append(os.Environ(), "PG_OP="+op, "PG_ID="+id, "PG_NAME="+name)
	out, errb := limited{max: max}, limited{max: 64 << 10}
	c.Stdin, c.Stdout, c.Stderr = in, &out, &errb
	err := c.Run()
	if out.over {
		return nil, backup.ErrDumpLimit
	}
	if err != nil {
		// O erro vai para o journal: nada de comando repetido nem de senha, mesmo cifrada.
		m := scramRe.ReplaceAllString(strings.TrimSpace(errb.b.String()), "SCRAM-…")
		if len(m) > 400 {
			m = m[:400]
		}
		return nil, fmt.Errorf("docker, %s: %w: %s", op, err, m)
	}
	return out.b.Bytes(), nil
}

func dbContainer(ctx context.Context, component string) (string, error) {
	if !componentRe.MatchString(component) {
		return "", errors.New("component name")
	}
	b, err := docker(ctx, nil, 64<<10, "find", "", component)
	if err != nil {
		return "", err
	}
	ids := strings.Fields(string(b))
	if len(ids) != 1 || !containerRe.MatchString(ids[0]) {
		return "", fmt.Errorf("o banco não está de pé (%d contêineres)", len(ids))
	}
	return ids[0], nil
}

func dumpDatabases(component string) ([]backup.Dump, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
	defer cancel()
	id, err := dbContainer(ctx, component)
	if err != nil {
		return nil, err
	}
	names, err := docker(ctx, nil, 64<<10, "names", id, "")
	if err != nil {
		return nil, err
	}
	roles, err := docker(ctx, nil, 1<<20, "roles", id, "")
	if err != nil {
		return nil, err
	}
	out := []backup.Dump{{SQL: roles}}
	left := backup.MaxDump - len(roles)
	for _, n := range strings.Fields(string(names)) {
		if !dbNameRe.MatchString(n) {
			return nil, fmt.Errorf("nome de banco %q", n)
		}
		b, err := docker(ctx, nil, left, "dump", id, n)
		if err != nil {
			return nil, err
		}
		left -= len(b)
		out = append(out, backup.Dump{Name: n, SQL: b})
	}
	if len(out) == 1 {
		return out, backup.ErrNoDatabase
	}
	return out, nil
}

// liveDB is the stack's database, for a restore.
type liveDB struct{ component string }

func (l liveDB) Dump() ([]backup.Dump, error) { return dumpDatabases(l.component) }

func (l liveDB) run(op, name string, in io.Reader) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), dbTimeout)
	defer cancel()
	id, err := dbContainer(ctx, l.component)
	if err != nil {
		return "", err
	}
	if !dbNameRe.MatchString(name) {
		return "", fmt.Errorf("nome de banco %q", name)
	}
	b, err := docker(ctx, in, 1<<20, op, id, name)
	return strings.TrimSpace(string(b)), err
}

// emptyDB runs in the transaction of the load: a table created after the copy
// would otherwise stay, with its devices.
const emptyDB = `SET client_min_messages = warning;
DO $possessio$
DECLARE s name;
BEGIN
  FOR s IN SELECT nspname FROM pg_catalog.pg_namespace WHERE nspname !~ '^pg_' AND nspname <> 'information_schema' LOOP
    EXECUTE pg_catalog.format('DROP SCHEMA %I CASCADE', s);
  END LOOP;
  CREATE SCHEMA public;
  COMMENT ON SCHEMA public IS 'standard public schema';
  IF pg_catalog.current_setting('server_version_num')::int >= 150000 THEN
    ALTER SCHEMA public OWNER TO pg_database_owner;
    GRANT USAGE ON SCHEMA public TO PUBLIC;
  ELSE
    GRANT ALL ON SCHEMA public TO PUBLIC;
  END IF;
END $possessio$;
`

func (l liveDB) Load(d backup.Dump) (bool, error) {
	if d.Name == "" {
		if _, err := l.run("load", "postgres", bytes.NewReader(d.SQL)); err != nil {
			return false, fmt.Errorf("as contas do banco ficaram como estavam: %w", err)
		}
		return false, nil
	}
	have, err := l.run("exists", d.Name, nil)
	if err != nil {
		return false, err
	}
	created := have == "0"
	if created {
		if _, err := l.run("create", d.Name, nil); err != nil {
			return false, err
		}
	}
	if _, err := l.run("load", d.Name, io.MultiReader(strings.NewReader(emptyDB), bytes.NewReader(d.SQL))); err != nil {
		err = fmt.Errorf("o banco %s ficou como estava: %w", d.Name, err)
		if created {
			err = errors.Join(err, l.Drop(d.Name))
		}
		return false, err
	}
	return created, nil
}

func (l liveDB) Drop(name string) error {
	_, err := l.run("drop", name, nil)
	return err
}

// lost says whether the database answers and has nothing of what the copy
// brings: no row in any table, as after a new installation. When it does not answer, nobody knows.
func (l liveDB) lost(names []string) bool {
	for _, n := range names {
		have, err := l.run("exists", n, nil)
		if err != nil {
			return false
		}
		if have == "0" {
			continue
		}
		if t, err := l.run("filled", n, nil); err != nil || t != "0" {
			return false
		}
	}
	return len(names) > 0
}
