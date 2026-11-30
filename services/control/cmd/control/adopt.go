package main

import (
	"bufio"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Upgrade tooling (DATA-05/DATA-06): rows that existed before migrations 0006
// (grants) and 0009 (memberships) are not effective until adopted into the
// revocation ledger. Operator commands, owner credentials, never served:
//
//	control adopt -kind membership|grant -tenant <uuid> -list <file>
//	control close-adoption -kind membership|grant -tenant <uuid>
//
// The list is a REVIEWED file of ids, one per line ('#' comments). Runbook:
// docs/ops/upgrade-adoption.md.

var canonID = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// ownerLifecycle connects as the schema owner (privileged path) with the
// ledger writer credentials.
func ownerLifecycle(ctx context.Context, lookup func(string) (string, bool)) (db.Lifecycle, func(), error) {
	get := envGetter(lookup)
	dsn, err1 := get("BLACKBOX_PG_OWNER_DSN")
	kf, err2 := get("BLACKBOX_SCOPE_KEY_FILE")
	ldsn, err3 := get("BLACKBOX_LEDGER_DSN")
	if err := errors.Join(err1, err2, err3); err != nil {
		return db.Lifecycle{}, nil, err
	}
	key, err := readKey(kf)
	if err != nil {
		return db.Lifecycle{}, nil, err
	}
	p, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return db.Lifecycle{}, nil, err
	}
	lp, err := pgxpool.New(ctx, ldsn)
	if err != nil {
		p.Close()
		return db.Lifecycle{}, nil, err
	}
	l := db.Lifecycle{Sc: db.Scoper{Key: key, TTL: 30 * time.Second}, Pool: p, Ledger: ledger.Store{Pool: lp}}
	return l, func() { p.Close(); lp.Close() }, nil
}

func kindAndTenant(fs *flag.FlagSet, args []string) (kind, tenant string, err error) {
	fs.SetOutput(io.Discard)
	k := fs.String("kind", "", "membership | grant")
	t := fs.String("tenant", "", "tenant id")
	if err := fs.Parse(args); err != nil {
		return "", "", err
	}
	if *k != "membership" && *k != "grant" {
		return "", "", errors.New("-kind must be membership or grant")
	}
	if !canonID.MatchString(*t) {
		return "", "", errors.New("-tenant must be a canonical lowercase UUID")
	}
	return *k, *t, nil
}

func readIDList(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var ids []string
	sc := bufio.NewScanner(f)
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = strings.TrimSpace(line[:i])
		}
		if line == "" {
			continue
		}
		if !canonID.MatchString(line) {
			return nil, fmt.Errorf("%s:%d: not a canonical lowercase UUID", path, n)
		}
		ids = append(ids, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(ids) == 0 {
		return nil, errors.New("the list is empty")
	}
	return ids, nil
}

func adoptCmd(ctx context.Context, args []string, lookup func(string) (string, bool), out io.Writer) error {
	fs := flag.NewFlagSet("adopt", flag.ContinueOnError)
	list := fs.String("list", "", "file of reviewed ids")
	kind, tenant, err := kindAndTenant(fs, args)
	if err != nil {
		return err
	}
	ids, err := readIDList(*list)
	if err != nil {
		return err
	}
	l, done, err := ownerLifecycle(ctx, lookup)
	if err != nil {
		return err
	}
	defer done()
	failed := 0
	for _, id := range ids {
		var res string
		if kind == "membership" {
			res, err = l.AdoptMembership(ctx, tenant, id)
		} else {
			res, err = l.AdoptGrant(ctx, tenant, id)
		}
		if err != nil {
			failed++
			fmt.Fprintf(out, "FAILED %s %s: %v\n", kind, id, err)
			continue
		}
		fmt.Fprintf(out, "adopted %s %s (%s)\n", kind, id, res)
	}
	if failed > 0 {
		return fmt.Errorf("%d of %d %s adoptions failed", failed, len(ids), kind)
	}
	return nil
}

func closeAdoptionCmd(ctx context.Context, args []string, lookup func(string) (string, bool), out io.Writer) error {
	kind, tenant, err := kindAndTenant(flag.NewFlagSet("close-adoption", flag.ContinueOnError), args)
	if err != nil {
		return err
	}
	l, done, err := ownerLifecycle(ctx, lookup)
	if err != nil {
		return err
	}
	defer done()
	var res string
	if kind == "membership" {
		res, err = l.CloseMembershipAdoption(ctx, tenant)
	} else {
		res, err = l.CloseAdoption(ctx, tenant)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(out, "%s adoption closed for tenant %s (%s)\n", kind, tenant, res)
	return nil
}
