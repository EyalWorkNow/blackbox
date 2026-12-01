package main

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"regexp"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

var slugRe = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{1,62}$`)

// tenantCreate: `control tenant-create` creates one Data Pool tenant (company) with its "main"
// workspace and its OWNER membership through the revocation ledger (DATA-06), bound to the person
// (issuer, subject), then closes both adoption windows (a new tenant has no legacy rows).
// Operator command standing in for tenant self-service (deploy/pilot). Prints the tenant id.
func tenantCreate(ctx context.Context, lookup func(string) (string, bool)) (string, error) {
	get := envGetter(lookup)
	dsn, err1 := get("BLACKBOX_PG_OWNER_DSN")
	kf, err2 := get("BLACKBOX_SCOPE_KEY_FILE")
	ldsn, err3 := get("BLACKBOX_LEDGER_DSN")
	slug, err4 := get("BLACKBOX_TENANT_SLUG")
	iss, err5 := get("BLACKBOX_MEMBER_ISSUER")
	sub, err6 := get("BLACKBOX_MEMBER_SUBJECT")
	if err := errors.Join(err1, err2, err3, err4, err5, err6); err != nil {
		return "", err
	}
	if !slugRe.MatchString(slug) {
		return "", errors.New("BLACKBOX_TENANT_SLUG must be 2-63 characters: a-z, 0-9, -")
	}
	name, _ := lookup("BLACKBOX_MEMBER_DISPLAY_NAME")
	key, err := readKey(kf)
	if err != nil {
		return "", err
	}
	p, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return "", err
	}
	defer p.Close()
	lp, err := pgxpool.New(ctx, ldsn)
	if err != nil {
		return "", err
	}
	defer lp.Close()
	sc := db.Scoper{Key: key, TTL: 30 * time.Second}
	l := db.Lifecycle{Sc: sc, Pool: p, Ledger: ledger.Store{Pool: lp}}
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	b[6], b[8] = b[6]&0x0f|0x40, b[8]&0x3f|0x80
	tid := fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
	var mem string
	err = sc.InTenant(ctx, p, tid, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO bb.tenants(id, slug, product) VALUES ($1, $2, 'data_pool')`, tid, slug); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, `INSERT INTO bb.workspaces(tenant_id, name) VALUES ($1, 'main')`, tid); err != nil {
			return err
		}
		var err error
		mem, err = l.CreateMembershipTx(ctx, tx, tid, db.MembershipSpec{Issuer: iss, Subject: sub, Role: "owner", DisplayName: name})
		return err
	})
	if err != nil {
		// The membership.create entry may be in the ledger while the transaction did not commit: record its
		// removal so it can never become effective (as the API handlers do).
		if mem != "" {
			if aerr := l.AbandonMembership(context.WithoutCancel(ctx), tid, mem); aerr != nil {
				return "", fmt.Errorf("%w; abandoning membership %s in the ledger FAILED (%v): its create entry stays in the ledger; record its removal before retrying", err, mem, aerr)
			}
			return "", fmt.Errorf("%w; membership %s abandoned in the ledger", err, mem)
		}
		return "", err
	}
	if _, err := l.CloseAdoption(ctx, tid); err != nil {
		return tid, fmt.Errorf("tenant %s created; closing grant adoption failed: %w; finish it with: control close-adoption -kind grant -tenant %s", tid, err, tid)
	}
	if _, err := l.CloseMembershipAdoption(ctx, tid); err != nil {
		return tid, fmt.Errorf("tenant %s created; closing membership adoption failed: %w; finish it with: control close-adoption -kind membership -tenant %s", tid, err, tid)
	}
	return tid, nil
}
