package db

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"
)

// Principal is the authenticated caller as the API verified it from the
// access token. It reaches the database only as a signed assertion
// (BindPrincipal), never as function parameters (migration 0102, R1).
type Principal struct {
	SubjectID     string // bb.subjects id (bb.resolve_subject)
	Email         string
	EmailVerified bool
	StepUp        bool // auth.StepUp satisfied
}

func bit(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// principalFor returns "p1.subject.hex(email).v.s.expiry.pid.xact.hmac", valid
// only inside the transaction running on backend pid that started at xact.
func (s Scoper) principalFor(p Principal, pid uint32, xact int64) (string, error) {
	if !uuidRe.MatchString(p.SubjectID) || len(p.Email) > 320 {
		return "", errors.New("principal: subject must be a canonical UUID, email <= 320 bytes")
	}
	if len(s.Key) < 32 || s.TTL <= 0 || pid == 0 || xact <= 0 {
		return "", errors.New("principal: scoper not configured or invalid binding")
	}
	now := time.Now
	if s.Now != nil {
		now = s.Now
	}
	msg := "p1." + p.SubjectID + "." + hex.EncodeToString([]byte(p.Email)) + "." + bit(p.EmailVerified) + "." + bit(p.StepUp) +
		"." + strconv.FormatInt(now().Add(s.TTL).Unix(), 10) + "." + strconv.FormatUint(uint64(pid), 10) + "." + strconv.FormatInt(xact, 10)
	m := hmac.New(sha256.New, s.Key)
	m.Write([]byte("bb-principal-v1|" + msg))
	return msg + "." + hex.EncodeToString(m.Sum(nil)), nil
}

// BindPrincipal sets the signed principal assertion for the current
// transaction (bb.principal, transaction-local). pool.subject_tenant_ids and
// pool.redeem_invitation read the caller's identity only from it.
func (s Scoper) BindPrincipal(ctx context.Context, tx pgx.Tx, p Principal) error {
	var pid uint32
	var xs int64
	if err := tx.QueryRow(ctx, bindingSQL).Scan(&pid, &xs); err != nil {
		return err
	}
	tok, err := s.principalFor(p, pid, xs)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `SELECT set_config('bb.principal', $1, true)`, tok)
	return err
}

// BindTenant scopes an already open transaction to tenantID, exactly as
// InTenant does for a new one (token bound to this backend and transaction).
// For a transaction that learns its tenant from the database itself (the
// invitation redemption); tenantID must come from the database, never from a
// client.
func (s Scoper) BindTenant(ctx context.Context, tx pgx.Tx, tenantID string) error {
	var pid uint32
	var xs int64
	if err := tx.QueryRow(ctx, bindingSQL).Scan(&pid, &xs); err != nil {
		return err
	}
	tok, err := s.tokenFor(tenantID, pid, xs)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `SELECT set_config('bb.scope', $1, true)`, tok)
	return err
}

// CheckTx validates one tracked change under the target's row lock without
// recording anything (bb.apply_entry mode 'check'). Callers with several
// changes check all of them first, then OpTx each, so nothing fallible but
// the ledger itself runs after the first append.
func (l Lifecycle) CheckTx(ctx context.Context, tx pgx.Tx, kind, target, detail string) (string, error) {
	var res string
	err := tx.QueryRow(ctx, `SELECT bb.apply_entry(NULL, $1, $2, $3, NULL, NULL, 'check')`, kind, target, detail).Scan(&res)
	return res, mapLifecycleErr(err)
}
