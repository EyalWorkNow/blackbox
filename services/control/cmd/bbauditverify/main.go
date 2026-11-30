// Command bbauditverify verifies the Security Supervisor audit chains (sup.audit,
// one chain per tenant) independently of the supervisor, and the approver
// signature inside every 'approve' event. It needs a role with SELECT on
// sup.audit and sup.approver_keys only (supervisor.RoleAuditor) and holds no key.
//
//	BLACKBOX_AUDIT_DSN=postgres://... bbauditverify [-tenant UUID -anchor seq:hexhash]
//
// Exit 0 and one head per tenant on success; exit 1 on any integrity failure;
// exit 2 on usage errors. Keep the printed heads outside the database: passing
// one back as -anchor later detects truncation or rollback below it.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/supervisor"
	"github.com/jackc/pgx/v5"
)

func main() {
	tenant := flag.String("tenant", "", "tenant whose chain -anchor refers to")
	anchorFlag := flag.String("anchor", "", "previously exported head seq:hexhash of -tenant")
	flag.Parse()
	dsn := os.Getenv("BLACKBOX_AUDIT_DSN")
	if dsn == "" || (*anchorFlag != "") != (*tenant != "") {
		fmt.Fprintln(os.Stderr, "BLACKBOX_AUDIT_DSN must be set; -anchor and -tenant go together")
		os.Exit(2)
	}
	var anchor *supervisor.Head
	if *anchorFlag != "" {
		h, err := supervisor.ParseHead(*anchorFlag)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		anchor = &h
	}
	fail := func(f string, a ...any) { fmt.Fprintf(os.Stderr, "FAIL: "+f+"\n", a...); os.Exit(1) }
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		fail("connect: %v", err)
	}
	defer conn.Close(ctx)
	entries, err := supervisor.ReadAudit(ctx, conn)
	if err != nil {
		fail("read: %v", err)
	}
	keys, err := supervisor.ReadApproverKeys(ctx, conn)
	if err != nil {
		fail("read approver keys: %v", err)
	}
	chains := supervisor.SplitByTenant(entries)
	if anchor != nil && chains[*tenant] == nil {
		fail("tenant %s has no audit chain, anchor is at %d (deleted or rolled back)", *tenant, anchor.Seq)
	}
	ids := make([]string, 0, len(chains))
	for t := range chains {
		ids = append(ids, t)
	}
	sort.Strings(ids)
	for _, t := range ids {
		var a *supervisor.Head
		if t == *tenant {
			a = anchor
		}
		head, err := supervisor.VerifyChain(chains[t], a)
		if err != nil {
			fail("tenant %s: %v", t, err)
		}
		if err := supervisor.VerifyApprovals(chains[t], keys); err != nil {
			fail("%v", err)
		}
		fmt.Printf("OK tenant %s: %d entries, head %s\n", t, len(chains[t]), head)
	}
}
