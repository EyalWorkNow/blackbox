// Command bbauditverify verifies the Security Supervisor audit chain (sup.audit)
// independently of the supervisor. It needs a role with SELECT on sup.audit only
// (supervisor.RoleAuditor) and holds no key.
//
//	BLACKBOX_AUDIT_DSN=postgres://... bbauditverify [-anchor seq:hexhash]
//
// Exit 0 and the head on success; exit 1 on any integrity failure; exit 2 on usage errors.
// Keep the printed head outside the database: passing it back as -anchor later
// detects truncation or rollback below it.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/supervisor"
	"github.com/jackc/pgx/v5"
)

func main() {
	anchorFlag := flag.String("anchor", "", "previously exported head seq:hexhash")
	flag.Parse()
	dsn := os.Getenv("BLACKBOX_AUDIT_DSN")
	if dsn == "" {
		fmt.Fprintln(os.Stderr, "BLACKBOX_AUDIT_DSN not set")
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
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	conn, err := pgx.Connect(ctx, dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "connect:", err)
		os.Exit(1)
	}
	defer conn.Close(ctx)
	entries, err := supervisor.ReadAudit(ctx, conn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "read:", err)
		os.Exit(1)
	}
	head, err := supervisor.VerifyChain(entries, anchor)
	if err != nil {
		fmt.Fprintln(os.Stderr, "FAIL:", err)
		os.Exit(1)
	}
	fmt.Printf("OK %d entries, head %s\n", len(entries), head)
}
