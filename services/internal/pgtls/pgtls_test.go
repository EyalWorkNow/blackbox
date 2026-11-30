package pgtls

import (
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

func TestVerifyFull(t *testing.T) {
	for dsn, ok := range map[string]bool{
		"postgres://u@db.example:5432/x?sslmode=verify-full":                              true,
		"host=db.example user=u dbname=x sslmode=verify-full":                             true,
		"postgres://u@db.example/x":                                                       false, // default prefer
		"postgres://u@db.example/x?sslmode=require":                                       false,
		"postgres://u@db.example/x?sslmode=verify-ca":                                     false,
		"postgres://u@db.example/x?sslmode=disable":                                       false,
		"postgres://u@db.example/x?sslmode=prefer":                                        false,
		"postgres://u@db.example/x?sslmode=allow":                                         false,
		"postgres://u@db.example/x?sslmode=verify-full&sslmode=disable":                   false, // reviewer bypass
		"postgres://u@db.example/x?sslmode=disable&sslmode=verify-full":                   false,
		"host=db.example user=u application_name=sslmode=verify-full":                     false, // reviewer bypass
		"host=db.example user=u application_name='x sslmode=verify-full' sslmode=disable": false,
		"postgres://u@db.example/x?application_name=sslmode%3Dverify-full":                false,
		"host=/var/run/postgresql user=u sslmode=verify-full":                             false, // unix socket: no TLS
		"postgres://u@db1.example,db2.example/x?sslmode=verify-full":                      true,
		"not a dsn %%%": false,
	} {
		if err := VerifyFull(dsn); (err == nil) != ok {
			t.Errorf("%q: ok=%v err=%v", dsn, ok, err)
		}
	}
}

// Defence in depth: a verified primary with an unverified fallback is refused
// (pgx does not produce this from a single sslmode, so build it directly).
func TestFallbackMustVerify(t *testing.T) {
	pc, err := pgconn.ParseConfig("postgres://u@db1.example,db2.example/x?sslmode=verify-full")
	if err != nil || check(pc) != nil || len(pc.Fallbacks) == 0 {
		t.Fatalf("setup: %v %v", err, pc)
	}
	pc.Fallbacks = append(pc.Fallbacks, &pgconn.FallbackConfig{Host: "db3.example", Port: 5432})
	if check(pc) == nil {
		t.Fatal("plaintext fallback accepted")
	}
}
