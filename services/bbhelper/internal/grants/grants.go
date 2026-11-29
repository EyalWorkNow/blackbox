// Package grants is the BLACKBOX key-release authorization store of the dev slice: which
// subject may obtain keys for which tenant. Revocation is a recorded state change (never a
// silent delete). The slice persists to one JSON file written atomically; the product
// moves this to the control-plane database (POLICY-02, owned by workstream A).
package grants

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Grant is one subject→tenant authorization.
type Grant struct {
	Subject   string     `json:"subject"`
	Tenant    string     `json:"tenant"`
	CreatedAt time.Time  `json:"created_at"`
	RevokedAt *time.Time `json:"revoked_at,omitempty"`
}

// Store is safe for concurrent use.
type Store struct {
	mu     sync.Mutex
	path   string
	grants []Grant
}

// Open loads path (a missing file is an empty store).
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, errors.New("grants path required")
	}
	s := &Store{path: path}
	b, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	if err := json.Unmarshal(b, &s.grants); err != nil {
		return nil, errors.New("grants file corrupt")
	}
	return s, nil
}

func (s *Store) persist() error {
	b, err := json.MarshalIndent(s.grants, "", " ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(s.path), ".grants-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), s.path)
}

// Allowed is the revocation-aware key-release check: true only for an active grant.
func (s *Store) Allowed(subject, tenant string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.grants {
		if g.Subject == subject && g.Tenant == tenant && g.RevokedAt == nil {
			return true
		}
	}
	return false
}

// Grant adds an active grant (idempotent). It reports whether a new grant was created.
func (s *Store) Grant(subject, tenant string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, g := range s.grants {
		if g.Subject == subject && g.Tenant == tenant && g.RevokedAt == nil {
			return false, nil
		}
	}
	s.grants = append(s.grants, Grant{Subject: subject, Tenant: tenant, CreatedAt: time.Now().UTC()})
	return true, s.persist()
}

// Revoke marks every active grant for subject on tenant revoked and returns how many.
func (s *Store) Revoke(subject, tenant string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	now := time.Now().UTC()
	for i := range s.grants {
		g := &s.grants[i]
		if g.Subject == subject && g.Tenant == tenant && g.RevokedAt == nil {
			g.RevokedAt = &now
			n++
		}
	}
	if n == 0 {
		return 0, nil
	}
	return n, s.persist()
}
