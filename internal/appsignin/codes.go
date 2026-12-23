package appsignin

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"sync"
	"time"
)

// codeTTL is how long the app has to spend a code. The app is waiting for
// it, so the gap is the time the operating system takes to hand a link over.
const codeTTL = 2 * time.Minute

// grant is what a code stands for.
type grant struct {
	userID      int64
	challenge   string
	redirectURI string
	expiresAt   time.Time
}

// codes holds the codes that have been issued and not yet spent. They are
// in memory: a restart loses at most two minutes of them, and the member
// presses the button again.
type codes struct {
	mu  sync.Mutex
	m   map[string]grant
	now func() time.Time
}

func newCodes(now func() time.Time) *codes {
	if now == nil {
		now = time.Now
	}
	return &codes{m: make(map[string]grant), now: now}
}

// mint issues a code for g.
func (c *codes) mint(g grant) (string, error) {
	var b [32]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("appsignin: crypto/rand: %w", err)
	}
	code := base64.RawURLEncoding.EncodeToString(b[:])

	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	for k, old := range c.m {
		if !now.Before(old.expiresAt) {
			delete(c.m, k)
		}
	}
	g.expiresAt = now.Add(codeTTL)
	c.m[code] = g
	return code, nil
}

// spend returns what code stands for and forgets it, so that a second try
// with the same code fails whatever the first one came to.
func (c *codes) spend(code string) (grant, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	g, ok := c.m[code]
	if !ok {
		return grant{}, false
	}
	delete(c.m, code)
	if !c.now().Before(g.expiresAt) {
		return grant{}, false
	}
	return g, true
}
