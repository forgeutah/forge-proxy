package linkkeys

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	regularrp "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go"
	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"

	"github.com/forgeutah/forge-proxy/internal/config"
)

var (
	pinA = strings.Repeat("a1", 32)
	pinB = strings.Repeat("b2", 32)
	pinC = strings.Repeat("c3", 32)
)

func TestLookupPins(t *testing.T) {
	cases := map[string]struct {
		txt  []string
		want []string
	}{
		"three keys":            {[]string{"v=lk1 fp=" + pinA + " fp=" + pinB + " fp=" + pinC}, []string{pinA, pinB, pinC}},
		"uppercase, duplicates": {[]string{"v=lk1 fp=" + strings.ToUpper(pinA) + " fp=" + pinA}, []string{pinA}},
		"other fields ignored":  {[]string{"v=lk1 api=https://x.example fp=" + pinA}, []string{pinA}},
		"other records ignored": {[]string{"v=spf1 -all", "v=lk1 fp=" + pinA}, []string{pinA}},
		"split across records":  {[]string{"v=lk1 fp=" + pinA, "v=lk1 fp=" + pinB}, []string{pinA, pinB}},
		"malformed fp skipped":  {[]string{"v=lk1 fp=abc fp=" + pinA + " fp=" + pinB + "zz"}, []string{pinA}},
		"another version":       {[]string{"v=lk2 fp=" + pinA}, nil},
		"fp without the tag":    {[]string{"fp=" + pinA}, nil},
		"no fingerprints":       {[]string{"v=lk1 api=https://x.example"}, nil},
		"no record":             {nil, nil},
	}
	for name, tc := range cases {
		dns := fakeDNS{}
		if tc.txt != nil {
			dns["_linkkeys.forgeutah.tech"] = tc.txt
		}
		got, err := lookupPins(context.Background(), dns, "forgeutah.tech")
		if strings.Join(got, ",") != strings.Join(tc.want, ",") {
			t.Errorf("%s: pins = %v, want %v", name, got, tc.want)
		}
		// No pins is an error, never an empty set to connect with.
		if (err != nil) != (tc.want == nil) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

// countingDNS is a fakeDNS that counts lookups and can be made to fail.
type countingDNS struct {
	txt     []string
	fail    bool
	lookups int
}

func (d *countingDNS) LookupTXT(context.Context, string) ([]string, error) {
	d.lookups++
	if d.fail {
		return nil, errors.New("servfail")
	}
	return d.txt, nil
}

func newDNSPinned(dns *countingDNS, now *time.Time) *dnsPinned {
	return &dnsPinned{
		lk:  &config.LinkKeys{RPDomain: "forgeutah.tech", RPAddr: "127.0.0.1:1", RPAPIKey: "k"},
		dns: dns,
		now: func() time.Time { return *now },
	}
}

func TestDNSPinned_ReadsOnceThenAgainWhenDue(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	dns := &countingDNS{txt: []string{"v=lk1 fp=" + pinA}}
	d := newDNSPinned(dns, &now)

	t1, pins, err := d.transport(ctx, false)
	if err != nil || len(pins) != 1 || pins[0] != pinA {
		t.Fatalf("first: %v, %v", pins, err)
	}
	now = now.Add(pinTTL - time.Second)
	if t2, _, _ := d.transport(ctx, false); t2 != t1 || dns.lookups != 1 {
		t.Fatalf("inside the TTL: lookups = %d, want 1 and the same transport", dns.lookups)
	}

	// Due, and unchanged: read again, same transport.
	now = now.Add(2 * time.Second)
	if t2, _, _ := d.transport(ctx, false); t2 != t1 || dns.lookups != 2 {
		t.Fatalf("after the TTL: lookups = %d, want 2 and the same transport", dns.lookups)
	}

	// Due, and rotated: a key dropped from DNS stops being accepted.
	dns.txt = []string{"v=lk1 fp=" + pinB}
	now = now.Add(pinTTL)
	t3, pins, err := d.transport(ctx, false)
	if err != nil || t3 == t1 || len(pins) != 1 || pins[0] != pinB {
		t.Fatalf("after rotation: pins = %v, %v; want only the new key on a new transport", pins, err)
	}
}

func TestDNSPinned_DNSDown(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	dns := &countingDNS{fail: true}
	d := newDNSPinned(dns, &now)

	// Nothing in hand: nothing to connect with.
	if _, _, err := d.transport(ctx, false); err == nil {
		t.Fatal("no pins and no DNS: want an error")
	}

	dns.fail, dns.txt = false, []string{"v=lk1 fp=" + pinA}
	t1, _, err := d.transport(ctx, false)
	if err != nil {
		t.Fatal(err)
	}
	// Pins in hand: a failed re-read keeps them, and is not retried on
	// every request.
	dns.fail = true
	now = now.Add(pinTTL + time.Second)
	before := dns.lookups
	for range 3 {
		if t2, pins, err := d.transport(ctx, false); err != nil || t2 != t1 || pins[0] != pinA {
			t.Fatalf("DNS down with pins in hand: %v, %v", pins, err)
		}
	}
	if dns.lookups != before+1 {
		t.Errorf("lookups while down = %d, want 1", dns.lookups-before)
	}
	// A record that now publishes nothing is treated the same way: it
	// does not empty the set.
	dns.fail, dns.txt = false, []string{"v=lk1"}
	now = now.Add(pinTTL + time.Second)
	if _, pins, err := d.transport(ctx, false); err != nil || len(pins) != 1 {
		t.Errorf("empty record: pins = %v, %v", pins, err)
	}
}

// The server proving a key outside the pins may mean the domain rotated
// since they were read. DNS is asked again, and the call repeated only if
// the answer changed.
func TestDNSPinned_RetriesOnceAfterRotation(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	refused := &regularrp.ChannelBindingError{Detail: "key is not in the pinned fingerprint set"}

	t.Run("rotated", func(t *testing.T) {
		dns := &countingDNS{txt: []string{"v=lk1 fp=" + pinA}}
		d := newDNSPinned(dns, &now)
		var seen []api.Transport
		err := d.do(ctx, func(tr api.Transport) error {
			seen = append(seen, tr)
			if len(seen) == 1 {
				dns.txt = []string{"v=lk1 fp=" + pinA + " fp=" + pinB}
				return refused
			}
			return nil
		})
		if err != nil || len(seen) != 2 || seen[0] == seen[1] {
			t.Fatalf("err = %v, calls = %d; want a second call on a new transport", err, len(seen))
		}
	})

	t.Run("not rotated", func(t *testing.T) {
		dns := &countingDNS{txt: []string{"v=lk1 fp=" + pinA}}
		d := newDNSPinned(dns, &now)
		calls := 0
		err := d.do(ctx, func(api.Transport) error { calls++; return refused })
		if !errors.Is(err, error(refused)) || calls != 1 {
			t.Fatalf("err = %v, calls = %d; want the refusal after one call", err, calls)
		}
		if dns.lookups != 2 {
			t.Errorf("lookups = %d, want the one re-read", dns.lookups)
		}
	})

	t.Run("still refused after rotation", func(t *testing.T) {
		dns := &countingDNS{txt: []string{"v=lk1 fp=" + pinA}}
		d := newDNSPinned(dns, &now)
		calls := 0
		err := d.do(ctx, func(api.Transport) error {
			calls++
			dns.txt = []string{"v=lk1 fp=" + pinB}
			return refused
		})
		if err == nil || calls != 2 {
			t.Fatalf("err = %v, calls = %d; want two calls and no third", err, calls)
		}
	})

	t.Run("other errors are not retried", func(t *testing.T) {
		dns := &countingDNS{txt: []string{"v=lk1 fp=" + pinA}}
		d := newDNSPinned(dns, &now)
		calls := 0
		boom := errors.New("connection refused")
		if err := d.do(ctx, func(api.Transport) error { calls++; return boom }); !errors.Is(err, boom) || calls != 1 || dns.lookups != 1 {
			t.Fatalf("err = %v, calls = %d, lookups = %d", err, calls, dns.lookups)
		}
	})
}

// Pins in the environment are used as given, and DNS is never asked.
func TestNewRP_FixedPinsDoNotConsultDNS(t *testing.T) {
	dns := &countingDNS{txt: []string{"v=lk1 fp=" + pinB}}
	rp, err := NewRP(&config.LinkKeys{RPDomain: "forgeutah.tech", RPAddr: "127.0.0.1:1", RPAPIKey: "k", RPFingerprints: []string{pinA}}, dns)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_, _ = rp.VerifyClaims(ctx, api.RpVerifyClaimsRequest{}) // fails to connect; that is not the point
	if dns.lookups != 0 {
		t.Errorf("DNS lookups = %d, want 0", dns.lookups)
	}
}
