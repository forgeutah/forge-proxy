package linkkeys

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	regularrp "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go"
	api "github.com/catalystcommunity/linkkeys/sdks/regular-rp/go/generated"

	"github.com/forgeutah/forge-proxy/internal/config"
)

// pinTTL is how long a set of pins read from DNS is used before it is read
// again. A key the domain adds is picked up sooner than this, on the first
// connection it turns up on; a key the domain drops stops being accepted
// within it.
const pinTTL = 10 * time.Minute

var fingerprintRe = regexp.MustCompile(`^[0-9a-f]{64}$`)

// lookupPins reads a LinkKeys domain's signing-key fingerprints from the
// fp= fields of its _linkkeys TXT record. This is where every LinkKeys peer
// gets them: whoever controls the domain's DNS says which keys are the
// domain's.
func lookupPins(ctx context.Context, dns TXTResolver, domain string) ([]string, error) {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	name := "_linkkeys." + domain
	txts, err := dns.LookupTXT(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("linkkeys: TXT %s: %w", name, err)
	}
	var pins []string
	for _, txt := range txts {
		fields := strings.Fields(txt)
		if len(fields) == 0 || fields[0] != "v=lk1" {
			continue
		}
		for _, f := range fields[1:] {
			fp, ok := strings.CutPrefix(f, "fp=")
			if fp = strings.ToLower(fp); ok && fingerprintRe.MatchString(fp) && !slices.Contains(pins, fp) {
				pins = append(pins, fp)
			}
		}
	}
	if len(pins) == 0 {
		return nil, fmt.Errorf("linkkeys: TXT %s publishes no fingerprints", name)
	}
	return pins, nil
}

// dnsPinned is an api.Transport whose pins come from DNS instead of from
// configuration, so that the domain rotating its keys needs no change here.
// It wraps the SDK's pinned transport, rebuilt whenever the pins change.
type dnsPinned struct {
	lk  *config.LinkKeys
	dns TXTResolver
	now func() time.Time

	mu      sync.Mutex
	pins    []string
	readAt  time.Time
	current api.Transport
}

var _ api.Transport = (*dnsPinned)(nil)

// transport returns a transport pinned to the domain's current keys. With
// fresh set, DNS is read even if the pins in hand are not due yet.
//
// When DNS cannot be read and there are pins in hand, they stay in use: a
// resolver hiccup should not close every human-gated app, and the keys they
// name were the domain's a moment ago. With none in hand there is nothing
// to connect with, and the caller gets the error.
func (d *dnsPinned) transport(ctx context.Context, fresh bool) (api.Transport, []string, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.current != nil && !fresh && d.now().Sub(d.readAt) < pinTTL {
		return d.current, d.pins, nil
	}
	pins, err := lookupPins(ctx, d.dns, d.lk.RPDomain)
	if err != nil {
		if d.current == nil {
			return nil, nil, err
		}
		slog.Warn("linkkeys: reading pins from DNS failed; keeping the last ones", "error", err.Error())
		d.readAt = d.now() // do not ask again on every request
		return d.current, d.pins, nil
	}
	d.readAt = d.now()
	if d.current != nil && slices.Equal(pins, d.pins) {
		return d.current, d.pins, nil
	}
	t, err := regularrp.NewPinnedRpcTransport(regularrp.PinnedRpcTransportOptions{
		Domain: d.lk.RPDomain, TCPAddress: d.lk.RPAddr, Fingerprints: pins, APIKey: d.lk.RPAPIKey,
	})
	if err != nil {
		return nil, nil, fmt.Errorf("linkkeys: RP transport: %w", err)
	}
	if d.current != nil {
		slog.Info("linkkeys: the RP domain's pins changed", "pins", len(pins))
	}
	d.current, d.pins = t, pins
	return t, pins, nil
}

// do runs one call. If the server proved a key that is not among the pins,
// the domain may have rotated since they were read: DNS is read again and,
// if the pins did change, the call is made once more. Nothing was sent on
// the refused connection (the proof comes before the request), so repeating
// it is safe.
func (d *dnsPinned) do(ctx context.Context, call func(api.Transport) error) error {
	t, pins, err := d.transport(ctx, false)
	if err != nil {
		return err
	}
	err = call(t)
	var binding *regularrp.ChannelBindingError
	if !errors.As(err, &binding) {
		return err
	}
	t2, pins2, err2 := d.transport(ctx, true)
	if err2 != nil || slices.Equal(pins, pins2) {
		return err
	}
	return call(t2)
}

func (d *dnsPinned) Call(ctx context.Context, service, op string, req []byte) (out []byte, err error) {
	err = d.do(ctx, func(t api.Transport) (e error) {
		out, e = t.Call(ctx, service, op, req)
		return e
	})
	return out, err
}

func (d *dnsPinned) CallReply(ctx context.Context, service, op string, req []byte) (out api.WireReply, err error) {
	err = d.do(ctx, func(t api.Transport) (e error) {
		out, e = t.CallReply(ctx, service, op, req)
		return e
	})
	return out, err
}
