package linkkeys

import (
	"context"
	"net"
	"net/url"
	"strings"
	"time"
)

// TXTResolver looks up TXT records. *net.Resolver is one.
type TXTResolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

var _ TXTResolver = (*net.Resolver)(nil)

// homeOrigin finds the https origin of a LinkKeys domain's browser pages and
// API: the https= field of its _linkkeys_apis TXT record, or the domain
// itself when it publishes none.
//
// The record is another party's input, and a member's browser is about to
// be sent where it points. Only an https origin, with an optional path, is
// taken from it.
func homeOrigin(ctx context.Context, dns TXTResolver, domain string) string {
	fallback := "https://" + domain
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	txts, err := dns.LookupTXT(ctx, "_linkkeys_apis."+domain)
	if err != nil {
		return fallback
	}
	for _, txt := range txts {
		fields := strings.Fields(txt)
		if len(fields) == 0 || fields[0] != "v=lk1" {
			continue
		}
		for _, f := range fields[1:] {
			v, ok := strings.CutPrefix(f, "https=")
			if !ok || v == "" {
				continue
			}
			u, err := url.Parse("https://" + v)
			if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				continue
			}
			return strings.TrimRight(u.String(), "/")
		}
	}
	return fallback
}
