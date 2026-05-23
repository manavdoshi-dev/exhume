// Package verify checks whether a detected secret still authenticates against
// its provider — turning "400 potential secrets" into "3 that are live right
// now". Verification is opt-in (it sends the secret to the legitimate
// provider's API over TLS, exactly as the provider's own SDK would).
package verify

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/manavdoshi-dev/exhume/internal/model"
)

// Verifier checks live-ness for the providers it supports.
type Verifier struct {
	client *http.Client
}

// New builds a Verifier with a bounded HTTP timeout.
func New() *Verifier {
	return &Verifier{client: &http.Client{Timeout: 8 * time.Second}}
}

// Verify attempts to confirm f's secret is live and fills f.Verify. Providers
// it can't check are left as Attempted=false (unknown, not "safe").
func (v *Verifier) Verify(ctx context.Context, f *model.Finding) {
	switch f.Provider {
	case "github":
		v.check(ctx, f, "https://api.github.com/user", func(r *http.Request) {
			r.Header.Set("Authorization", "token "+f.Secret)
			r.Header.Set("Accept", "application/vnd.github+json")
		})
	case "stripe":
		v.check(ctx, f, "https://api.stripe.com/v1/balance", func(r *http.Request) {
			r.SetBasicAuth(f.Secret, "")
		})
	case "slack":
		v.checkForm(ctx, f, "https://slack.com/api/auth.test", url.Values{"token": {f.Secret}})
	default:
		// aws (needs the paired secret key + SigV4), google, private keys, and
		// generic findings are not verifiable here. Be honest: unknown.
		f.Verify = model.Verification{Attempted: false}
	}
}

// check does a GET and treats HTTP 200 as "live".
func (v *Verifier) check(ctx context.Context, f *model.Finding, url string, auth func(*http.Request)) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		f.Verify = model.Verification{Attempted: true, Detail: err.Error()}
		return
	}
	auth(req)
	v.do(f, req, nil)
}

// checkForm posts a form (used by Slack's auth.test) and treats ok=true as live.
func (v *Verifier) checkForm(ctx context.Context, f *model.Finding, endpoint string, form url.Values) {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode()))
	if err != nil {
		f.Verify = model.Verification{Attempted: true, Detail: err.Error()}
		return
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	v.do(f, req, func(body string) bool {
		return strings.Contains(body, `"ok":true`)
	})
}

// do executes req. If bodyLive is nil, HTTP 200 means live; otherwise bodyLive
// inspects the (small) response body.
func (v *Verifier) do(f *model.Finding, req *http.Request, bodyLive func(string) bool) {
	resp, err := v.client.Do(req)
	if err != nil {
		f.Verify = model.Verification{Attempted: true, Detail: err.Error()}
		return
	}
	defer resp.Body.Close()

	live := resp.StatusCode == http.StatusOK
	detail := resp.Status
	if live && bodyLive != nil {
		buf := make([]byte, 512)
		n, _ := resp.Body.Read(buf)
		live = bodyLive(string(buf[:n]))
	}
	f.Verify = model.Verification{Attempted: true, Live: live, Detail: detail}
}
