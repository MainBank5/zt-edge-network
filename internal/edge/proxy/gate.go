package proxy

import (
	"context"
	"fmt"
	"net/http"
)

// AllowCertificate is the on-demand TLS decision hook. A certificate is requested
// only for hostnames the edge actually serves, so a client sending arbitrary SNI
// values cannot make the edge hit the ACME CA for names it does not own (which
// would burn rate limits and fill the certificate store).
func (r *Router) AllowCertificate(_ context.Context, name string) error {
	if name != "" && r.Has(name) {
		return nil
	}
	return fmt.Errorf("refusing certificate for unknown host %q", name)
}

// RedirectToHTTPS redirects port-80 traffic to HTTPS, but only for hostnames the edge
// serves, and always to the NORMALISED known host, never to a client-supplied value,
// so it cannot be used as an open redirector.
func (r *Router) RedirectToHTTPS() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if !r.Has(req.Host) {
			http.NotFound(w, req)
			return
		}
		http.Redirect(w, req, "https://"+NormalizeHost(req.Host)+req.URL.RequestURI(), http.StatusPermanentRedirect)
	})
}
