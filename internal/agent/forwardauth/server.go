package forwardauth

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Server answers the gateway's authorization requests: GET /authz/{policy}.
type Server struct {
	store          *Store
	clientIPHeader string
	// detailed answers with a JSON body and a decision header. Off by default: several gateways
	// pass the agent's answer through to the client, and a stranger should learn neither what
	// guards the site nor the policy's name.
	detailed   bool
	denyLogs   atomic.Int64 // refusals logged in the current minute
	httpServer *http.Server
	allowed    atomic.Int64
	denied     atomic.Int64
	// byHeaderRule counts, per "policy/label", the requests a header rule let through this minute
	byHeaderRuleMu sync.Mutex
	byHeaderRule   map[string]int64
	now            func() time.Time
	signIn         SignInOptions // zero Exchanger: sign-in policies refuse without redirecting
}

// EnableSignIn lets browsers sign in to policies in a sign-in mode.
func (s *Server) EnableSignIn(opts SignInOptions) {
	if opts.RedirectStatus == 0 {
		opts.RedirectStatus = http.StatusFound
	}
	s.signIn = opts
}

// NewServer builds the decision server. clientIPHeader names the request header in which the
// gateway passes the address it accepted the connection from.
func NewServer(store *Store, listen, clientIPHeader string, detailed bool) *Server {
	s := &Server{store: store, clientIPHeader: clientIPHeader, detailed: detailed, now: time.Now}
	s.httpServer = &http.Server{
		Addr:              listen,
		Handler:           s.Handler(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       90 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	return s
}

func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	// Any method: the gateway may replay the original request's method on the auth call
	mux.HandleFunc("/authz/{policy}", s.handleAuthz)
	// Envoy's ext_authz appends the original request path to the configured prefix
	// (/authz/preview/some/page); the rest is ignored, only the policy name counts
	mux.HandleFunc("/authz/{policy}/{rest...}", s.handleAuthz)
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
	})
	mux.HandleFunc("/readyz", func(w http.ResponseWriter, _ *http.Request) {
		if !s.store.Ready() {
			http.Error(w, "waiting for the first policy sync", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("ready\n"))
	})
	return mux
}

type authzBody struct {
	Allowed  bool   `json:"allowed"`
	Reason   string `json:"reason"`
	Policy   string `json:"policy"`
	ClientIP string `json:"clientIp,omitempty"`
	Message  string `json:"message,omitempty"`
}

func (s *Server) handleAuthz(w http.ResponseWriter, r *http.Request) {
	policy := r.PathValue("policy")
	body := authzBody{Policy: policy}

	// Sign-in paths on the protected host are the agent's own, whatever the decision would be
	if resourceID, signIn := s.store.UsesSignIn(policy); signIn && s.signIn.Exchanger != nil {
		o := readOriginal(r)
		switch o.path() {
		case CallbackPath:
			s.finishSignIn(w, r, policy, resourceID, o)
			return
		case LogoutPath:
			s.signOut(w, policy)
			return
		}
	}

	addr, haveAddr := ClientIP(r.Header.Get(s.clientIPHeader))
	if haveAddr {
		body.ClientIP = addr.String()
	}
	decision := s.store.DecideHTTP(policy, addr, haveAddr, tokenFrom(r, policy), r.Header, s.now())

	body.Allowed = decision.Allowed
	body.Reason = decision.Reason
	switch {
	case decision.Allowed:
		s.allowed.Add(1)
		if decision.HeaderRule != "" {
			s.countHeaderRule(policy, decision.HeaderRule)
		}
	default:
		s.denied.Add(1)
		switch decision.Reason {
		case ReasonNoClientIP:
			// Without an address there is nothing to check; never fall back to the socket address,
			// which is the gateway itself
			body.Message = "The gateway did not send the client address in the " + s.clientIPHeader + " header."
		case ReasonNotAllowed:
			body.Message = "This address is not allowed. Start an EntryGuard session to get access."
		case ReasonSignInRequired:
			body.Message = "Sign in with EntryGuard to get access."
		case ReasonBlocked:
			body.Message = "This address is blocked."
		}
		s.logDenial(body)
	}

	if decision.SignIn && s.signIn.Exchanger != nil {
		if o := readOriginal(r); isNavigation(r, o) {
			s.startSignIn(w, policy, decision.ResourceID, o)
			return
		}
	}

	w.Header().Set("Cache-Control", "no-store")
	if decision.Allowed && decision.User != "" {
		// For the upstream app, if the gateway is set to copy it (it must overwrite any client value)
		w.Header().Set("X-EntryGuard-User", decision.User)
	}
	if !s.detailed {
		// Nothing but the status: no product name, policy name, reason or address
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(decision.Status)
		_, _ = w.Write([]byte(http.StatusText(decision.Status) + "\n"))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-EntryGuard-Decision", decision.Reason)
	w.WriteHeader(decision.Status)
	_ = json.NewEncoder(w).Encode(body)
}

// countHeaderRule notes that a header rule admitted a request; the per-minute summary reports it,
// so a leaked value shows up in the log under the label of the rule it belongs to.
func (s *Server) countHeaderRule(policy, label string) {
	s.byHeaderRuleMu.Lock()
	if s.byHeaderRule == nil {
		s.byHeaderRule = map[string]int64{}
	}
	s.byHeaderRule[policy+"/"+label]++
	s.byHeaderRuleMu.Unlock()
}

// takeHeaderRuleCounts returns and resets the per-rule counts, as sorted "policy/label=n" pairs.
func (s *Server) takeHeaderRuleCounts() []string {
	s.byHeaderRuleMu.Lock()
	counts := s.byHeaderRule
	s.byHeaderRule = nil
	s.byHeaderRuleMu.Unlock()
	lines := make([]string, 0, len(counts))
	for key, n := range counts {
		lines = append(lines, fmt.Sprintf("%q=%d", key, n))
	}
	sort.Strings(lines)
	return lines
}

// maxDenyLogsPerMinute keeps a scan from flooding the log; the per-minute summary still counts everything.
const maxDenyLogsPerMinute = 20

// logDenial is where the reason goes when the response does not carry it.
func (s *Server) logDenial(body authzBody) {
	if s.denyLogs.Add(1) > maxDenyLogsPerMinute {
		return
	}
	log.Printf("[forward-auth] refused: policy=%q client=%q reason=%s", body.Policy, body.ClientIP, body.Reason)
}

// ClientIP reads the client address from a header value. With a comma-separated list it takes
// the last entry: that is the one the nearest proxy appended, while everything before it came
// from the client and can be forged.
func ClientIP(header string) (netip.Addr, bool) {
	parts := strings.Split(header, ",")
	value := strings.TrimSpace(parts[len(parts)-1])
	if value == "" {
		return netip.Addr{}, false
	}
	if addr, err := netip.ParseAddr(value); err == nil {
		return addr.Unmap(), true
	}
	// "198.51.100.7:51234" or "[2001:db8::1]:51234"
	if host, _, err := net.SplitHostPort(value); err == nil {
		if addr, err := netip.ParseAddr(host); err == nil {
			return addr.Unmap(), true
		}
	}
	return netip.Addr{}, false
}

// Run serves until Stop is called.
func (s *Server) Run() {
	mode := "minimal"
	if s.detailed {
		mode = "detailed"
	}
	log.Printf("[forward-auth] listening on %s (client address from %s, %s responses)", s.httpServer.Addr, s.clientIPHeader, mode)
	go s.logCounters()
	if err := s.httpServer.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Fatalf("[forward-auth] server failed: %v", err)
	}
}

func (s *Server) Stop() {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_ = s.httpServer.Shutdown(ctx)
}

// One line a minute instead of one per request: this sits in the request path of a gateway.
func (s *Server) logCounters() {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for range ticker.C {
		s.denyLogs.Store(0)
		allowed, denied := s.allowed.Swap(0), s.denied.Swap(0)
		if allowed+denied > 0 {
			log.Printf("[forward-auth] last minute: %d allowed, %d denied", allowed, denied)
		}
		if rules := s.takeHeaderRuleCounts(); len(rules) > 0 {
			log.Printf("[forward-auth] last minute: allowed by header rule (policy/label): %s", strings.Join(rules, ", "))
		}
	}
}
