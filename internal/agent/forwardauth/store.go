// Package forwardauth lets an HTTP gateway ask the agent, per request, whether a client address
// may pass (APISIX forward-auth, nginx auth_request, Envoy ext_authz, Traefik ForwardAuth).
// The agent answers from allowlists it pulls from EntryGuard, so a decision never leaves the
// cluster and keeps working, within limits the policy sets, when EntryGuard is unreachable.
package forwardauth

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"net/http"
	"net/netip"
	"strings"
	"sync"
	"time"
)

// Reasons reported with every decision (response body, header and logs).
const (
	ReasonAllowed       = "allowed"
	ReasonNotAllowed    = "not_allowed"
	ReasonUnknownPolicy = "unknown_policy"
	ReasonNotReady      = "not_ready"
	ReasonStaleAllow    = "stale_allow"
	ReasonStaleDeny     = "stale_deny"
	ReasonNoClientIP    = "no_client_ip"
	// ReasonSignInRequired: the policy needs an EntryGuard sign-in and the request had no valid one
	ReasonSignInRequired = "sign_in_required"
)

// Modes a policy can be in.
const (
	ModeIP       = "ip"
	ModeIdentity = "identity"
	ModeEither   = "either"
	ModeBoth     = "both"
)

// Policy is one forward-auth resource as EntryGuard sends it.
type Policy struct {
	Name            string  `json:"name"`
	ResourceID      string  `json:"resourceId"`
	OnStale         string  `json:"onStale"`
	MaxStaleSeconds int     `json:"maxStaleSeconds"`
	Entries         []Entry `json:"entries"`
	// Mode is "ip" (or empty, from an older EntryGuard), "identity", "either" or "both".
	Mode       string     `json:"mode"`
	Hosts      []string   `json:"hosts"`
	Identities []Identity `json:"identities"`
	// HeaderRules are shared secrets that let a caller without a session through.
	HeaderRules []HeaderRule `json:"headerRules"`
}

// HeaderRule admits a request that carries header Name with the value whose SHA-256 is ValueSHA256
// (lower-case hex). EntryGuard never sends the value itself. ExpiresAt is nil for no expiry.
type HeaderRule struct {
	Label       string     `json:"label"`
	Name        string     `json:"name"`
	ValueSHA256 string     `json:"valueSha256"`
	ExpiresAt   *time.Time `json:"expiresAt"`
}

// Identity is a session whose access token may pass the policy until ExpiresAt.
type Identity struct {
	SessionID string    `json:"sessionId"`
	UserID    string    `json:"userId"`
	Email     string    `json:"email"`
	ExpiresAt time.Time `json:"expiresAt"`
}

// Entry is one allowed range. ExpiresAt is nil for static rules.
type Entry struct {
	CIDR      string     `json:"cidr"`
	ExpiresAt *time.Time `json:"expiresAt"`
}

// PoliciesResponse is the body of GET /agents/forward-auth/policies.
type PoliciesResponse struct {
	Version     string       `json:"version"`
	Policies    []Policy     `json:"policies"`
	SigningKeys []SigningKey `json:"signingKeys"`
}

// Decision is the answer to one authorization request.
type Decision struct {
	Allowed bool
	Status  int
	Reason  string
	// SignIn is set when a valid sign-in would change the answer: the server then sends a browser to sign in.
	SignIn bool
	// ResourceID of the policy, for the sign-in redirect.
	ResourceID string
	// User is the signed-in email when a token was accepted.
	User string
	// HeaderRule is the label of the header rule that let the request through, when nothing else did.
	HeaderRule string
}

type compiledEntry struct {
	prefix    netip.Prefix
	expiresAt time.Time // zero = never
}

type compiledHeaderRule struct {
	label     string
	name      string // canonical form, as http.Header keys it
	hash      [sha256.Size]byte
	expiresAt time.Time // zero = never
}

type compiledPolicy struct {
	onStaleAllow bool
	maxStale     time.Duration
	entries      []compiledEntry
	mode         string
	resourceID   string
	identities   map[string]Identity // by session id
	headerRules  []compiledHeaderRule
}

// Store holds the last allowlists received and decides from them. Safe for concurrent use.
type Store struct {
	mu         sync.RWMutex
	policies   map[string]compiledPolicy
	lastSynced time.Time // zero until the first successful sync
	keys       map[string]ed25519.PublicKey
	// grace holds sessions this agent just exchanged a sign-in code for. EntryGuard vouched for them
	// a moment ago; they are honoured until the next sync lists them or graceFor has passed.
	grace map[string]time.Time
}

// graceFor bridges the gap between a sign-in and the next policy sync that lists its session.
// EntryGuard lists a session as soon as it exists, so this only has to cover one sync interval.
const graceFor = 10 * time.Second

func NewStore() *Store {
	return &Store{policies: map[string]compiledPolicy{}, keys: map[string]ed25519.PublicKey{}, grace: map[string]time.Time{}}
}

// SetSigningKeys replaces the keys tokens are verified with and returns the ids of keys it could not use.
func (s *Store) SetSigningKeys(keys []SigningKey) []string {
	parsed, skipped := parseSigningKeys(keys)
	s.mu.Lock()
	s.keys = parsed
	s.mu.Unlock()
	return skipped
}

// Grace trusts a session that was just signed in until the next sync can confirm it. A session the
// store already lists needs no grace, and must not get any: otherwise stopping it right after a
// sign-in would leave it working until the grace ran out.
func (s *Store) Grace(sessionID string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.listed(sessionID) {
		return
	}
	s.grace[sessionID] = now.Add(graceFor)
}

// listed reports whether any policy lists the session. Caller holds the lock.
func (s *Store) listed(sessionID string) bool {
	for _, p := range s.policies {
		if _, ok := p.identities[sessionID]; ok {
			return true
		}
	}
	return false
}

// UsesSignIn reports whether the named policy is in a sign-in mode, and its resource id.
func (s *Store) UsesSignIn(policy string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	p, ok := s.policies[policy]
	if !ok {
		return "", false
	}
	return p.resourceID, p.mode != ModeIP
}

// VerifyToken checks a token's signature and expiry with the current keys.
func (s *Store) VerifyToken(token string, now time.Time) (*TokenClaims, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return verifyToken(token, s.keys, now)
}

// Replace swaps in a new set of policies and counts as a successful sync. Entries that do not
// parse are skipped and returned, so one bad row cannot take a whole policy down.
func (s *Store) Replace(policies []Policy, now time.Time) (skipped []string) {
	compiled := make(map[string]compiledPolicy, len(policies))
	for _, p := range policies {
		cp := compiledPolicy{
			onStaleAllow: p.OnStale == "allow",
			maxStale:     time.Duration(p.MaxStaleSeconds) * time.Second,
			mode:         p.Mode,
			resourceID:   p.ResourceID,
			identities:   make(map[string]Identity, len(p.Identities)),
		}
		switch cp.mode {
		case ModeIdentity, ModeEither, ModeBoth:
		default:
			cp.mode = ModeIP
		}
		for _, id := range p.Identities {
			cp.identities[id.SessionID] = id
		}
		if cp.maxStale <= 0 {
			cp.maxStale = 5 * time.Minute
		}
		for _, e := range p.Entries {
			prefix, err := parsePrefix(e.CIDR)
			if err != nil {
				skipped = append(skipped, p.Name+": "+e.CIDR)
				continue
			}
			ce := compiledEntry{prefix: prefix}
			if e.ExpiresAt != nil {
				ce.expiresAt = *e.ExpiresAt
			}
			cp.entries = append(cp.entries, ce)
		}
		for _, h := range p.HeaderRules {
			raw, err := hex.DecodeString(h.ValueSHA256)
			name := http.CanonicalHeaderKey(h.Name)
			if err != nil || len(raw) != sha256.Size || name == "" {
				skipped = append(skipped, p.Name+": header rule "+h.Label)
				continue
			}
			ch := compiledHeaderRule{label: h.Label, name: name}
			copy(ch.hash[:], raw)
			if h.ExpiresAt != nil {
				ch.expiresAt = *h.ExpiresAt
			}
			cp.headerRules = append(cp.headerRules, ch)
		}
		// Two resources must not share a name; if they ever do, their ranges add up
		if existing, ok := compiled[p.Name]; ok {
			cp.entries = append(existing.entries, cp.entries...)
			cp.headerRules = append(existing.headerRules, cp.headerRules...)
		}
		compiled[p.Name] = cp
	}
	s.mu.Lock()
	s.policies = compiled
	s.lastSynced = now
	// A sync that lists a session ends its grace (the list now speaks for it), and so does one
	// that no longer lists it: EntryGuard has ended it.
	for sid, until := range s.grace {
		if s.listed(sid) || !now.Before(until) {
			delete(s.grace, sid)
		}
	}
	s.mu.Unlock()
	return skipped
}

// MarkSynced records that EntryGuard confirmed the current copy is still right (a 304).
func (s *Store) MarkSynced(now time.Time) {
	s.mu.Lock()
	s.lastSynced = now
	s.mu.Unlock()
}

// Ready is true once the store has been filled at least once.
func (s *Store) Ready() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return !s.lastSynced.IsZero()
}

// Decide answers whether addr may pass under the named policy at time now, without a token.
func (s *Store) Decide(policy string, addr netip.Addr, now time.Time) Decision {
	return s.DecideRequest(policy, addr, true, "", now)
}

// DecideRequest answers one authorization request that carries no headers to match header rules against.
func (s *Store) DecideRequest(policy string, addr netip.Addr, haveAddr bool, token string, now time.Time) Decision {
	return s.DecideHTTP(policy, addr, haveAddr, token, nil, now)
}

// DecideHTTP answers one authorization request. haveAddr is false when the gateway sent no usable
// client address; token is the access token from the cookie or header, or ""; header holds the
// request headers the gateway forwarded, for the policy's header rules.
func (s *Store) DecideHTTP(policy string, addr netip.Addr, haveAddr bool, token string, header http.Header, now time.Time) Decision {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if s.lastSynced.IsZero() {
		// Never heard from EntryGuard: there is nothing to decide from
		return Decision{Status: http.StatusServiceUnavailable, Reason: ReasonNotReady}
	}
	p, ok := s.policies[policy]
	if !ok {
		return Decision{Status: http.StatusForbidden, Reason: ReasonUnknownPolicy}
	}
	if now.Sub(s.lastSynced) > p.maxStale {
		// The copy is too old to trust: a revoke may be missing from it. The policy says which way to fail.
		if p.onStaleAllow {
			return Decision{Allowed: true, Status: http.StatusOK, Reason: ReasonStaleAllow}
		}
		return Decision{Status: http.StatusServiceUnavailable, Reason: ReasonStaleDeny}
	}

	addrOK := haveAddr && p.addressAllowed(addr.Unmap(), now)
	rule, headerOK := p.headerAllowed(header, now)
	if p.mode == ModeIP {
		if addrOK {
			return Decision{Allowed: true, Status: http.StatusOK, Reason: ReasonAllowed}
		}
		if headerOK {
			// The header stands in for the address, so a missing client address does not matter
			return Decision{Allowed: true, Status: http.StatusOK, Reason: ReasonAllowed, HeaderRule: rule}
		}
		if !haveAddr {
			return Decision{Status: http.StatusForbidden, Reason: ReasonNoClientIP}
		}
		return Decision{Status: http.StatusForbidden, Reason: ReasonNotAllowed}
	}

	user, signedIn := s.signedIn(p, token, now)
	// A header rule stands in for the sign-in. In "both" the address is still required: otherwise
	// one shared secret would turn the strictest mode into the weakest.
	allowed, withoutHeader := false, false
	switch p.mode {
	case ModeIdentity:
		withoutHeader = signedIn
		allowed = signedIn || headerOK
	case ModeEither:
		withoutHeader = addrOK || signedIn
		allowed = withoutHeader || headerOK
	case ModeBoth:
		withoutHeader = addrOK && signedIn
		allowed = addrOK && (signedIn || headerOK)
	}
	if allowed {
		d := Decision{Allowed: true, Status: http.StatusOK, Reason: ReasonAllowed, User: user, ResourceID: p.resourceID}
		if !withoutHeader {
			d.HeaderRule = rule
		}
		return d
	}
	if !signedIn && !headerOK {
		// A sign-in would help, unless "both" also needs an address this client does not have
		if p.mode != ModeBoth || addrOK {
			return Decision{Status: http.StatusUnauthorized, Reason: ReasonSignInRequired, SignIn: true, ResourceID: p.resourceID}
		}
	}
	if !haveAddr {
		return Decision{Status: http.StatusForbidden, Reason: ReasonNoClientIP}
	}
	return Decision{Status: http.StatusForbidden, Reason: ReasonNotAllowed}
}

// headerAllowed reports whether the request carries a header that one of the policy's rules
// accepts, and that rule's label. Only hashes are compared, in constant time.
func (p compiledPolicy) headerAllowed(header http.Header, now time.Time) (string, bool) {
	if len(p.headerRules) == 0 || len(header) == 0 {
		return "", false
	}
	hashed := map[string][][sha256.Size]byte{} // per header name, so each value is hashed once
	for _, rule := range p.headerRules {
		if !rule.expiresAt.IsZero() && !now.Before(rule.expiresAt) {
			continue // expired locally, even if EntryGuard has not told us yet
		}
		sums, done := hashed[rule.name]
		if !done {
			for _, value := range header[rule.name] {
				sums = append(sums, sha256.Sum256([]byte(strings.TrimSpace(value))))
			}
			hashed[rule.name] = sums
		}
		for _, sum := range sums {
			if subtle.ConstantTimeCompare(sum[:], rule.hash[:]) == 1 {
				return rule.label, true
			}
		}
	}
	return "", false
}

func (p compiledPolicy) addressAllowed(addr netip.Addr, now time.Time) bool {
	for _, e := range p.entries {
		if !e.expiresAt.IsZero() && !now.Before(e.expiresAt) {
			continue // expired locally, even if EntryGuard has not told us yet
		}
		if e.prefix.Contains(addr) {
			return true
		}
	}
	return false
}

// signedIn checks the token and that its session is still live for this policy. Caller holds the read lock.
func (s *Store) signedIn(p compiledPolicy, token string, now time.Time) (string, bool) {
	if token == "" {
		return "", false
	}
	claims, err := verifyToken(token, s.keys, now)
	if err != nil || claims.ResourceID != p.resourceID {
		return "", false
	}
	if id, ok := p.identities[claims.SessionID]; ok && now.Before(id.ExpiresAt) {
		return claims.Email, true
	}
	if until, ok := s.grace[claims.SessionID]; ok && now.Before(until) {
		return claims.Email, true
	}
	return "", false
}

func parsePrefix(cidr string) (netip.Prefix, error) {
	if prefix, err := netip.ParsePrefix(cidr); err == nil {
		return netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()).Masked(), nil
	}
	addr, err := netip.ParseAddr(cidr)
	if err != nil {
		return netip.Prefix{}, err
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()), nil
}
