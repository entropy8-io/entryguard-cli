package forwardauth

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

const ciSecret = "egh_0123456789abcdefghijABCDEFGHIJ0123456789"

func hashOf(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}

func ciRule() HeaderRule {
	return HeaderRule{Label: "ci-pipeline", Name: "X-EntryGuard-Key", ValueSHA256: hashOf(ciSecret)}
}

func withHeader(name, value string) http.Header {
	h := http.Header{}
	h.Set(name, value)
	return h
}

func TestAHeaderRuleAdmitsACallerWithoutASessionOrAnAllowedAddress(t *testing.T) {
	s := NewStore()
	p := previewPolicy("deny")
	p.HeaderRules = []HeaderRule{ciRule()}
	s.Replace([]Policy{p}, t0)
	stranger := netip.MustParseAddr("192.0.2.1")
	now := t0.Add(time.Second)

	d := s.DecideHTTP("preview", stranger, true, "", withHeader("X-EntryGuard-Key", ciSecret), now)
	if !d.Allowed || d.Status != http.StatusOK || d.HeaderRule != "ci-pipeline" {
		t.Fatalf("right value: %+v", d)
	}
	// Header names are case-insensitive; surrounding blanks come from proxies, not from the secret
	lower := http.Header{}
	lower.Set("x-entryguard-key", "  "+ciSecret+" ")
	if d := s.DecideHTTP("preview", stranger, true, "", lower, now); !d.Allowed {
		t.Fatalf("lower-case name, padded value: %+v", d)
	}
	// No client address at all: the header stands in for it
	if d := s.DecideHTTP("preview", netip.Addr{}, false, "", withHeader("X-EntryGuard-Key", ciSecret), now); !d.Allowed {
		t.Fatalf("no address: %+v", d)
	}

	refused := map[string]http.Header{
		"no header":         nil,
		"wrong value":       withHeader("X-EntryGuard-Key", ciSecret+"x"),
		"prefix of value":   withHeader("X-EntryGuard-Key", ciSecret[:20]),
		"empty value":       withHeader("X-EntryGuard-Key", ""),
		"the hash itself":   withHeader("X-EntryGuard-Key", hashOf(ciSecret)),
		"another header":    withHeader("X-Api-Key", ciSecret),
		"different casing":  withHeader("X-EntryGuard-Key", strings.ToUpper(ciSecret)),
		"value in the list": withHeader("X-EntryGuard-Key", "nope, "+ciSecret),
	}
	for name, header := range refused {
		if d := s.DecideHTTP("preview", stranger, true, "", header, now); d.Allowed || d.Reason != ReasonNotAllowed {
			t.Errorf("%s: %+v", name, d)
		}
	}

	// An allowed address needs no header, and is not credited to the rule
	listed := netip.MustParseAddr("203.0.113.5")
	if d := s.DecideHTTP("preview", listed, true, "", withHeader("X-EntryGuard-Key", ciSecret), now); !d.Allowed || d.HeaderRule != "" {
		t.Fatalf("listed address: %+v", d)
	}
}

func TestARepeatedHeaderPassesWhenAnyOfItsValuesMatches(t *testing.T) {
	s := NewStore()
	p := previewPolicy("deny")
	p.HeaderRules = []HeaderRule{ciRule()}
	s.Replace([]Policy{p}, t0)
	h := http.Header{}
	h.Add("X-EntryGuard-Key", "something-else")
	h.Add("X-EntryGuard-Key", ciSecret)
	if d := s.DecideHTTP("preview", netip.MustParseAddr("192.0.2.1"), true, "", h, t0.Add(time.Second)); !d.Allowed {
		t.Fatalf("second value: %+v", d)
	}
}

func TestHeaderRulesExpireLocallyAndLeaveWithTheNextSync(t *testing.T) {
	s := NewStore()
	p := previewPolicy("deny")
	p.MaxStaleSeconds = 86400
	rule := ciRule()
	rule.ExpiresAt = at(time.Hour)
	p.HeaderRules = []HeaderRule{rule}
	s.Replace([]Policy{p}, t0)
	stranger := netip.MustParseAddr("192.0.2.1")
	header := withHeader("X-EntryGuard-Key", ciSecret)

	if d := s.DecideHTTP("preview", stranger, true, "", header, t0.Add(59*time.Minute)); !d.Allowed {
		t.Fatalf("before expiry: %+v", d)
	}
	if d := s.DecideHTTP("preview", stranger, true, "", header, t0.Add(time.Hour)); d.Allowed {
		t.Fatalf("at expiry, without a new sync: %+v", d)
	}

	// The admin deleted the rule: the next sync no longer carries it
	p.HeaderRules = nil
	s.Replace([]Policy{p}, t0.Add(time.Minute))
	if d := s.DecideHTTP("preview", stranger, true, "", header, t0.Add(2*time.Minute)); d.Allowed {
		t.Fatalf("after delete: %+v", d)
	}
}

func TestOneRuleOfSeveralIsEnoughAndRulesStayWithTheirPolicy(t *testing.T) {
	s := NewStore()
	preview := previewPolicy("deny")
	preview.HeaderRules = []HeaderRule{
		ciRule(),
		{Label: "monitor", Name: "X-Origin-Verify", ValueSHA256: hashOf("Bearer a-long-enough-shared-secret")},
	}
	other := Policy{Name: "admin", OnStale: "deny", MaxStaleSeconds: 60}
	s.Replace([]Policy{preview, other}, t0)
	stranger := netip.MustParseAddr("192.0.2.1")
	now := t0.Add(time.Second)

	d := s.DecideHTTP("preview", stranger, true, "", withHeader("X-Origin-Verify", "Bearer a-long-enough-shared-secret"), now)
	if !d.Allowed || d.HeaderRule != "monitor" {
		t.Fatalf("second rule: %+v", d)
	}
	// The preview policy's secret opens nothing on another policy
	if d := s.DecideHTTP("admin", stranger, true, "", withHeader("X-EntryGuard-Key", ciSecret), now); d.Allowed {
		t.Fatalf("other policy: %+v", d)
	}
}

func TestInSignInModesAHeaderReplacesTheSignInButNeverTheAddressOfBoth(t *testing.T) {
	signer := newSigner(t, "k1")
	token := signer.token(t, claimsFor("s1", "r1", signInNow.Add(time.Hour)))
	allowedIP := netip.MustParseAddr("198.51.100.7")
	strangerIP := netip.MustParseAddr("203.0.113.9")
	good := withHeader("X-EntryGuard-Key", ciSecret)
	bad := withHeader("X-EntryGuard-Key", "wrong")

	cases := []struct {
		mode    string
		addr    netip.Addr
		token   string
		header  http.Header
		allowed bool
		signIn  bool
		byRule  bool
	}{
		{ModeIdentity, strangerIP, "", good, true, false, true},
		{ModeIdentity, strangerIP, "", bad, false, true, false},
		{ModeIdentity, strangerIP, token, good, true, false, false}, // the sign-in alone was enough
		{ModeEither, strangerIP, "", good, true, false, true},
		{ModeEither, allowedIP, "", good, true, false, false},
		{ModeEither, strangerIP, "", bad, false, true, false},
		{ModeBoth, allowedIP, "", good, true, false, true},
		{ModeBoth, strangerIP, "", good, false, false, false}, // the address is still required
		{ModeBoth, allowedIP, "", bad, false, true, false},
		{ModeBoth, allowedIP, token, good, true, false, false},
	}
	for _, c := range cases {
		store := NewStore()
		store.SetSigningKeys([]SigningKey{signer.key})
		store.Replace([]Policy{{
			Name: "app", ResourceID: "r1", OnStale: "deny", MaxStaleSeconds: 300, Mode: c.mode,
			Hosts: []string{"admin.example.com"}, Identities: []Identity{live("s1")},
			Entries: []Entry{{CIDR: "198.51.100.7/32"}}, HeaderRules: []HeaderRule{ciRule()},
		}}, signInNow)
		d := store.DecideHTTP("app", c.addr, true, c.token, c.header, signInNow)
		if d.Allowed != c.allowed || d.SignIn != c.signIn || (d.HeaderRule != "") != c.byRule {
			t.Errorf("%s addr=%s token=%t header=%q: got allowed=%t signIn=%t rule=%q (%s)", c.mode, c.addr,
				c.token != "", c.header.Get("X-EntryGuard-Key"), d.Allowed, d.SignIn, d.HeaderRule, d.Reason)
		}
	}
}

func TestAMalformedHeaderRuleIsSkippedWithoutTakingThePolicyDown(t *testing.T) {
	s := NewStore()
	p := previewPolicy("deny")
	p.HeaderRules = []HeaderRule{
		{Label: "not hex", Name: "X-EntryGuard-Key", ValueSHA256: "zz"},
		{Label: "too short", Name: "X-EntryGuard-Key", ValueSHA256: "abcd"},
		{Label: "no name", Name: "", ValueSHA256: hashOf(ciSecret)},
		ciRule(),
	}
	skipped := s.Replace([]Policy{p}, t0)
	if len(skipped) != 3 {
		t.Fatalf("skipped: %v", skipped)
	}
	// An empty value must never match a rule whose hash did not parse
	for _, value := range []string{"", "zz", "abcd"} {
		if d := s.DecideHTTP("preview", netip.MustParseAddr("192.0.2.1"), true, "", withHeader("X-EntryGuard-Key", value), t0.Add(time.Second)); d.Allowed {
			t.Fatalf("value %q: %+v", value, d)
		}
	}
	if d := decide(t, s, "preview", "203.0.113.5", t0.Add(time.Second)); !d.Allowed {
		t.Fatalf("addresses still work: %+v", d)
	}
	if d := s.DecideHTTP("preview", netip.MustParseAddr("192.0.2.1"), true, "", withHeader("X-EntryGuard-Key", ciSecret), t0.Add(time.Second)); !d.Allowed {
		t.Fatalf("the good rule still works: %+v", d)
	}
}

func TestPoliciesFromEntryGuardCarryHeaderRules(t *testing.T) {
	body := `{"version":"v1","policies":[{"name":"preview","resourceId":"r1","onStale":"deny","maxStaleSeconds":300,
		"entries":[],"mode":"ip","hosts":[],"identities":[],
		"headerRules":[{"label":"ci-pipeline","name":"X-EntryGuard-Key","valueSha256":"` + hashOf(ciSecret) + `","expiresAt":"2030-01-01T13:00:00Z"}]}],
		"signingKeys":[]}`
	var response PoliciesResponse
	if err := json.Unmarshal([]byte(body), &response); err != nil {
		t.Fatal(err)
	}
	rule := response.Policies[0].HeaderRules[0]
	if rule.Label != "ci-pipeline" || rule.Name != "X-EntryGuard-Key" || rule.ExpiresAt == nil || !rule.ExpiresAt.Equal(t0.Add(time.Hour)) {
		t.Fatalf("parsed: %+v", rule)
	}
}

func TestTheServerChecksForwardedHeadersAndCountsWhatARuleLetThrough(t *testing.T) {
	s := NewStore()
	p := previewPolicy("deny")
	p.HeaderRules = []HeaderRule{ciRule()}
	s.Replace([]Policy{p}, t0)
	srv := newTestServer(s)
	h := srv.Handler()

	request := func(key string) *httptest.ResponseRecorder {
		req := httptest.NewRequest("GET", "/authz/preview", nil)
		req.Header.Set("X-Forwarded-For", "192.0.2.1")
		if key != "" {
			req.Header.Set("X-EntryGuard-Key", key)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		return rec
	}
	if rec := request(""); rec.Code != http.StatusForbidden {
		t.Fatalf("without the header: %d", rec.Code)
	}
	if rec := request("wrong"); rec.Code != http.StatusForbidden {
		t.Fatalf("wrong value: %d", rec.Code)
	}
	for i := 0; i < 2; i++ {
		rec := request(ciSecret)
		if rec.Code != http.StatusOK {
			t.Fatalf("right value: %d", rec.Code)
		}
		// The answer never carries the secret or the rule's name back towards the client
		if strings.Contains(rec.Body.String(), ciSecret) || strings.Contains(rec.Body.String(), "ci-pipeline") {
			t.Fatalf("leaked: %s", rec.Body.String())
		}
	}
	// A request the address alone admitted is not credited to the rule
	if rec, _ := call(t, h, "GET", "/authz/preview", "203.0.113.5"); rec.Code != http.StatusOK {
		t.Fatalf("listed address: %d", rec.Code)
	}

	counts := srv.takeHeaderRuleCounts()
	if len(counts) != 1 || counts[0] != `"preview/ci-pipeline"=2` {
		t.Fatalf("counts: %v", counts)
	}
	if again := srv.takeHeaderRuleCounts(); len(again) != 0 {
		t.Fatalf("counts are per minute: %v", again)
	}
}
