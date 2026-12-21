package forwardauth

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"
)

func abuseList() Blocklist {
	return Blocklist{ID: "list-1", Entries: []Entry{
		{CIDR: "198.51.100.0/24"},
		{CIDR: "203.0.113.66/32", ExpiresAt: at(time.Hour)}, // a one-hour ban
		{CIDR: "192.0.2.4/31"},
		{CIDR: "2001:db8:bad::/48"},
	}}
}

func TestOpenPolicyAdmitsEveryoneWhoIsNotBlocked(t *testing.T) {
	s := NewStore()
	s.ReplaceAll([]Policy{{Name: "shop", Mode: ModeOpen, MaxStaleSeconds: 60, BlocklistIDs: []string{"list-1"}}},
		[]Blocklist{abuseList()}, t0)

	cases := []struct {
		ip     string
		want   bool
		reason string
	}{
		{"8.8.8.8", true, ReasonAllowed},
		{"198.51.100.9", false, ReasonBlocked}, // inside the /24
		{"198.51.101.9", true, ReasonAllowed},  // next to it
		{"203.0.113.66", false, ReasonBlocked}, // the single address
		{"203.0.113.67", true, ReasonAllowed},
		{"192.0.2.5", false, ReasonBlocked}, // second address of the /31
		{"192.0.2.6", true, ReasonAllowed},
		{"2001:db8:bad:1::7", false, ReasonBlocked},
		{"2001:db8:600d::7", true, ReasonAllowed},
		{"::ffff:198.51.100.9", false, ReasonBlocked}, // IPv4 written as IPv6 is the same client
	}
	for _, c := range cases {
		d := decide(t, s, "shop", c.ip, t0)
		if d.Allowed != c.want || d.Reason != c.reason {
			t.Errorf("%s: allowed=%v reason=%s, want %v %s", c.ip, d.Allowed, d.Reason, c.want, c.reason)
		}
		if !c.want && d.Status != http.StatusForbidden {
			t.Errorf("%s: status %d, want 403", c.ip, d.Status)
		}
	}
}

func TestATimedBlockEndsOnItsOwn(t *testing.T) {
	s := NewStore()
	s.ReplaceAll([]Policy{{Name: "shop", Mode: ModeOpen, MaxStaleSeconds: 60, BlocklistIDs: []string{"list-1"}}},
		[]Blocklist{abuseList()}, t0)
	if d := decide(t, s, "shop", "203.0.113.66", t0.Add(59*time.Minute)); d.Allowed {
		t.Fatalf("still inside the ban: %+v", d)
	}
	// No sync since: the entry's own expiry is enough
	if d := decide(t, s, "shop", "203.0.113.66", t0.Add(61*time.Minute)); !d.Allowed {
		t.Fatalf("the ban has run out: %+v", d)
	}
	if d := decide(t, s, "shop", "198.51.100.9", t0.Add(61*time.Minute)); d.Allowed {
		t.Fatalf("a block without expiry stays: %+v", d)
	}
}

func TestOpenPolicyKeepsItsLastCopyWhenEntryGuardIsUnreachable(t *testing.T) {
	s := NewStore()
	// on_stale deny would take a public site down for everyone; open ignores it
	s.ReplaceAll([]Policy{{Name: "shop", Mode: ModeOpen, OnStale: "deny", MaxStaleSeconds: 60, BlocklistIDs: []string{"list-1"}}},
		[]Blocklist{abuseList()}, t0)
	later := t0.Add(6 * time.Hour)
	if d := decide(t, s, "shop", "8.8.8.8", later); !d.Allowed || d.Reason != ReasonAllowed {
		t.Fatalf("visitor after six hours without a sync: %+v", d)
	}
	if d := decide(t, s, "shop", "198.51.100.9", later); d.Allowed || d.Reason != ReasonBlocked {
		t.Fatalf("blocked address after six hours without a sync: %+v", d)
	}
}

func TestABlockBeatsEverythingElseARequestPresents(t *testing.T) {
	key := "egh_0123456789abcdefghijklmnopqrstuvwxyzABCD"
	policy := Policy{
		Name: "admin", Mode: ModeIP, OnStale: "allow", MaxStaleSeconds: 60,
		Entries:      []Entry{{CIDR: "198.51.100.9/32"}, {CIDR: "203.0.113.5/32"}},
		HeaderRules:  []HeaderRule{{Label: "ci", Name: "X-EntryGuard-Key", ValueSHA256: hashOf(key)}},
		BlocklistIDs: []string{"list-1"},
	}
	s := NewStore()
	s.ReplaceAll([]Policy{policy}, []Blocklist{abuseList()}, t0)
	header := http.Header{"X-Entryguard-Key": []string{key}}

	// On the allowlist and on the blocklist: blocked
	if d := decide(t, s, "admin", "198.51.100.9", t0); d.Allowed || d.Reason != ReasonBlocked {
		t.Fatalf("allowed address that is blocked: %+v", d)
	}
	// A valid header rule does not help either
	if d := s.DecideHTTP("admin", netip.MustParseAddr("198.51.100.9"), true, "", header, t0); d.Allowed || d.Reason != ReasonBlocked {
		t.Fatalf("header rule from a blocked address: %+v", d)
	}
	// The rest of the policy works as before
	if d := decide(t, s, "admin", "203.0.113.5", t0); !d.Allowed {
		t.Fatalf("allowed address: %+v", d)
	}
	if d := decide(t, s, "admin", "8.8.8.8", t0); d.Allowed || d.Reason != ReasonNotAllowed {
		t.Fatalf("an address that is neither allowed nor blocked: %+v", d)
	}
	if d := s.DecideHTTP("admin", netip.MustParseAddr("8.8.8.8"), true, "", header, t0); !d.Allowed || d.HeaderRule != "ci" {
		t.Fatalf("header rule from an unblocked address: %+v", d)
	}
	// Without a client address nobody can say whether the caller is blocked, so the header is not enough
	if d := s.DecideHTTP("admin", netip.Addr{}, false, "", header, t0); d.Allowed || d.Reason != ReasonNoClientIP {
		t.Fatalf("header rule without a client address on a policy with a blocklist: %+v", d)
	}
	// Stale with on_stale allow: everyone passes except the addresses the last copy blocks
	stale := t0.Add(10 * time.Minute)
	if d := decide(t, s, "admin", "8.8.8.8", stale); !d.Allowed || d.Reason != ReasonStaleAllow {
		t.Fatalf("stale allow: %+v", d)
	}
	if d := decide(t, s, "admin", "198.51.100.9", stale); d.Allowed || d.Reason != ReasonBlocked {
		t.Fatalf("blocked address while stale: %+v", d)
	}
}

func TestPoliciesWithoutABlocklistAreUntouched(t *testing.T) {
	s := NewStore()
	s.ReplaceAll([]Policy{previewPolicy("deny"), {Name: "shop", Mode: ModeOpen, BlocklistIDs: []string{"list-1"}}},
		[]Blocklist{abuseList()}, t0)
	// 198.51.100.7 is allowed on preview and blocked on shop; the list belongs to shop only
	if d := decide(t, s, "preview", "198.51.100.7", t0); !d.Allowed {
		t.Fatalf("preview has no blocklist: %+v", d)
	}
	if d := decide(t, s, "shop", "198.51.100.7", t0); d.Allowed {
		t.Fatalf("shop blocks it: %+v", d)
	}
	// A header rule still stands in for a missing address where no blocklist is attached
	if _, signIn := s.UsesSignIn("shop"); signIn {
		t.Fatal("an open policy has no sign-in")
	}
}

func TestOpenPolicyNeedsAClientAddress(t *testing.T) {
	s := NewStore()
	s.ReplaceAll([]Policy{{Name: "shop", Mode: ModeOpen}}, nil, t0)
	if d := s.DecideHTTP("shop", netip.Addr{}, false, "", nil, t0); d.Allowed || d.Reason != ReasonNoClientIP {
		t.Fatalf("no client address: %+v", d)
	}
	// Open without any list attached is simply open
	if d := decide(t, s, "shop", "8.8.8.8", t0); !d.Allowed {
		t.Fatalf("open, nothing blocked: %+v", d)
	}
}

func TestAPolicyWhoseBlocklistWasNotSentAdmitsNobody(t *testing.T) {
	s := NewStore()
	skipped := s.ReplaceAll([]Policy{{Name: "shop", Mode: ModeOpen, BlocklistIDs: []string{"list-1", "list-2"}}},
		[]Blocklist{abuseList()}, t0)
	if len(skipped) != 1 || skipped[0] != "shop: blocklist list-2 was not sent" {
		t.Fatalf("skipped = %v", skipped)
	}
	if d := decide(t, s, "shop", "8.8.8.8", t0); d.Allowed || d.Status != http.StatusServiceUnavailable {
		t.Fatalf("an incomplete copy must not admit on trust: %+v", d)
	}
}

func TestBadBlocklistEntriesAreSkippedAndTheSameRangeTwiceKeepsTheLongerBlock(t *testing.T) {
	s := NewStore()
	skipped := s.ReplaceAll([]Policy{{Name: "shop", Mode: ModeOpen, BlocklistIDs: []string{"l"}}}, []Blocklist{{ID: "l", Entries: []Entry{
		{CIDR: "not-an-address"},
		{CIDR: "198.51.100.9/32", ExpiresAt: at(time.Hour)},
		{CIDR: "198.51.100.9/32"},
		{CIDR: "203.0.113.9/32"},
		{CIDR: "203.0.113.9/32", ExpiresAt: at(time.Hour)},
		{CIDR: "192.0.2.9/32", ExpiresAt: at(time.Hour)},
		{CIDR: "192.0.2.9/32", ExpiresAt: at(3 * time.Hour)},
	}}}, t0)
	if len(skipped) != 1 || skipped[0] != "blocklist l: not-an-address" {
		t.Fatalf("skipped = %v", skipped)
	}
	twoHours := t0.Add(2 * time.Hour)
	for _, ip := range []string{"198.51.100.9", "203.0.113.9", "192.0.2.9"} {
		if d := decide(t, s, "shop", ip, twoHours); d.Allowed {
			t.Errorf("%s: the longer block should still hold after two hours", ip)
		}
	}
	if d := decide(t, s, "shop", "192.0.2.9", t0.Add(4*time.Hour)); !d.Allowed {
		t.Errorf("192.0.2.9: both blocks have ended")
	}
}

func TestOlderEntryGuardWithoutBlocklistsStillWorks(t *testing.T) {
	// A response from a backend that predates blocklists has neither field
	var resp PoliciesResponse
	if err := json.Unmarshal([]byte(`{"version":"v1","policies":[{"name":"preview","onStale":"deny","maxStaleSeconds":60,
		"entries":[{"cidr":"203.0.113.0/24","expiresAt":null}],"mode":"ip"}],"signingKeys":[]}`), &resp); err != nil {
		t.Fatal(err)
	}
	s := NewStore()
	s.ReplaceAll(resp.Policies, resp.Blocklists, t0)
	if d := decide(t, s, "preview", "203.0.113.9", t0); !d.Allowed {
		t.Fatalf("allowed address: %+v", d)
	}
}

func TestServerRefusesABlockedAddressWithoutSayingWhy(t *testing.T) {
	s := NewStore()
	s.ReplaceAll([]Policy{{Name: "shop", Mode: ModeOpen, BlocklistIDs: []string{"list-1"}}}, []Blocklist{abuseList()}, t0)

	minimal := NewServer(s, "127.0.0.1:0", "X-Forwarded-For", false)
	minimal.now = func() time.Time { return t0 }
	req := httptest.NewRequest(http.MethodGet, "/authz/shop", nil)
	req.Header.Set("X-Forwarded-For", "8.8.8.8, 198.51.100.9") // the gateway appended the real client last
	rec := httptest.NewRecorder()
	minimal.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden || rec.Body.String() != "Forbidden\n" || rec.Header().Get("X-EntryGuard-Decision") != "" {
		t.Fatalf("minimal: %d %q %v", rec.Code, rec.Body.String(), rec.Header())
	}

	detailed := NewServer(s, "127.0.0.1:0", "X-Forwarded-For", true)
	detailed.now = func() time.Time { return t0 }
	rec = httptest.NewRecorder()
	detailed.Handler().ServeHTTP(rec, req)
	var body authzBody
	if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
		t.Fatal(err)
	}
	if rec.Code != http.StatusForbidden || body.Reason != ReasonBlocked || rec.Header().Get("X-EntryGuard-Decision") != ReasonBlocked {
		t.Fatalf("detailed: %d %+v", rec.Code, body)
	}

	// A forged first entry does not unblock: only the address the gateway appended counts
	req = httptest.NewRequest(http.MethodGet, "/authz/shop", nil)
	req.Header.Set("X-Forwarded-For", "198.51.100.9, 8.8.8.8")
	rec = httptest.NewRecorder()
	minimal.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("visitor behind a proxy chain that mentions a blocked address: %d", rec.Code)
	}
}

func TestSyncerPassesBlocklistsToTheStore(t *testing.T) {
	fetcher := &fakeFetcher{resp: &PoliciesResponse{Version: "v1",
		Policies:   []Policy{{Name: "shop", Mode: ModeOpen, BlocklistIDs: []string{"list-1"}}},
		Blocklists: []Blocklist{abuseList()}}}
	s := NewStore()
	syncer := NewSyncer(fetcher, s, time.Second)
	syncer.now = func() time.Time { return t0 }
	syncer.SyncOnce()
	if d := decide(t, s, "shop", "198.51.100.9", t0); d.Allowed {
		t.Fatalf("blocked after sync: %+v", d)
	}
	// The next version no longer lists it
	fetcher.resp = &PoliciesResponse{Version: "v2",
		Policies:   []Policy{{Name: "shop", Mode: ModeOpen, BlocklistIDs: []string{"list-1"}}},
		Blocklists: []Blocklist{{ID: "list-1"}}}
	syncer.SyncOnce()
	if d := decide(t, s, "shop", "198.51.100.9", t0); !d.Allowed {
		t.Fatalf("unblocked after the next sync: %+v", d)
	}
}

// Ten thousand ranges must not cost ten thousand comparisons per request.
func TestLookupInTenThousandRangesIsFast(t *testing.T) {
	entries := make([]Entry, 0, 10_000)
	for i := 0; i < 10_000; i++ {
		entries = append(entries, Entry{CIDR: fmt.Sprintf("198.%d.%d.%d/32", 18+i%2, (i/256)%256, i%256)})
	}
	entries = append(entries, Entry{CIDR: "203.0.113.0/24"}, Entry{CIDR: "2001:db8::/32"})
	s := NewStore()
	s.ReplaceAll([]Policy{{Name: "shop", Mode: ModeOpen, BlocklistIDs: []string{"big"}}}, []Blocklist{{ID: "big", Entries: entries}}, t0)

	miss, hit := netip.MustParseAddr("8.8.8.8"), netip.MustParseAddr("203.0.113.200")
	start := time.Now()
	for i := 0; i < 100_000; i++ {
		if s.Decide("shop", miss, t0).Reason != ReasonAllowed || s.Decide("shop", hit, t0).Reason != ReasonBlocked {
			t.Fatal("wrong decision")
		}
	}
	if perDecision := time.Since(start) / 200_000; perDecision > 20*time.Microsecond {
		t.Fatalf("%s per decision with 10,000 ranges", perDecision)
	}
}
