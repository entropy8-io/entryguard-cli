package forwardauth

import (
	"log"
	"time"
)

// Fetcher gets the policies from EntryGuard. With an etag it may report notModified instead.
type Fetcher interface {
	FetchForwardAuthPolicies(etag string) (resp *PoliciesResponse, newETag string, notModified bool, err error)
}

// Syncer keeps the store current by polling EntryGuard.
type Syncer struct {
	fetcher  Fetcher
	store    *Store
	interval time.Duration
	etag     string
	failing  bool
	stopCh   chan struct{}
	now      func() time.Time
}

func NewSyncer(fetcher Fetcher, store *Store, interval time.Duration) *Syncer {
	return &Syncer{fetcher: fetcher, store: store, interval: interval, stopCh: make(chan struct{}), now: time.Now}
}

func (s *Syncer) Run() {
	log.Printf("[forward-auth] syncing policies every %s", s.interval)
	ticker := time.NewTicker(s.interval)
	defer ticker.Stop()
	s.SyncOnce()
	for {
		select {
		case <-ticker.C:
			s.SyncOnce()
		case <-s.stopCh:
			return
		}
	}
}

func (s *Syncer) Stop() {
	close(s.stopCh)
}

// SyncOnce does one poll. A failure leaves the store as it was: it keeps deciding from the last
// good copy until the policy's own staleness limit says otherwise.
func (s *Syncer) SyncOnce() {
	resp, etag, notModified, err := s.fetcher.FetchForwardAuthPolicies(s.etag)
	if err != nil {
		if !s.failing {
			log.Printf("[forward-auth] policy sync failed, deciding from the last copy: %v", err)
			s.failing = true
		}
		return
	}
	if s.failing {
		log.Printf("[forward-auth] policy sync recovered")
		s.failing = false
	}
	if notModified {
		s.store.MarkSynced(s.now())
		return
	}
	for _, kid := range s.store.SetSigningKeys(resp.SigningKeys) {
		log.Printf("[forward-auth] ignored a signing key this agent cannot use: %s", kid)
	}
	skipped := s.store.ReplaceAll(resp.Policies, resp.Blocklists, s.now())
	for _, entry := range skipped {
		log.Printf("[forward-auth] ignored an entry that is not an address or range: %s", entry)
	}
	entries := 0
	for _, p := range resp.Policies {
		entries += len(p.Entries)
	}
	blocked := 0
	for _, b := range resp.Blocklists {
		blocked += len(b.Entries)
	}
	if len(resp.Blocklists) > 0 {
		log.Printf("[forward-auth] policies updated: %d policies, %d entries, %d blocklists with %d blocked ranges (version %s)",
			len(resp.Policies), entries, len(resp.Blocklists), blocked, resp.Version)
	} else {
		log.Printf("[forward-auth] policies updated: %d policies, %d entries (version %s)", len(resp.Policies), entries, resp.Version)
	}
	s.etag = etag
}
