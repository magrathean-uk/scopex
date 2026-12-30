package authz

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestExpiringBindingExpiryAndConsumption(t *testing.T) {
	now := time.Now()
	state := NewExpiring[int](1)
	key := Digest(Token())
	state.PutFor("x", 1, key, 42, now, time.Minute)
	if _, ok := state.Take(key, now, func(int) bool { return false }); ok {
		t.Fatal("wrong binding consumed an item")
	}
	var read atomic.Int32
	var readers sync.WaitGroup
	for range 16 {
		readers.Go(func() {
			if _, ok := state.Take(key, now, func(v int) bool { return v == 42 }); ok {
				read.Add(1)
			}
		})
	}
	readers.Wait()
	if read.Load() != 1 {
		t.Fatal("single-use item was not consumed once")
	}
	state.PutFor("x", 1, key, 25, now, time.Minute)
	if v, ok := state.Get(key, now); !ok || v != 25 {
		t.Fatal("could not reuse space")
	}
	if _, ok := state.Get(key, now.Add(time.Minute)); ok {
		t.Fatal("expired item was returned")
	}
}

func (l *Limiter) Allow(key string, now time.Time) bool {
	ok, _ := l.AllowWait(key, now)
	return ok
}

func TestLimiterRefill(t *testing.T) {
	now := time.Now()
	rate := NewLimiter(2, 2)
	if !rate.Allow("a", now) || !rate.Allow("a", now) || rate.Allow("a", now) {
		t.Fatal("wrong starting burst")
	}
	if !rate.Allow("b", now) || !rate.Allow("c", now) {
		t.Fatal("a full key space refused a new client")
	}
	if !rate.Allow("a", now) || !rate.Allow("a", now) {
		t.Fatal("evicted bucket did not restart full")
	}
	if !rate.Allow("a", now.Add(30*time.Second)) || rate.Allow("a", now.Add(30*time.Second)) {
		t.Fatal("incorrect refill")
	}
	if !rate.Allow("d", now.Add(2*time.Minute)) || len(rate.buckets) != 1 || rate.order.Len() != 1 {
		t.Fatalf("idle buckets were kept: %d", len(rate.buckets))
	}
	// A partly refilled bucket asks only for the time that is still missing.
	later := now.Add(2 * time.Minute)
	rate.Allow("d", later)
	if ok, wait := rate.AllowWait("d", later.Add(10*time.Second)); ok || wait != 20*time.Second {
		t.Fatalf("partly refilled bucket: %v, wait %v", ok, wait)
	}
	if rate.Allow("d", later.Add(30*time.Second-time.Millisecond)) || !rate.Allow("d", later.Add(30*time.Second+time.Millisecond)) {
		t.Fatal("the next token did not arrive at the reported time")
	}
}

// Asking again for the same ceremony replaces its live entry, also for another
// owner: the old entry must leave the table, the order and its owner's quota.
func TestExpiringReplacesLiveEntry(t *testing.T) {
	now := time.Now()
	state := NewExpiring[int](2)
	key := Digest(Token())
	state.PutFor("before", 1, key, 1, now, time.Minute)
	state.PutFor("after", 1, key, 2, now, time.Minute)
	if v, ok := state.Get(key, now); !ok || v != 2 || state.Len() != 1 || state.order.Len() != 1 {
		t.Fatal("the live entry was not replaced")
	}
	if state.owners["before"] != nil || state.owners["after"].Len() != 1 {
		t.Fatal("the old owner is still charged")
	}
}

// F3: anonymous entries are charged to their owner. A member past its own quota
// loses its own entry, an organisation past its cap loses its oldest, and neither
// touches another organisation.
func TestExpiringMemberAndOrganisationQuotas(t *testing.T) {
	now := time.Now()
	state := NewExpiring[string](100)
	put := func(org, member, name string) {
		state.PutForAll([]Owner{{org + "/" + member, 2}, {org, 4}}, Digest(name), name, now, time.Minute)
	}
	check := func(step string, live, gone []string) {
		t.Helper()
		for _, name := range live {
			if _, ok := state.Get(Digest(name), now); !ok {
				t.Fatalf("%s: %s was displaced", step, name)
			}
		}
		for _, name := range gone {
			if _, ok := state.Get(Digest(name), now); ok {
				t.Fatalf("%s: %s was kept", step, name)
			}
		}
	}
	put("other", "x", "other-1")
	put("org", "a", "a-1")
	put("org", "b", "b-1")
	put("org", "b", "b-2")
	put("org", "b", "b-3")
	check("member quota", []string{"other-1", "a-1", "b-2", "b-3"}, []string{"b-1"})
	put("org", "c", "c-1")
	put("org", "c", "c-2")
	check("organisation cap", []string{"other-1", "b-2", "b-3", "c-1", "c-2"}, []string{"a-1"})
	for i := range 1000 {
		put("org", Token(), string(rune(i)))
	}
	if check("flood", []string{"other-1"}, []string{"b-2", "c-2"}); state.Len() != 5 {
		t.Fatalf("%d entries, want the organisation's 4 and 1", state.Len())
	}
	// Every charge ends with its entry, or a quota would shrink over time.
	put("other", "x", "last")
	state.PutForAll(nil, Digest("sweep"), "", now.Add(time.Minute), time.Minute)
	if len(state.owners) != 0 || state.Len() != 1 {
		t.Fatalf("%d owners are still charged", len(state.owners))
	}
	// A full table evicts its oldest entry instead of refusing a new owner.
	small := NewExpiring[int](3)
	first := Digest(Token())
	small.PutFor("x", 10, first, 1, now, time.Minute)
	for i := range 3 {
		small.PutFor(string(rune('p'+i)), 10, Digest(Token()), i, now, time.Minute)
	}
	if _, ok := small.Get(first, now); ok || small.Len() != 3 {
		t.Fatal("full table did not evict its oldest entry")
	}
}
