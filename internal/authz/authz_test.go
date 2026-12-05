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
	if !state.Put(key, 42, now, time.Minute) {
		t.Fatal("could not store first item")
	}
	if _, ok := state.Take(key, now, func(int) bool { return false }); ok {
		t.Fatal("wrong binding consumed an item")
	}
	if state.Put(Digest(Token()), 10, now, time.Minute) {
		t.Fatal("over capacity")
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
	if !state.Put(key, 25, now, time.Minute) {
		t.Fatal("could not reuse space")
	}
	if _, ok := state.Get(key, now.Add(time.Minute)); ok {
		t.Fatal("expired item was returned")
	}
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
	if !rate.Allow("c", now.Add(time.Minute)) {
		t.Fatal("idle bucket did not expire")
	}
}

// F3: anonymous entries are charged to their owner; a flood from four owners
// displaces only their own state and never blocks another owner.
func TestExpiringOwnerQuotaAndEviction(t *testing.T) {
	now := time.Now()
	state := NewExpiring[int](100)
	for i := range 10000 {
		state.PutFor(string(rune('a'+i%4)), 16, Digest(Token()), i, now, time.Minute)
	}
	if state.Len() != 64 {
		t.Fatalf("owner quotas not applied: %d entries", state.Len())
	}
	real := Digest(Token())
	state.PutFor("victim", 16, real, 7, now, time.Minute)
	if v, ok := state.Take(real, now, func(int) bool { return true }); !ok || v != 7 {
		t.Fatal("flood blocked a new owner")
	}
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
