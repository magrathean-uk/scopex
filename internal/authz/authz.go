// Package authz provides bounded, process-local authentication state.
package authz

import (
	"container/list"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"math"
	"sync"
	"time"
)

type Hash [sha256.Size]byte

// Token returns a 256-bit opaque credential. Persist only its digest.
func Token() string {
	var raw [32]byte
	rand.Read(raw[:])
	return base64.RawURLEncoding.EncodeToString(raw[:])
}

func Digest(token string) Hash { return sha256.Sum256([]byte(token)) }

func ValidToken(token string) bool {
	if len(token) != 43 {
		return false
	}
	data, err := base64.RawURLEncoding.Strict().DecodeString(token)
	return err == nil && len(data) == 32
}

func Equal(a, b []byte) bool { return subtle.ConstantTimeCompare(a, b) == 1 }

// Owner is a party that entries are charged to, with the number it may hold.
type Owner struct {
	Name  string
	Quota int
}

type item[T any] struct {
	key     Hash
	value   T
	expires time.Time
	global  *list.Element
	charges []charge
}

// charge is an entry's place in the list of one of its owners.
type charge struct {
	owner   string
	element *list.Element
}

// Expiring keeps short-lived state behind hashed credentials or compound keys.
// Entries stored with PutFor or PutForAll are charged to their owners (a client
// address, or a member and the organisation), which hold at most their quota;
// when the table is full the oldest entry is evicted instead of refusing new
// clients.
type Expiring[T any] struct {
	mu        sync.Mutex
	items     map[Hash]*item[T]
	order     *list.List // oldest first
	owners    map[string]*list.List
	capacity  int
	nextSweep time.Time
}

func NewExpiring[T any](capacity int) *Expiring[T] {
	return &Expiring[T]{items: make(map[Hash]*item[T]), order: list.New(), owners: make(map[string]*list.List), capacity: capacity}
}

func (s *Expiring[T]) sweep(now time.Time) {
	if now.Before(s.nextSweep) {
		return
	}
	for e := s.order.Front(); e != nil; {
		next := e.Next()
		if record := e.Value.(*item[T]); !now.Before(record.expires) {
			s.remove(record)
		}
		e = next
	}
	s.nextSweep = now.Add(time.Minute)
}

func (s *Expiring[T]) remove(record *item[T]) {
	delete(s.items, record.key)
	s.order.Remove(record.global)
	for _, c := range record.charges {
		owned := s.owners[c.owner]
		owned.Remove(c.element)
		if owned.Len() == 0 {
			delete(s.owners, c.owner)
		}
	}
}

func (s *Expiring[T]) insert(key Hash, owners []Owner, value T, expires time.Time) {
	if old, exists := s.items[key]; exists {
		s.remove(old)
	}
	record := &item[T]{key: key, value: value, expires: expires}
	record.global = s.order.PushBack(record)
	for _, owner := range owners {
		owned := s.owners[owner.Name]
		if owned == nil {
			owned = list.New()
			s.owners[owner.Name] = owned
		}
		record.charges = append(record.charges, charge{owner.Name, owned.PushBack(record)})
	}
	s.items[key] = record
}

// Put stores an authenticated caller's entry and refuses when the table is full.
func (s *Expiring[T]) Put(key Hash, value T, now time.Time, ttl time.Duration) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(now)
	if _, exists := s.items[key]; !exists && len(s.items) >= s.capacity {
		return false
	}
	s.insert(key, nil, value, now.Add(ttl))
	return true
}

// PutFor stores an anonymous entry charged to owner. The owner's oldest entry
// makes room past quota, and the table's oldest entry makes room when full, so
// one client can only displace state, never block another client.
func (s *Expiring[T]) PutFor(owner string, quota int, key Hash, value T, now time.Time, ttl time.Duration) {
	s.PutForAll([]Owner{{owner, quota}}, key, value, now, ttl)
}

// PutForAll is PutFor for an entry that counts against several owners. List the
// narrowest first: a member past its own quota then loses its own oldest entry
// and leaves those of its organisation alone. Names must be distinct.
func (s *Expiring[T]) PutForAll(owners []Owner, key Hash, value T, now time.Time, ttl time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sweep(now)
	if old, exists := s.items[key]; exists {
		s.remove(old)
	}
	for _, owner := range owners {
		if owned := s.owners[owner.Name]; owned != nil {
			for owned.Len() > 0 && owned.Len() >= owner.Quota {
				s.remove(owned.Front().Value.(*item[T]))
			}
		}
	}
	for len(s.items) >= s.capacity {
		s.remove(s.order.Front().Value.(*item[T]))
	}
	s.insert(key, owners, value, now.Add(ttl))
}

// Len reports the number of stored entries, including expired ones not yet swept.
func (s *Expiring[T]) Len() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.items)
}

func (s *Expiring[T]) Get(key Hash, now time.Time) (T, bool) {
	return s.get(key, now, nil)
}

// Take consumes a value only when it is live and belongs to the caller.
func (s *Expiring[T]) Take(key Hash, now time.Time, belongs func(T) bool) (T, bool) {
	return s.get(key, now, belongs)
}

func (s *Expiring[T]) get(key Hash, now time.Time, belongs func(T) bool) (T, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var zero T
	record, ok := s.items[key]
	if !ok {
		return zero, false
	}
	if !now.Before(record.expires) {
		s.remove(record)
		return zero, false
	}
	if belongs != nil {
		if !belongs(record.value) {
			return zero, false
		}
		s.remove(record)
	}
	return record.value, true
}

type bucket struct {
	key       string
	available float64
	updated   time.Time
	element   *list.Element
}

// Limiter refills a bounded set of token buckets over a one-minute interval.
// When the key space is full the least recently used bucket is evicted, so a
// flood of new keys resets other buckets to full rather than denying them.
type Limiter struct {
	mu        sync.Mutex
	buckets   map[string]*bucket
	order     *list.List // least recently used first
	perMinute float64    // tokens per window
	window    time.Duration
	capacity  int
	nextSweep time.Time
}

func NewLimiter(perMinute, capacity int) *Limiter {
	return NewWindowLimiter(perMinute, time.Minute, capacity)
}

// NewWindowLimiter allows n requests per window for each key.
func NewWindowLimiter(n int, window time.Duration, capacity int) *Limiter {
	return &Limiter{buckets: make(map[string]*bucket), order: list.New(), perMinute: float64(n), window: window, capacity: capacity}
}

func (l *Limiter) Allow(key string, now time.Time) bool {
	ok, _ := l.AllowWait(key, now)
	return ok
}

// AllowWait also tells a refused caller how long the next token takes.
func (l *Limiter) AllowWait(key string, now time.Time) (ok bool, wait time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	if !now.Before(l.nextSweep) {
		for e := l.order.Front(); e != nil; {
			next := e.Next()
			if b := e.Value.(*bucket); now.Sub(b.updated) >= l.window {
				delete(l.buckets, b.key)
				l.order.Remove(e)
			}
			e = next
		}
		l.nextSweep = now.Add(min(l.window, time.Minute))
	}
	b, exists := l.buckets[key]
	if !exists {
		for len(l.buckets) >= l.capacity {
			oldest := l.order.Front().Value.(*bucket)
			delete(l.buckets, oldest.key)
			l.order.Remove(oldest.element)
		}
		b = &bucket{key: key, available: l.perMinute, updated: now}
		b.element = l.order.PushBack(b)
		l.buckets[key] = b
	} else {
		l.order.MoveToBack(b.element)
	}
	if now.After(b.updated) {
		b.available = min(l.perMinute, b.available+float64(now.Sub(b.updated))/float64(l.window)*l.perMinute)
		b.updated = now
	}
	if b.available < 1 {
		return false, time.Duration(math.Round((1 - b.available) * float64(l.window) / l.perMinute))
	}
	b.available--
	return true, 0
}
