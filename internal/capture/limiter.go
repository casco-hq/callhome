package capture

import (
	"sync"
	"time"
)

type bucketEntry struct {
	tokens float64
	last   time.Time
}

// TokenBucketLimiter provides bounded-memory per-key token bucket rate limiting at the capture edge.
type TokenBucketLimiter struct {
	mu         sync.Mutex
	ratePerSec float64
	burst      float64
	maxEntries int
	entries    map[string]*bucketEntry
	lastSweep  time.Time
}

func NewTokenBucketLimiter(ratePerSec, burst float64, maxEntries int) *TokenBucketLimiter {
	if maxEntries <= 0 {
		maxEntries = 10000
	}
	return &TokenBucketLimiter{
		ratePerSec: ratePerSec,
		burst:      burst,
		maxEntries: maxEntries,
		entries:    make(map[string]*bucketEntry, 256),
		lastSweep:  time.Now(),
	}
}

func (l *TokenBucketLimiter) Allow(key string) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()

	if now.Sub(l.lastSweep) > time.Minute || len(l.entries) > l.maxEntries {
		cutoff := now.Add(-2 * time.Minute)
		for k, e := range l.entries {
			if e.last.Before(cutoff) {
				delete(l.entries, k)
			}
		}
		if len(l.entries) > l.maxEntries {
			// Hard cap safety valve against high-cardinality IP spray.
			l.entries = make(map[string]*bucketEntry, 256)
		}
		l.lastSweep = now
	}

	e, ok := l.entries[key]
	if !ok {
		l.entries[key] = &bucketEntry{tokens: l.burst - 1, last: now}
		return true
	}

	elapsed := now.Sub(e.last).Seconds()
	e.tokens += elapsed * l.ratePerSec
	if e.tokens > l.burst {
		e.tokens = l.burst
	}
	e.last = now
	if e.tokens < 1 {
		return false
	}
	e.tokens -= 1
	return true
}
