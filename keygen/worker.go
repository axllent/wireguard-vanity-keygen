package keygen

import (
	"fmt"
	"math"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Options struct
type Options struct {
	LimitResults  int
	Threads       int
	CaseSensitive bool
	Cores         int
	Timeout       string
}

// Cruncher struct

// AtomicCounter struct
type AtomicCounter struct {
	Value int64
}

// Dec decrements the counter and returns the new value
func (a *AtomicCounter) Dec() int64 {
	return atomic.AddInt64(&a.Value, -1)
}

// Get returns the current value of the counter
func (a *AtomicCounter) Get() int64 {
	return atomic.LoadInt64(&a.Value)
}

// Cruncher struct
type Cruncher struct {
	Options
	WordMap   map[string]*AtomicCounter
	RegexpMap map[*regexp.Regexp]*AtomicCounter
	Abort     atomic.Bool // set to true to abort processing
	timeout   time.Duration
	timedOut  atomic.Bool
}

// Pair struct
type Pair struct {
	Private string `json:"private"`
	Public  string `json:"public"`
}

// New returns a Cruncher
func New(options Options, timeout time.Duration) *Cruncher {
	return &Cruncher{
		Options:   options,
		WordMap:   make(map[string]*AtomicCounter),
		RegexpMap: make(map[*regexp.Regexp]*AtomicCounter),
		timeout:   timeout,
	}
}

// CalculateSpeed returns the average calculations per second, and the time per
// calculation, based on a 2 second run. This includes comparing keys to the current
// searches, so they should be added first.
func (c *Cruncher) CalculateSpeed() (int64, time.Duration) {
	var total atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()

	for range c.Cores {
		wg.Go(func() {
			w := c.newWorker(nil)
			for time.Since(start) < 2*time.Second {
				w.walker.fill()
				for i := range w.walker.public {
					w.isCandidate(&w.walker.public[i])
				}
				total.Add(walkerBatchSize)
			}
		})
	}
	wg.Wait()

	elapsed := time.Since(start)
	n := max(total.Load(), 1)
	return int64(float64(n) / elapsed.Seconds()), elapsed / time.Duration(n)
}

// EstimateDuration returns the average time to find a match with a probability of
// 1 in n. Durations which are too long to represent return the maximum duration.
func EstimateDuration(n, perSecond int64) time.Duration {
	ns := float64(n) / float64(perSecond) * float64(time.Second)
	if ns >= math.MaxInt64 {
		return math.MaxInt64
	}
	return time.Duration(ns)
}

// CalculateProbability calculates the probability that a string
// can be found. Case-insensitive letter matches [a-z] can be
// found in upper and lowercase combinations, so have a higher
// chance of being found than [0-9], / or +, or case-sensitive matches.
// The result is limited to the maximum int64.
func CalculateProbability(s string, caseSensitive bool) int64 {
	var nonAlphaProbability, alphaProbability int64
	nonAlphaProbability = 26 + 26 + 10 + 2
	// both the upper and lowercase letter match, so 2 in 64
	alphaProbability = nonAlphaProbability / 2
	if caseSensitive {
		alphaProbability = nonAlphaProbability
	}
	ascii := "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
	var p int64
	p = 1

	for _, char := range s {
		n := alphaProbability
		if !strings.Contains(ascii, string(char)) {
			n = nonAlphaProbability
		}
		if p > math.MaxInt64/n {
			return math.MaxInt64
		}
		p *= n
	}

	return p
}

// CollectToSlice will run till all the matching keys were calculated. This can take some time
func (c *Cruncher) CollectToSlice() []Pair {
	var matches []Pair
	c.Find(func(match Pair) {
		matches = append(matches, match)
	})
	return matches
}

// Find will invoke a callback function for each match to support some interactivity or at least feedback.
// The callback is never run concurrently.
func (c *Cruncher) Find(cb func(match Pair)) {
	var mu sync.Mutex
	safeCb := func(match Pair) {
		mu.Lock()
		defer mu.Unlock()
		cb(match)
	}

	if c.timeout != 0 {
		t := time.AfterFunc(c.timeout, func() {
			c.timedOut.Store(true)
			c.Abort.Store(true)
		})
		defer t.Stop()
	}

	var wg sync.WaitGroup
	for range c.Cores {
		wg.Go(func() {
			w := c.newWorker(safeCb)
			for !c.Abort.Load() {
				if w.crunch() {
					c.Abort.Store(true)
				}
			}
		})
	}
	wg.Wait()

	if c.timedOut.Load() {
		fmt.Printf("Timed out after %v\n", c.timeout)
	}
}
