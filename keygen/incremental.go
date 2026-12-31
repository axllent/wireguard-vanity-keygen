package keygen

import (
	"bytes"
	"crypto/ecdh"
	"encoding/binary"
	"math/bits"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
)

const (
	// walkerBatchSize is the number of consecutive keys which share a single field inversion.
	walkerBatchSize = 1024

	// walkerStep is the difference between consecutive private keys. Clamped private
	// keys are always a multiple of 8, so this is the smallest valid step.
	walkerStep = 8

	// maxFilterChars is the number of leading base64 characters held in 64 bits
	maxFilterChars = 10

	base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)

// walkerStepPoint is walkerStep * B, the difference between consecutive public keys
var walkerStepPoint = func() *edwards25519.Point {
	p := edwards25519.NewGeneratorPoint()
	return p.MultByCofactor(p) // the cofactor is 8
}()

// keyWalker generates consecutive key pairs from a random starting point, using one
// point addition per key rather than a full scalar multiplication.
//
// Keys from the same starting point are related: knowing one private key makes it easy
// to find the others. reset must be called after every key that is given to the user.
type keyWalker struct {
	batchStart PrivateKey         // private key of public[0]
	next       PrivateKey         // private key of point
	point      edwards25519.Point // public key of next

	public [walkerBatchSize]Key

	num, den, products [walkerBatchSize]field.Element
}

// newKeyWalker returns a keyWalker with a random starting point
func newKeyWalker() *keyWalker {
	w := &keyWalker{}
	w.reset()
	return w
}

// reset moves the walker to a new random starting point
func (w *keyWalker) reset() {
	k, err := newPrivateKey()
	if err != nil {
		panic(err)
	}
	w.seek(k)
}

// seek moves the walker to the given (clamped) private key
func (w *keyWalker) seek(k PrivateKey) {
	s, err := edwards25519.NewScalar().SetBytesWithClamping(k[:])
	if err != nil {
		panic("invalid private key: " + err.Error())
	}
	w.next = k
	w.point.ScalarBaseMult(s)
}

// fill calculates the next batch of public keys.
//
// The X25519 public key is the Montgomery u-coordinate, (Z+Y)/(Z-Y) in Edwards
// coordinates. Montgomery's trick replaces a division per key with a single inversion
// for the whole batch, plus three multiplications per key.
func (w *keyWalker) fill() {
	w.batchStart = w.next

	acc := new(field.Element).One()
	for i := range walkerBatchSize {
		_, y, z, _ := w.point.ExtendedCoordinates()
		w.num[i].Add(z, y)
		w.den[i].Subtract(z, y)
		w.products[i].Set(acc)
		acc.Multiply(acc, &w.den[i])
		w.point.Add(&w.point, walkerStepPoint)
	}

	acc.Invert(acc)

	var u field.Element
	for i := walkerBatchSize - 1; i >= 0; i-- {
		u.Multiply(acc, &w.products[i])
		acc.Multiply(acc, &w.den[i])
		u.Multiply(&u, &w.num[i])
		copy(w.public[i][:], u.Bytes())
	}

	w.next = w.batchStart.add(walkerBatchSize * walkerStep)
}

// private returns the private key for public[i]
func (w *keyWalker) private(i int) PrivateKey {
	return w.batchStart.add(uint64(i) * walkerStep)
}

// add returns the private key plus n, as a 256-bit little-endian integer
func (k PrivateKey) add(n uint64) PrivateKey {
	carry := n
	for i := 0; i < KeySize; i += 8 {
		var sum uint64
		sum, carry = bits.Add64(binary.LittleEndian.Uint64(k[i:]), carry, 0)
		binary.LittleEndian.PutUint64(k[i:], sum)
	}
	return k
}

// wordMatcher tests the leading bits of a public key against a word, which avoids
// having to base64-encode every key.
type wordMatcher struct {
	word    string
	counter *AtomicCounter
	// allowed has a bitmask of the acceptable base64 values for each leading character
	allowed []uint64
}

func newWordMatcher(word string, counter *AtomicCounter, caseSensitive bool) wordMatcher {
	alphabet := base64Alphabet
	if !caseSensitive {
		alphabet = strings.ToLower(alphabet)
	}

	m := wordMatcher{word: word, counter: counter}
	for i := 0; i < len(word) && i < maxFilterChars; i++ {
		var mask uint64
		for v := range len(alphabet) {
			if alphabet[v] == word[i] {
				mask |= 1 << v
			}
		}
		m.allowed = append(m.allowed, mask)
	}
	return m
}

// mayMatch returns whether a key starting with the given 64 bits (big-endian) matches
// the first maxFilterChars characters of the word.
func (m *wordMatcher) mayMatch(prefix uint64) bool {
	for _, mask := range m.allowed {
		if mask>>(prefix>>58)&1 == 0 {
			return false
		}
		prefix <<= 6
	}
	return true
}

type regexMatcher struct {
	regex   *regexp.Regexp
	counter *AtomicCounter
}

// incrementalWorker is the state of a single incremental search goroutine
type incrementalWorker struct {
	c       *Cruncher
	walker  *keyWalker
	words   []wordMatcher
	regexes []regexMatcher
	cb      func(match Pair)
}

func (c *Cruncher) newIncrementalWorker(cb func(match Pair)) *incrementalWorker {
	w := &incrementalWorker{c: c, walker: newKeyWalker(), cb: cb}
	for word, counter := range c.WordMap {
		w.words = append(w.words, newWordMatcher(word, counter, c.CaseSensitive))
	}
	for regex, counter := range c.RegexpMap {
		w.regexes = append(w.regexes, regexMatcher{regex, counter})
	}
	return w
}

// matchKey returns the base64 public key in the form which searches are compared to
func (w *incrementalWorker) matchKey(pub Key) string {
	s := pub.String()
	if !w.c.CaseSensitive {
		s = strings.ToLower(s)
	}
	return s
}

// crunch tests a batch of keys, returning true once all searches are complete
func (w *incrementalWorker) crunch() bool {
	// drop completed searches
	words := w.words[:0]
	for _, m := range w.words {
		if m.counter.Get() > 0 {
			words = append(words, m)
		}
	}
	w.words = words

	regexes := w.regexes[:0]
	for _, m := range w.regexes {
		if m.counter.Get() > 0 {
			regexes = append(regexes, m)
		}
	}
	w.regexes = regexes

	if len(w.words) == 0 && len(w.regexes) == 0 {
		return true
	}

	w.walker.fill()

	for i := range w.walker.public {
		if w.isCandidate(&w.walker.public[i]) && w.report(i) {
			// never return two keys from the same starting point, see keyWalker
			w.walker.reset()
			w.c.tested.Add(int64(i + 1))
			return false
		}
	}

	w.c.tested.Add(walkerBatchSize)
	return false
}

// isCandidate returns whether a public key appears to match any search
func (w *incrementalWorker) isCandidate(pub *Key) bool {
	prefix := binary.BigEndian.Uint64(pub[:8])
	for i := range w.words {
		if w.words[i].mayMatch(prefix) {
			return true
		}
	}

	if len(w.regexes) > 0 {
		matchKey := w.matchKey(*pub)
		for _, m := range w.regexes {
			if m.regex.MatchString(matchKey) {
				return true
			}
		}
	}
	return false
}

// report runs the callback for each search matched by key i of the current batch,
// returning whether there were any.
func (w *incrementalWorker) report(i int) bool {
	priv, pub := w.walker.private(i), w.walker.public[i]
	verifyPair(priv, pub)

	matchKey := w.matchKey(pub)
	pair := Pair{Private: priv.String(), Public: pub.String()}
	reported := false

	for _, m := range w.words {
		if strings.HasPrefix(matchKey, m.word) && m.counter.Dec() >= 0 {
			w.cb(pair)
			reported = true
		}
	}
	for _, m := range w.regexes {
		if m.regex.MatchString(matchKey) && m.counter.Dec() >= 0 {
			w.cb(pair)
			reported = true
		}
	}
	return reported
}

// verifyPair recalculates the public key using the standard library, and panics if it
// differs, so that an arithmetic error can never result in an unusable key.
func verifyPair(priv PrivateKey, pub Key) {
	k, err := ecdh.X25519().NewPrivateKey(priv[:])
	if err != nil {
		panic("invalid private key: " + err.Error())
	}
	if !bytes.Equal(k.PublicKey().Bytes(), pub[:]) {
		panic("incremental public key does not match its private key")
	}
}

// findIncremental is the incremental equivalent of Find
func (c *Cruncher) findIncremental(cb func(match Pair)) {
	var mu sync.Mutex
	safeCb := func(match Pair) {
		mu.Lock()
		defer mu.Unlock()
		cb(match)
	}

	if c.timeout > 0 {
		t := time.AfterFunc(c.timeout, func() {
			c.timedOut.Store(true)
			c.Abort.Store(true)
		})
		defer t.Stop()
	}

	var wg sync.WaitGroup
	for range c.Cores {
		wg.Go(func() {
			w := c.newIncrementalWorker(safeCb)
			for !c.Abort.Load() {
				if w.crunch() {
					return
				}
			}
		})
	}
	wg.Wait()
}

// calculateSpeedIncremental is the incremental equivalent of CalculateSpeed. It measures
// key generation only, which excludes the cost of regular expressions.
func (c *Cruncher) calculateSpeedIncremental() (int64, time.Duration) {
	var total atomic.Int64
	var wg sync.WaitGroup
	start := time.Now()

	for range c.Cores {
		wg.Go(func() {
			w := newKeyWalker()
			for time.Since(start) < 2*time.Second {
				w.fill()
				total.Add(walkerBatchSize)
			}
		})
	}
	wg.Wait()

	elapsed := time.Since(start)
	n := total.Load()
	return int64(float64(n) / elapsed.Seconds()), elapsed / time.Duration(n)
}

// Tested returns the number of keys tested by an incremental search
func (c *Cruncher) Tested() int64 {
	return c.tested.Load()
}
