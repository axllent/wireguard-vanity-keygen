package keygen

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"math/bits"
	"strings"
	"sync"

	"filippo.io/edwards25519"
	"filippo.io/edwards25519/field"
	fp "github.com/cloudflare/circl/math/fp25519"
)

const (
	// walkerPairs is the number of keys on each side of the centre of a batch
	walkerPairs = 512

	// walkerBatchSize is the number of consecutive keys which share a single field inversion.
	walkerBatchSize = 2*walkerPairs + 1

	// walkerStep is the difference between consecutive private keys. Clamped private
	// keys are always a multiple of 8, so this is the smallest valid step.
	walkerStep = 8

	// maxKeyChars is the length of a base64-encoded key
	maxKeyChars = (KeySize + 2) / 3 * 4

	// maxFilterChars is the number of whole base64 characters held in 64 bits
	maxFilterChars = 10

	base64Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
)

// montgomeryA is the curve constant in v^2 = u^3 + A*u^2 + u
var montgomeryA = fp.Elt(smallElement(486662).Bytes())

// sqrtMinusAPlus2 is used to convert Edwards points to Montgomery points
var sqrtMinusAPlus2 = func() *field.Element {
	e := smallElement(486664)
	root, ok := new(field.Element).SqrtRatio(e.Negate(e), new(field.Element).One())
	if ok != 1 {
		panic("-(A+2) must be a square")
	}
	return root
}()

func smallElement(n uint64) *field.Element {
	var b [32]byte
	binary.LittleEndian.PutUint64(b[:], n)
	e, err := new(field.Element).SetBytes(b[:])
	if err != nil {
		panic(err)
	}
	return e
}

// montgomeryPoint is a point in affine Montgomery coordinates.
// The encoded u-coordinate is the X25519 public key.
//
// fp25519 is faster than the field package used for setup. Its results are not always
// fully reduced, so Modp is required before using one as a public key.
type montgomeryPoint struct {
	u, v fp.Elt
}

// set converts p, which can not be the identity:
//
//	u = (Z+Y) / (Z-Y)
//	v = sqrt(-(A+2)) * u * Z/X
func (m *montgomeryPoint) set(p *edwards25519.Point) {
	x, y, z, _ := p.ExtendedCoordinates()
	var sum, inv, u, v field.Element
	sum.Add(z, y)
	inv.Subtract(z, y)
	inv.Multiply(&inv, x)
	inv.Invert(&inv) // 1 / (X * (Z-Y))
	inv.Multiply(&inv, &sum)
	u.Multiply(&inv, x)
	v.Multiply(&inv, z)
	v.Multiply(&v, sqrtMinusAPlus2)
	m.u, m.v = fp.Elt(u.Bytes()), fp.Elt(v.Bytes())
}

// walkerOffsets returns the public keys of the differences from the centre of a batch.
// offsets[i] is (i+1) * walkerStep * B, and the last is the distance to the next centre.
var walkerOffsets = sync.OnceValue(func() *[walkerPairs + 1]montgomeryPoint {
	var offsets [walkerPairs + 1]montgomeryPoint
	step := edwards25519.NewGeneratorPoint()
	step.MultByCofactor(step) // the cofactor is 8, the same as walkerStep

	p := new(edwards25519.Point).Set(step)
	for i := range walkerPairs {
		offsets[i].set(p)
		p.Add(p, step)
	}
	// p is now (walkerPairs+1) * step
	for range walkerBatchSize - walkerPairs - 1 {
		p.Add(p, step)
	}
	offsets[walkerPairs].set(p)
	return &offsets
})

// keyWalker generates consecutive key pairs from a random starting point, without a
// scalar multiplication per key.
//
// Keys from the same starting point are related: knowing one private key makes it easy
// to find the others. reset must be called after every key that is given to the user.
type keyWalker struct {
	batchStart PrivateKey      // private key of public[0]
	next       PrivateKey      // batchStart of the next batch
	centre     montgomeryPoint // public key of the centre of the next batch
	offsets    *[walkerPairs + 1]montgomeryPoint

	public [walkerBatchSize]Key

	diffs, products [walkerPairs + 1]fp.Elt
}

// newKeyWalker returns a keyWalker with a random starting point
func newKeyWalker() *keyWalker {
	w := &keyWalker{offsets: walkerOffsets()}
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
	centre := k.add(walkerPairs * walkerStep)
	s, err := edwards25519.NewScalar().SetBytesWithClamping(centre[:])
	if err != nil {
		panic("invalid private key: " + err.Error())
	}
	w.next = k
	w.centre.set(new(edwards25519.Point).ScalarBaseMult(s))
}

// fill calculates the next batch of public keys.
//
// The batch is made of the centre C, and C+P and C-P for each offset P:
//
//	slope = (±Pv - Cv) / (Pu - Cu)
//	u     = slope^2 - A - Cu - Pu
//
// The divisor is the same for both, and Montgomery's trick replaces all of the
// divisions with a single inversion, plus three multiplications per divisor.
//
// A divisor is only zero if C is ±P. That requires the sum or difference of their
// private keys, which are multiples of 8, to be a multiple of 8 times the order of B.
// That is more than 2^255 + 2^127, so it is not possible for valid private keys.
func (w *keyWalker) fill() {
	w.batchStart = w.next
	w.next = w.batchStart.add(walkerBatchSize * walkerStep)

	c := w.centre
	var inv fp.Elt
	fp.SetOne(&inv)
	for i := range w.offsets {
		fp.Sub(&w.diffs[i], &w.offsets[i].u, &c.u)
		w.products[i] = inv
		fp.Mul(&inv, &inv, &w.diffs[i])
	}
	fp.Inv(&inv, &inv)

	var divisor, slope, u, sumA, sumAP, minusV fp.Elt
	fp.Add(&sumA, &c.u, &montgomeryA)
	fp.Neg(&minusV, &c.v)

	// invert sets divisor to 1 / diffs[i], and must be called from the last to the first
	invert := func(i int) {
		fp.Mul(&divisor, &inv, &w.products[i])
		fp.Mul(&inv, &inv, &w.diffs[i])
	}

	// the centre of the next batch also needs the v-coordinate
	p := &w.offsets[walkerPairs]
	invert(walkerPairs)
	fp.Add(&slope, &p.v, &minusV)
	fp.Mul(&slope, &slope, &divisor)
	fp.Sqr(&w.centre.u, &slope)
	fp.Sub(&w.centre.u, &w.centre.u, &sumA)
	fp.Sub(&w.centre.u, &w.centre.u, &p.u)
	fp.Sub(&w.centre.v, &c.u, &w.centre.u)
	fp.Mul(&w.centre.v, &w.centre.v, &slope)
	fp.Sub(&w.centre.v, &w.centre.v, &c.v)

	fp.Modp(&c.u)
	w.public[walkerPairs] = Key(c.u)
	for i := walkerPairs - 1; i >= 0; i-- {
		p := &w.offsets[i]
		invert(i)
		fp.Add(&sumAP, &sumA, &p.u)

		// C+P
		fp.Add(&slope, &minusV, &p.v)
		fp.Mul(&slope, &slope, &divisor)
		fp.Sqr(&u, &slope)
		fp.Sub(&u, &u, &sumAP)
		fp.Modp(&u)
		w.public[walkerPairs+1+i] = Key(u)

		// C-P
		fp.Sub(&slope, &minusV, &p.v)
		fp.Mul(&slope, &slope, &divisor)
		fp.Sqr(&u, &slope)
		fp.Sub(&u, &u, &sumAP)
		fp.Modp(&u)
		w.public[walkerPairs-1-i] = Key(u)
	}
}

// private returns the private key for public[i]
func (w *keyWalker) private(i int) PrivateKey {
	return w.batchStart.add(uint64(i) * walkerStep)
}

// add returns the private key plus n, as a 256-bit little-endian integer.
//
// Stepping past the largest clamped key (2^255) is not handled: the chance is
// negligible, and verifyPair would reject the resulting key.
func (k PrivateKey) add(n uint64) PrivateKey {
	carry := n
	for i := 0; i < KeySize; i += 8 {
		var sum uint64
		sum, carry = bits.Add64(binary.LittleEndian.Uint64(k[i:]), carry, 0)
		binary.LittleEndian.PutUint64(k[i:], sum)
	}
	return k
}

// prefixFilter tests 64 bits of a public key, usually the first, which avoids having to
// base64-encode every key. It has a bitmask of the allowed base64 values for each
// character, up to maxFilterChars.
type prefixFilter []uint64

const anyBase64Char = ^uint64(0)

// base64Mask returns the mask of the values for which the alphabet character is allowed
func base64Mask(alphabet string, allowed func(c rune) bool) uint64 {
	var mask uint64
	for v, c := range alphabet {
		if allowed(c) {
			mask |= 1 << v
		}
	}
	return mask
}

// mayMatch returns whether the given 64 bits (big-endian) of a key are allowed
func (f prefixFilter) mayMatch(prefix uint64) bool {
	for _, mask := range f {
		if mask>>(prefix>>58)&1 == 0 {
			return false
		}
		prefix <<= 6
	}
	return true
}

// wordMatcher tests public keys against a word. The filter only covers the first
// maxFilterChars characters.
type wordMatcher struct {
	word    string
	counter *AtomicCounter
	prefixFilter
}

func newWordMatcher(word string, counter *AtomicCounter, caseSensitive bool) wordMatcher {
	alphabet := base64Alphabet
	if !caseSensitive {
		word = strings.ToLower(word)
		alphabet = strings.ToLower(alphabet)
	}

	m := wordMatcher{word: word, counter: counter}
	for i := 0; i < len(word) && i < maxFilterChars; i++ {
		m.prefixFilter = append(m.prefixFilter, base64Mask(alphabet, func(c rune) bool {
			return c == rune(word[i])
		}))
	}
	return m
}

// worker is the state of a single search goroutine
type worker struct {
	c       *Cruncher
	walker  *keyWalker
	words   []wordMatcher
	regexes []regexMatcher
	cb      func(match Pair)
	buf     [maxKeyChars]byte // encoded key, reused to avoid allocations
}

func (c *Cruncher) newWorker(cb func(match Pair)) *worker {
	w := &worker{c: c, walker: newKeyWalker(), cb: cb}
	for word, counter := range c.WordMap {
		w.words = append(w.words, newWordMatcher(word, counter, c.CaseSensitive))
	}
	for regex, counter := range c.RegexpMap {
		w.regexes = append(w.regexes, newRegexMatcher(regex, counter, c.CaseSensitive))
	}
	return w
}

// matchKey returns the base64 public key in the form which searches are compared to
func (w *worker) matchKey(pub Key) string {
	s := pub.String()
	if !w.c.CaseSensitive {
		s = strings.ToLower(s)
	}
	return s
}

// crunch tests a batch of keys, returning true once all searches are complete
func (w *worker) crunch() bool {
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
			return false
		}
	}

	return false
}

// isCandidate returns whether a public key appears to match any search
func (w *worker) isCandidate(pub *Key) bool {
	prefix := binary.BigEndian.Uint64(pub[:8])
	for i := range w.words {
		if w.words[i].mayMatch(prefix) {
			return true
		}
	}

	encoded := false
	for i := range w.regexes {
		m := &w.regexes[i]
		if !m.mayMatch(binary.BigEndian.Uint64(pub[m.offset:])) {
			continue
		}
		if !encoded {
			w.encode(pub)
			encoded = true
		}
		if bytes.Contains(w.buf[:], m.literal) && m.fast.Match(w.buf[:]) {
			return true
		}
	}
	return false
}

// encode sets buf to the same value as matchKey
func (w *worker) encode(pub *Key) {
	base64.StdEncoding.Encode(w.buf[:], pub[:])
	if !w.c.CaseSensitive {
		for i, b := range w.buf {
			w.buf[i] = lowerASCII[b]
		}
	}
}

// lowerASCII is a lookup table, as branching on random characters is slow
var lowerASCII = func() (table [256]byte) {
	for i := range table {
		table[i] = byte(i)
		if i >= 'A' && i <= 'Z' {
			table[i] += 'a' - 'A'
		}
	}
	return table
}()

// report runs the callback for each search matched by key i of the current batch,
// returning whether there were any.
func (w *worker) report(i int) bool {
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
	if priv.Public() != pub {
		panic("public key does not match its private key")
	}
}
