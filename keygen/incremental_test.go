package keygen

import (
	"bytes"
	"encoding/base64"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"filippo.io/edwards25519"
)

func TestKeyWalker(t *testing.T) {
	w := newKeyWalker()

	// carries through the low 64 bits part way through the first batch
	k, err := newPrivateKey()
	if err != nil {
		t.Fatal(err)
	}
	for i := range 8 {
		k[i] = 0xff
	}
	k[0], k[1] = 0xf8, 0xf0
	w.seek(k)

	for range 3 {
		w.fill()
		for i := range w.public {
			verifyPair(w.private(i), w.public[i]) // panics on mismatch
		}
	}

	previous := w.next
	w.reset()
	if w.next == previous {
		t.Fatal("reset did not change the starting point")
	}
}

// Each batch is calculated from the previous one, so errors would carry forward
func TestKeyWalkerLongRun(t *testing.T) {
	w := newKeyWalker()
	for range 2000 {
		w.fill()
	}
	for i := range w.public {
		verifyPair(w.private(i), w.public[i])
	}
}

// Compare to scalar multiplication using the library
func TestWalkerOffsets(t *testing.T) {
	offsets := walkerOffsets()
	for i := range offsets {
		n := uint64(i+1) * walkerStep
		if i == walkerPairs {
			n = walkerBatchSize * walkerStep // the distance to the next centre
		}
		k := PrivateKey{}.add(n)
		s, err := edwards25519.NewScalar().SetCanonicalBytes(k[:])
		if err != nil {
			t.Fatal(err)
		}
		want := new(edwards25519.Point).ScalarBaseMult(s).BytesMontgomery()
		if !bytes.Equal(offsets[i].u.Bytes(), want) {
			t.Fatalf("offset %d is not %d * B", i, n)
		}
	}
}

func TestPrivateKeyAdd(t *testing.T) {
	var k PrivateKey
	for i := range 31 {
		k[i] = 0xff
	}
	k[0] = 0xf8
	k[31] = 0x40
	got := k.add(8)
	want := PrivateKey{31: 0x41}
	if got != want {
		t.Fatalf("got %x, want %x", got, want)
	}
}

func TestWordMatcher(t *testing.T) {
	w := newKeyWalker()
	w.fill()
	for _, caseSensitive := range []bool{true, false} {
		for i := range w.public {
			pub := w.public[i]
			key := pub.String()
			// a word taken from another key, sharing this key's first characters
			mixed := key[:i%8] + w.public[(i+1)%walkerBatchSize].String()[i%8:9]
			for _, word := range []string{key[:1], key[:9], key[:20], mixed, "a", "+", "/"} {
				if !caseSensitive {
					key, word = strings.ToLower(key), strings.ToLower(word)
				}
				m := newWordMatcher(word, nil, caseSensitive)
				var prefix uint64
				for _, b := range pub[:8] {
					prefix = prefix<<8 | uint64(b)
				}
				want := strings.HasPrefix(key, word[:min(len(word), maxFilterChars)])
				if got := m.mayMatch(prefix); got != want {
					t.Fatalf("mayMatch(%q, %q) = %v, want %v", key, word, got, want)
				}
			}
		}
	}
}

// Every key must be matched exactly as if it were generated, encoded and compared
// individually, as missed matches would otherwise go unnoticed.
func TestIsCandidate(t *testing.T) {
	tests := []struct {
		word, regex   string
		caseSensitive bool
	}{
		{word: "a"},
		{word: "te"},
		{word: "tE", caseSensitive: true},
		{word: "+"},
		{word: "/", caseSensitive: true},
		{word: "9"},
		{regex: `^[s5][o0]`},
		{regex: `(?i)^(ab|x)[/+]?`},
		{regex: `[048]=$`, caseSensitive: true},
		{regex: `A.*B{2}`, caseSensitive: true},
	}

	var publicKeys []Key // from the walker
	var encoded []string // the same keys, calculated individually
	walker := newKeyWalker()
	for range 4 {
		walker.fill()
		for i := range walker.public {
			priv := walker.private(i)
			publicKeys = append(publicKeys, walker.public[i])
			encoded = append(encoded, priv.Public().String())
		}
	}

	for _, tt := range tests {
		c := New(Options{CaseSensitive: tt.caseSensitive}, 0)
		var re *regexp.Regexp
		if tt.regex != "" {
			re = regexp.MustCompile(tt.regex)
			c.RegexpMap[re] = &AtomicCounter{Value: 1}
		} else {
			c.WordMap[tt.word] = &AtomicCounter{Value: 1}
		}
		w := c.newWorker(nil)

		for i, key := range encoded {
			if !tt.caseSensitive {
				key = strings.ToLower(key)
			}
			want := strings.HasPrefix(key, tt.word)
			if re != nil {
				want = re.MatchString(key)
			}
			if got := w.isCandidate(&publicKeys[i]); got != want {
				t.Fatalf("%+v: isCandidate(%s) = %v, want %v", tt, key, got, want)
			}
		}
	}
}

// Results from the same starting point are valid keys, but knowing one private key
// would reveal the others. verifyPair can not detect this.
func TestResultsAreUnrelated(t *testing.T) {
	const limit = 1000
	c := New(Options{Cores: 4}, 0)
	c.WordMap["a"] = &AtomicCounter{Value: limit}
	c.WordMap["b"] = &AtomicCounter{Value: limit}

	results := c.CollectToSlice()
	if len(results) != 2*limit {
		t.Errorf("got %d results, want %d", len(results), 2*limit)
	}

	var privates []*big.Int
	for _, p := range results {
		raw, err := base64.StdEncoding.DecodeString(p.Private)
		if err != nil {
			t.Fatal(err)
		}
		slices.Reverse(raw)
		privates = append(privates, new(big.Int).SetBytes(raw))
	}
	slices.SortFunc(privates, (*big.Int).Cmp)
	for i := 1; i < len(privates); i++ {
		if new(big.Int).Sub(privates[i], privates[i-1]).BitLen() < 128 {
			t.Fatal("results have related private keys")
		}
	}
}

func TestFindMultiple(t *testing.T) {
	const limit = 5
	for _, caseSensitive := range []bool{true, false} {
		c := New(Options{Cores: 4, CaseSensitive: caseSensitive}, 0)
		c.WordMap["ab"] = &AtomicCounter{Value: limit}
		c.WordMap["x/"] = &AtomicCounter{Value: limit}
		re := regexp.MustCompile(`^z[0-9]`)
		c.RegexpMap[re] = &AtomicCounter{Value: limit}

		var ab, x, z int
		for _, p := range c.CollectToSlice() {
			key := p.Public
			if !caseSensitive {
				key = strings.ToLower(key)
			}
			switch {
			case strings.HasPrefix(key, "ab"):
				ab++
			case strings.HasPrefix(key, "x/"):
				x++
			case re.MatchString(key):
				z++
			default:
				t.Errorf("unexpected result %s", p.Public)
			}

			raw, err := base64.StdEncoding.DecodeString(p.Private)
			if err != nil {
				t.Fatal(err)
			}
			pub, err := base64.StdEncoding.DecodeString(p.Public)
			if err != nil {
				t.Fatal(err)
			}
			verifyPair(PrivateKey(raw), Key(pub))
		}
		if ab != limit || x != limit || z != limit {
			t.Errorf("got %d, %d and %d results, want %d of each", ab, x, z, limit)
		}
	}
}

// Words are only partially compared by the filter if longer than maxFilterChars
func TestReportLongWords(t *testing.T) {
	w := newKeyWalker()
	w.fill()
	key := w.public[5].String()
	other := "A"
	if key[14] == 'A' {
		other = "B"
	}

	for word, want := range map[string]int{key[:15]: 1, key: 1, key[:14] + other: 0} {
		c := New(Options{CaseSensitive: true}, 0)
		c.WordMap[word] = &AtomicCounter{Value: 2}
		got := 0
		worker := c.newWorker(func(Pair) { got++ })
		worker.walker = w
		if !worker.isCandidate(&w.public[5]) {
			t.Errorf("%q should be a candidate for %q", key, word)
		}
		if reported := worker.report(5); reported != (want > 0) || got != want {
			t.Errorf("searching %q for %q found %d results, want %d", key, word, got, want)
		}
	}
}

// A key matching several searches is reported for each, but never with another key
// from the same starting point.
func TestOverlappingSearches(t *testing.T) {
	c := New(Options{}, 0)
	c.WordMap["a"] = &AtomicCounter{Value: 1}
	c.WordMap["A"] = &AtomicCounter{Value: 1} // the same, as searches are case-insensitive
	c.RegexpMap[regexp.MustCompile("^a")] = &AtomicCounter{Value: 1}

	var results []Pair
	w := c.newWorker(func(p Pair) { results = append(results, p) })
	for !w.crunch() {
	}
	if len(results) != 3 || results[0] != results[1] || results[0] != results[2] {
		t.Errorf("expected the same key for all 3 searches, got %d results", len(results))
	}
}

func TestNegativeTimeout(t *testing.T) {
	c := New(Options{Cores: 1}, -time.Second)
	c.WordMap["aaaaaaaaaaaaaaaaaaaa"] = &AtomicCounter{Value: 1}
	c.Find(func(Pair) {})
	if !c.timedOut.Load() {
		t.Error("search did not time out")
	}
}

func TestTimeout(t *testing.T) {
	c := New(Options{Cores: 2}, 100*time.Millisecond)
	c.WordMap["aaaaaaaaaaaaaaaaaaaa"] = &AtomicCounter{Value: 1}
	start := time.Now()
	if got := c.CollectToSlice(); len(got) != 0 {
		t.Errorf("unexpected results %v", got)
	}
	if !c.timedOut.Load() || time.Since(start) > 5*time.Second {
		t.Error("search did not time out")
	}
}
