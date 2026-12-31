package keygen

import (
	"encoding/base64"
	"math/big"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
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

func TestIncrementalFind(t *testing.T) {
	const limit = 5
	for _, caseSensitive := range []bool{true, false} {
		c := New(Options{Cores: 4, CaseSensitive: caseSensitive, Incremental: true}, 0)
		c.WordMap["ab"] = &AtomicCounter{Value: limit}
		c.WordMap["x/"] = &AtomicCounter{Value: limit}
		re := regexp.MustCompile(`^z[0-9]`)
		c.RegexpMap[re] = &AtomicCounter{Value: limit}

		var ab, x, z int
		var privates []*big.Int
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
			slices.Reverse(raw)
			privates = append(privates, new(big.Int).SetBytes(raw))
		}
		if ab != limit || x != limit || z != limit {
			t.Errorf("got %d, %d and %d results, want %d of each", ab, x, z, limit)
		}

		// results must not come from the same starting point
		slices.SortFunc(privates, (*big.Int).Cmp)
		for i := 1; i < len(privates); i++ {
			if new(big.Int).Sub(privates[i], privates[i-1]).BitLen() < 128 {
				t.Error("results have related private keys")
			}
		}
	}
}

func TestIncrementalTimeout(t *testing.T) {
	c := New(Options{Cores: 2, Incremental: true}, 100*time.Millisecond)
	c.WordMap["aaaaaaaaaaaaaaaaaaaa"] = &AtomicCounter{Value: 1}
	start := time.Now()
	if got := c.CollectToSlice(); len(got) != 0 {
		t.Errorf("unexpected results %v", got)
	}
	if !c.timedOut.Load() || time.Since(start) > 5*time.Second {
		t.Error("search did not time out")
	}
}

func benchmarkIncremental(b *testing.B, setup func(c *Cruncher)) {
	c := New(Options{Incremental: true}, 0)
	setup(c)
	w := c.newIncrementalWorker(func(Pair) {})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i += walkerBatchSize {
		w.crunch()
	}
}

func BenchmarkIncrementalWord(b *testing.B) {
	benchmarkIncremental(b, func(c *Cruncher) {
		c.WordMap["abcdefgh"] = &AtomicCounter{Value: 1}
	})
}

func BenchmarkIncrementalRegex(b *testing.B) {
	benchmarkIncremental(b, func(c *Cruncher) {
		c.RegexpMap[regexp.MustCompile(`(?i)abcdefgh`)] = &AtomicCounter{Value: 1}
	})
}
