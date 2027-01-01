package keygen

import (
	"regexp"
	"testing"
)

// BenchmarkKeygenGenerationSpeed benchmarks the speed of generating new WireGuard private keys.
func BenchmarkKeygenGenerationSpeed(b *testing.B) {
	for b.Loop() {
		_, err := newPrivateKey()
		if err != nil {
			b.Fatalf("failed to generate private key: %v", err)
		}
	}
}

// benchmarkSearch benchmarks a single worker, including key generation and matching
func benchmarkSearch(b *testing.B, setup func(c *Cruncher)) {
	c := New(Options{}, 0)
	setup(c)
	w := c.newWorker(func(Pair) {})
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i += walkerBatchSize {
		w.crunch()
	}
}

func BenchmarkSearchWord(b *testing.B) {
	benchmarkSearch(b, func(c *Cruncher) {
		c.WordMap["abcdefgh"] = &AtomicCounter{Value: 1}
	})
}

func BenchmarkSearchRegex(b *testing.B) {
	benchmarkSearch(b, func(c *Cruncher) {
		c.RegexpMap[regexp.MustCompile(`(?i)abcdefgh`)] = &AtomicCounter{Value: 1}
	})
}

func BenchmarkSearchRegexPrefix(b *testing.B) {
	benchmarkSearch(b, func(c *Cruncher) {
		c.RegexpMap[regexp.MustCompile(`(?i)^[s5][o0][l1]ar[+/]`)] = &AtomicCounter{Value: 1 << 30}
	})
}
