package keygen

import (
	"math/bits"
	"regexp"
	"strings"
	"testing"
)

// The optimised matching must find exactly the same keys as the original expression
func TestRegexMatcher(t *testing.T) {
	patterns := []string{
		// README examples
		`word`, `^.{0,10}word`, `word1.*word2`, `^[s5][o0][l1]ar`, `^(best|next)[/+]`, `^pc7[+/]`,
		// prefix filter
		`^a`, `^[ab]+c`, `^[^a]+b`, `^([^a]c?)+b`, `^(a|bc|def)x?`, `^(?:k|s)`, `^[^a-m]`, `^a|b$`, `^a|^b`, `(^a)`, `^(^a|b)`,
		`^.b`, `^a{2}`, `^a*b`, `^(a|)b`, `^a??b`, `^(Ab|aB|a[x-z])`, `^[+/]{1}a?`, `^a+\+`, `^(a|bc)[0-4]`,
		// character classes, escapes, flags
		`[048]=$`, `^\S[[:alpha:]]k`, `^\d\d`, `^\x41`, `^\Qa+\E`, `\bab\b`, `a{2,3}`, `^[A-C]`, `^A`,
		`^(?-i)a`, `^(?-i)A`, `(?m)^a`, `^\D\W`, `^[[:^digit:]][[:upper:]]`,
	}

	var keys []Key
	w := newKeyWalker()
	for range 2 {
		w.fill()
		keys = append(keys, w.public[:]...)
	}

	for _, caseSensitive := range []bool{true, false} {
		for _, pattern := range patterns {
			for _, flag := range []string{"", "(?i)"} {
				re := regexp.MustCompile(flag + pattern)
				c := New(Options{CaseSensitive: caseSensitive}, 0)
				c.RegexpMap[re] = &AtomicCounter{Value: 1}
				worker := c.newWorker(nil)

				for i := range keys {
					key := keys[i].String()
					if !caseSensitive {
						key = strings.ToLower(key)
					}
					if got, want := worker.isCandidate(&keys[i]), re.MatchString(key); got != want {
						t.Fatalf("%s (case-sensitive %v) on %s = %v, want %v", re, caseSensitive, key, got, want)
					}
				}
			}
		}
	}
}

func TestRegexPrefixFilter(t *testing.T) {
	tests := []struct {
		pattern string
		want    []int // number of values allowed for each character
	}{
		{`(?i)^pc7[+/]`, []int{2, 2, 1, 2}},
		{`(?i)^(best|next)[/+]`, []int{4, 2, 4, 2, 2}},
		{`(?i)^(a|bc)d`, []int{4}},
		{`(?i)^ab+c`, []int{2, 2}},
		{`(?i)^.a`, []int{64, 2}},
		{`(?i)^a?b`, nil},
		{`(?i)^a|b`, nil},
		{`(?i)word`, nil},
		{`(?i)^abcdefghijklmnop`, []int{2, 2, 2, 2, 2, 2, 2, 2, 2, 2}},
	}
	for _, tt := range tests {
		m := newRegexMatcher(regexp.MustCompile(tt.pattern), nil, false)
		if len(m.prefixFilter) != len(tt.want) {
			t.Errorf("%s: filter has %d characters, want %d", tt.pattern, len(m.prefixFilter), len(tt.want))
			continue
		}
		for i, mask := range m.prefixFilter {
			if got := bits.OnesCount64(mask); got != tt.want[i] {
				t.Errorf("%s: character %d allows %d values, want %d", tt.pattern, i, got, tt.want[i])
			}
		}
	}
}
