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
		// repeats, and filters which skip the first characters
		`^.{4}a`, `^.{5}ab`, `^.{3,5}ab`, `^(..)+ab`, `^(.{4}){2,}a`, `^.{2}(.|..){2}a`, `^(ab|.{4})c`, `^.{4}(a|)b`, `^(?:.{4}a)?b`,
		`^(a|b){2}`, `^[^a]{2}b{1,2}c`, `^(a+.){2}`, `^(a+b){0,2}c`, `^.{4}(?-i)A`, `^.{0}a`, `^.{28}a`, `^.{32}a`, `^.{36}a`, `^.{42}[048]`, `^.{43}=`, `^.{1000}a`,
		// literals
		`a.{4}=$`, `ab.{3}c`, `(^|x)ab`, `ab|^c`, `a+b+c`, `(?-i)aB`, `ab$|cd`, `(ab){2}`, `=$`, `(?-i)A`,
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
		offset  int
	}{
		{`(?i)^pc7[+/]`, []int{2, 2, 1, 2}, 0},
		{`(?i)^(best|next)[/+]`, []int{4, 2, 4, 2, 2}, 0},
		{`(?i)^(a|bc)d`, []int{4}, 0},
		{`(?i)^ab+c`, []int{2, 2}, 0},
		{`(?i)^.a`, []int{64, 2}, 0},
		{`(?i)^a?b`, nil, 0},
		{`(?i)^a|b`, nil, 0},
		{`(?i)word`, nil, 0},
		{`(?i)^a{2}b`, []int{2, 2, 2}, 0},
		{`(?i)^a{2,}b`, []int{2, 2}, 0},
		{`(?i)^(ab+){2}`, []int{2, 2}, 0},
		{`(?i)^.{3}a`, []int{64, 64, 64, 2}, 0},
		{`(?i)^.{5}test`, []int{64, 2, 2, 2, 2}, 3},
		{`(?i)^.{32}a`, []int{2}, 24},
		{`(?i)^.{36}a`, []int{64, 64, 64, 64, 2}, 24}, // the last 64 bits
		{`(?i)^abcdefghijklmnop`, []int{2, 2, 2, 2, 2, 2, 2, 2, 2, 2}, 0},
	}
	for _, tt := range tests {
		m := newRegexMatcher(regexp.MustCompile(tt.pattern), nil, false)
		if m.offset != tt.offset {
			t.Errorf("%s: offset is %d, want %d", tt.pattern, m.offset, tt.offset)
		}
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
