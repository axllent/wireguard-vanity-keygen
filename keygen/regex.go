package keygen

import (
	"regexp"
	"regexp/syntax"
	"strings"
	"unicode"
)

// regexMatcher tests public keys against a regular expression
type regexMatcher struct {
	regex   *regexp.Regexp
	counter *AtomicCounter

	// fast gives the same results as regex for the text being searched
	fast *regexp.Regexp
	// literal is text which every match contains, if known
	literal []byte
	// prefixFilter is empty, allowing any key, if nothing is known about the first characters
	prefixFilter
	// offset is the first byte of the key which prefixFilter applies to
	offset int
}

func newRegexMatcher(regex *regexp.Regexp, counter *AtomicCounter, caseSensitive bool) regexMatcher {
	m := regexMatcher{regex: regex, counter: counter, fast: regex}

	tree, err := syntax.Parse(regex.String(), syntax.Perl)
	if err != nil {
		return m // not Perl syntax, such as from regexp.CompilePOSIX
	}

	alphabet := base64Alphabet
	if !caseSensitive {
		// only lowercase text is searched
		alphabet = strings.ToLower(alphabet)
		lowerLiterals(tree)
		if fast, err := regexp.Compile(tree.String()); err == nil {
			m.fast = fast
		}
	}

	if tree.Op == syntax.OpConcat && tree.Sub[0].Op == syntax.OpBeginText {
		m.prefixFilter, _ = leadingConcat(tree.Sub[1:], alphabet)
		// Skip leading groups of any 4 characters (3 bytes), as in "^.{5}word",
		// while there are still 64 bits left to test
		for len(m.prefixFilter) > 4 && m.offset+3+8 <= KeySize && allowsAny(m.prefixFilter[:4]) {
			m.prefixFilter = m.prefixFilter[4:]
			m.offset += 3
		}
		m.prefixFilter = m.prefixFilter[:min(len(m.prefixFilter), maxFilterChars)]
	}

	literal, _ := m.fast.LiteralPrefix()
	m.literal = []byte(literal)
	return m
}

// allowsAny returns whether the filter allows any characters
func allowsAny(f prefixFilter) bool {
	for _, mask := range f {
		if mask != anyBase64Char {
			return false
		}
	}
	return true
}

// lowerLiterals replaces case-insensitive literals with lowercase ones. These are
// equivalent when searching lowercase text, and much faster.
func lowerLiterals(re *syntax.Regexp) {
	if re.Op == syntax.OpLiteral && re.Flags&syntax.FoldCase != 0 {
		re.Flags &^= syntax.FoldCase
		for i, r := range re.Rune {
			re.Rune[i] = unicode.ToLower(r)
		}
	}
	for _, sub := range re.Sub {
		lowerLiterals(sub)
	}
}

// leadingChars returns a filter for the first characters matched by re. The filter may
// allow text which does not match, but never the reverse. It also returns whether the
// filter covers everything matched by re, so that it can be extended by what follows.
func leadingChars(re *syntax.Regexp, alphabet string) (prefixFilter, bool) {
	switch re.Op {
	case syntax.OpLiteral:
		var filter prefixFilter
		for _, r := range re.Rune {
			filter = append(filter, base64Mask(alphabet, func(c rune) bool {
				return c == r || re.Flags&syntax.FoldCase != 0 && strings.EqualFold(string(c), string(r))
			}))
		}
		return filter, true

	case syntax.OpCharClass:
		return prefixFilter{base64Mask(alphabet, func(c rune) bool {
			for i := 0; i < len(re.Rune); i += 2 { // pairs of first and last
				if c >= re.Rune[i] && c <= re.Rune[i+1] {
					return true
				}
			}
			return false
		})}, true

	case syntax.OpAnyChar, syntax.OpAnyCharNotNL:
		return prefixFilter{anyBase64Char}, true

	case syntax.OpCapture:
		return leadingChars(re.Sub[0], alphabet)

	case syntax.OpRepeat:
		if re.Min == 0 {
			return nil, false
		}
		unit, complete := leadingChars(re.Sub[0], alphabet)
		if !complete {
			return unit, false
		}
		var filter prefixFilter
		for range re.Min {
			filter = append(filter, unit...)
		}
		return filter, re.Min == re.Max

	case syntax.OpPlus:
		filter, _ := leadingChars(re.Sub[0], alphabet)
		return filter, false

	case syntax.OpConcat:
		return leadingConcat(re.Sub, alphabet)

	case syntax.OpAlternate:
		filter, complete := leadingChars(re.Sub[0], alphabet)
		for _, sub := range re.Sub[1:] {
			other, otherComplete := leadingChars(sub, alphabet)
			complete = complete && otherComplete && len(filter) == len(other)
			filter = filter[:min(len(filter), len(other))]
			for i := range filter {
				filter[i] |= other[i]
			}
		}
		return filter, complete
	}

	// optional, or not supported
	return nil, false
}

// leadingConcat is leadingChars for consecutive expressions
func leadingConcat(subs []*syntax.Regexp, alphabet string) (prefixFilter, bool) {
	var filter prefixFilter
	for _, sub := range subs {
		next, complete := leadingChars(sub, alphabet)
		filter = append(filter, next...)
		if !complete {
			return filter, false
		}
	}
	return filter, true
}
