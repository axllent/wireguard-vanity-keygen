# WireGuard vanity keygen

[![GitHub release (latest by date)](https://img.shields.io/github/v/release/axllent/wireguard-vanity-keygen?style=flat-square)](https://github.com/axllent/wireguard-vanity-keygen/releases/latest)
[![Tests](https://github.com/axllent/wireguard-vanity-keygen/actions/workflows/tests.yml/badge.svg)](https://github.com/axllent/wireguard-vanity-keygen/actions/workflows/tests.yml)
[![Go Report Card](https://goreportcard.com/badge/github.com/axllent/wireguard-vanity-keygen)](https://goreportcard.com/report/github.com/axllent/wireguard-vanity-keygen)

A command-line vanity (public) key generator for [WireGuard](https://www.wireguard.com/). By default, it only matches the prefix of generated public keys,
and not whether the search matches anywhere in the public key. The concept is based on
[wireguard-vanity-address](https://github.com/warner/wireguard-vanity-address), however I wanted something a little more streamlined.

## Features

- Generates compliant [curve25519](https://cr.yp.to/ecdh.html) private and public keys
- Fast key generation in batches, using a new random starting point after every match so that results are unrelated
- Every result is verified using Go's standard library
- Configurable multi-core processing (defaults to all cores)
- Optional case sensitive searching
- Optional regex searching
- Search multiple prefixes at once
- Exit after results limit reached (defaults to 1)
- Displays probability and estimated runtime based on quick benchmark
- Optional JSON output of results to file

## Usage options

```
Usage: wireguard-vanity-keygen [OPTIONS] <SEARCH> [<SEARCH>...]

Options:
  -s, --summary          print results when all are found (default false)
  -c, --case-sensitive   case sensitive match (default false)
  -t, --threads int      threads (default 3)
  -l, --limit int        limit results to n (exits after) (default 1)
  -T, --timeout string   quit after n minutes (allowed suffixes: s/m/h) (default "")
  -j, --json string      write results to JSON file
  -v, --version          show app version
  -u, --update           update to latest release
```

## Example

```
$ wireguard-vanity-keygen -l 3 test pc1/ "^pc7[+/]"
Calculating speed: 23,971,713 calculations per second using 3 CPU cores
Case-insensitive search, exiting after 3 results
Probability for "test": 1 in 1,048,576 (approx 0 seconds per match)
Probability for "pc1/": 1 in 4,194,304 (approx 0 seconds per match)
Probability for "^pc7[+/]" cannot be calculated as it is a regular expression

Press Ctrl-c to cancel

private: OFVUjUoTNQp94fNPB9GCLzxiJPTbN03rcDPrVd12uFc=   public: tEstMXL/3ZzAd2TnVlr1BNs/+eOnKzSHpGUnjspk3kc=
private: gInIEDmENYbyuaWR1W/KLfximExwbcCg45W2WOmEc0I=   public: TestKmA/XVagDW/JsHBXk5mhYJ6E1N1lAWeIeCttgRs=
private: yDQLNiQlfnMGhUBsbLQjoBbuNezyHug31Qa1Ht6cgkw=   public: PC1/3oUId241TLYImJLUObR8NNxz4HXzG4z+EazfWxY=
private: QIbJgxy83+F/1kdogcF+T04trs+1N9gAr1t5th2tLXM=   public: Pc7+h172sx0TfIMikjgszM/B8i8/ghi7qJVOwWQtx0w=
private: +CUqn4jcKoL8pw53pD4IzfMKW/IMceDWKcM2W5Dxtn4=   public: teStmGXZwiJl9HmfnTSmk83girtiIH8oZEa6PFJ8F1Y=
private: EMaUfQvAEABpQV/21ALJP5YtyGerRXAn8u67j2AQzVs=   public: pC1/t2x5V99Y1SBqNgPZDPsa6r+L5y3BJ4XUCJMar3g=
private: wNuHOKCfoH1emfvijXNBoc/7KjrEXUeof7tSdGWvRFo=   public: PC1/jXQosaBad2HePOm/w1KjCZ82eT3qNbfzNDZiwTs=
private: gJtn0woDChGvyN2eSdc7mTpAFA/nA6jykJeK5bYYfFA=   public: Pc7+UEJSHiWsQ9zkO2q+guqDK4sc3VMDMgJu+h/bOFI=
private: IMyPmYm/v0SPmB62hC8l6kfxT3/Lfp7dMioo+SM6T2c=   public: Pc7/uVfD/ZftxWBHwYbaudEywUS61biBcpj5Tw830Q4=
```

## Installing

Download the [latest binary release](https://github.com/axllent/wireguard-vanity-keygen/releases/latest) for your system,
or build from source `go install github.com/axllent/wireguard-vanity-keygen@latest`.

## Timings

To give you a rough idea of how long it will take to generate keys, the following table lists
estimated timings to find a matching key on a system that reported
"`Calculating speed: 24,500,000 calculations per second using 3 CPU cores`" (an Intel i7-7600U laptop) when it started:

| Length  | Case-insensitive | Case-sensitive |
| :------ | :--------------- | :------------- |
| 3 chars | 0 seconds        | 0 seconds      |
| 4 chars | 0 seconds        | 1 second       |
| 5 chars | 1 second         | 45 seconds     |
| 6 chars | 45 seconds       | 45 minutes     |
| 7 chars | 23 minutes       | 2 days         |
| 8 chars | 12.5 hours       | 4.5 months     |
| 9 chars | 2.5 weeks        | 23 years       |

Note that the above timings are for finding a matching key for a single search term.
Passing multiple search terms will not substantially increase the time to find any single term, but the time to find
all search terms is the sum of all the estimated times.
Also, increasing the limit to two (`--limit 2`) will double the estimated time, three will triple the time, etc.

If any search term contains numbers, the timings would fall somewhere between the case-insensitive and case-sensitive columns.

Of course, your mileage will differ, depending on the number, and speed, of your CPU cores.

## Regular Expressions

Since each additional letter in a search term increases the search time exponentially, searching using a regular expression may
reduce the time considerably. The speed depends on the expression, and a slow one also slows down any other search terms used at
the same time. In our tests:

- Expressions which start with `^` and a fixed number of characters, such as examples 4 and 5 below, or `^.{5}word`, are about as
  fast as a plain search term.
- Expressions which start with fixed text that can be anywhere in the key, such as examples 1 and 3, take about twice as long to check.
- Others, such as example 2 or `(word1|word2)`, can take from 6 to 25 times as long to check.

Here are some examples:

1. `.*word.*` - find word anywhere in the key (`word.*` and `.*word` will also work)
2. `^.{0,10}word` - find word anywhere in the first 10 letters of the key
3. `word1.*word2` - find two words, anywhere in the key
4. `^[s5][o0][l1]ar` - find 'solar', or the visually similar 's01ar', at the beginning of the key
5. `^(best|next)[/+]` - find 'best', or the 'next' best, at the beginning of the key, with `/` or `+` as a delimiter

A good guide on Go's regular expression syntax is at https://pkg.go.dev/regexp/syntax.

To include a literal `+` in your regular expression, preface it with a backslash: `^ex\+`.

NOTE: If your search term contains shell metacharacters, such as `|`, or `^`, you will need to quote it.
On Windows, you must use double quotes. For example: `"^(a|b)"`.

NOTE: Complex regular expressions, such as those using escape sequences, flags, or character classes, may never match a key.
To avoid that, consider testing your regex using a tool such as [this one](https://go.dev/play/p/6LJy51Wd08O) on The Go Playground,
or the same tool on [goplay.tools](https://goplay.tools/snippet/6LJy51Wd08O).

## FAQ

### What characters can I search for?

Valid characters include `A-Z`, `a-z`, `0-9`, `/` and `+`. There are no other characters in a hash.

You can also use regex expressions to search.

### Why does `test` & `tes1` show different probabilities despite having 4 characters each?

With case-insensitive searches (default), a-z have the chance of matching both uppercase and lowercase. A search for "cat" can match `Cat`, `cAT` etc.

### How accurate are the estimated times?

They are not (and cannot be) accurate. Keys are completely randomly generated, and the estimate is based on a law of averages.
For instance, you could find a match for a one in a billion chance on the very first hit, or it could take you 5 billion attempts.
It will however give you an indication based on your CPU speed, word count, case sensitivity, and use of numbers or characters.

### Why do I need this?

You don't. I wrote it because I run a WireGuard server, which does not provide any reference as to who the key belongs to (`wg` on the server).
Using vanity keys, I can at least identify connections. I also wanted to learn more about multi-core processing in Golang.
