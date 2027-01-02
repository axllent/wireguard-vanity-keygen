# Changelog

## [1.2.0]

- Increase key generation speed by around 45%, by using `github.com/cloudflare/circl` for the calculations (#48)
- Increase the speed of regular expression searches with fixed gaps (such as `^.{5}word`, around 5x faster), repeats, or text anywhere in the key (around 2x faster) (#48)
- Create JSON files which are only readable by the current user, as they contain private keys. The permissions of existing files are not changed
- Correct the documented speed of regular expression searches
- Update Go & Github Actions dependencies

## [1.1.0]

- Generate keys in batches instead of one at a time, which is around 500x faster (from ~33,000 to ~16,500,000 keys per second using 3 threads on an Intel i7-7600U)
- Start from a new random private key after every match, so that results are unrelated to each other
- Verify every result using Go's standard library before it is returned
- Optimise regular expression searches, especially those starting with `^` and a fixed set of characters
- Include the time taken to check the search terms in the calculated speed, for more accurate estimates
- Fix probability and time estimates for letters in case-insensitive searches (#1)
- Fix race condition which could lose results when using `--summary` or `--json` (#1)
- Fix incorrect estimates for very long search terms
- Reject negative `--threads` and `--timeout` values
- Fix uppercase words never matching in case-insensitive searches when used as a Go library
- Replace `github.com/oasisprotocol/curve25519-voi` with `filippo.io/edwards25519`
- Run tests on Linux (64-bit and 32-bit), Windows and macOS

## [1.0.1]

- Add `--json` / `-j` flag to write results to a JSON file (#45)
- Update Go dependencies

## [1.0.0]

- Optimize key generation by reusing buffers to reduce heap allocations
- Add comprehensive unit tests for key generation and utility functions
- Add GitHub Actions workflow for automated testing on push and pull requests
- Update Go to 1.25.0
- Add `-v` / `--version` flag to display current version and check for updates
- Add `-u` / `--update` flag to self-update to the latest release

## [0.1.3]

- Switch to `github.com/oasisprotocol/curve25519-voi` for a ~18% speed improvement
- Refactor key management to use AtomicCounter for thread-safe operations in Cruncher
- Add benchmark test
- Update Go dependencies
- Code cleanup
- Update Dependabot schedule to semiannually

## [0.1.2]

- Update Go dependencies

## [0.1.1]

- Update Go dependencies

## [0.1.0]

- Add timeout option (#16)

## [0.0.9]

- Add regex support (#13)
- Update Go dependencies

## [0.0.8]

- Update Go dependencies
- Update Github workflow versions

## [0.0.7]

- Add Github actions for releases & updates
- Update library function naming
- Update Go dependencies
- Remove Makefile (#3)

## [0.0.6]

- Update Go dependencies

## [0.0.5]

- Allow for inclusion as a module (#2)

## [0.0.4]

- Update Go dependencies

## [0.0.3]

- Update Go dependencies
- Set default cores to all available minus 1

## [0.0.2]

- Show duration estimate for weeks, months and years

## [0.0.1]

- First release
