# WHOIS parser library

## Scope and startup

This Go module, `github.com/ARACOOOL/whois-parser`, is a fork of Li Kexian's WHOIS parser. It converts **supplied raw WHOIS text** to structured domain, registrar, and contact data. It is a library, with no HTTP server, database, Redis queue, billing workflow, or daemon.

Read [the workspace guide](../../../AGENTS.md) when present for the wider system and [the proxy guide](../whois-proxy/AGENTS.md) when working on its consumer integration. This guide also applies to standalone checkouts. Paths/commands here are relative to this repository.

Check `git status --short --branch` and relevant tests before editing. Preserve unrelated work/fixtures. Explain significant parsing changes and why in plain English; distinguish facts from assumptions. Commits, pushes, tags, and publication require explicit user authorization.

## Code responsibilities

| Location | Responsibility |
| --- | --- |
| `parser.go` | Public `Parse(text, domainName string)`, generic field extraction, domain/extension handling, specialized-parser dispatch |
| `prepare.go` | Preprocessing registry formats before generic parsing |
| `rule.go` | Field-name aliases/rules for generic extraction |
| `util.go` | Generic normalization, date/domain helpers |
| `error.go` | Exported errors and detection of not-found/reserved/premium/blocked/invalid/rate-limit/busy responses |
| `v2/struct.go` | `WhoisInfo`, `Domain`, `Contact` and JSON tags |
| `v2/parser.go` | `Parser` interface and `NewParser(zone)` factory |
| Other `v2/*.go` | Extension-specific parsers/helpers and tests |
| Root and `v2/` `*_test.go` | Generic regression/fixture and specialized coverage |
| `testdata/noterror/`, `testdata/notfound/` | Recorded registry samples, generated JSON, verified-extension reference |

Keep text interpretation here. Network retrieval/retry/limiting belongs in the proxy. Canonical persistence hashing, historical diffs, latest-pointer policy belong in proxy/PHP. Do not add infrastructure access to support an extension.

## Public contract and traps

Use this fork's actual API:

```go
import whoisparser "github.com/ARACOOOL/whois-parser"

info, err := whoisparser.Parse(rawWHOISText, "example.com")
```

- `Parse` returns `(v2.WhoisInfo, error)`. Preserve its two-argument signature, exported types/errors unless explicitly coordinating a breaking change.
- README imports/one-argument examples still describe upstream `github.com/likexian/whois-parser`; do not copy those into this fork's callers.
- `v2/` is a package inside this module, not a separate module or product API version. Preserve module-path capitalization.
- An extension parser having direct tests does not mean public `Parse` uses it. Check `v2.NewParser`, which currently dispatches `md`, `ac`, `aero`, `ai`. Wire new parsers deliberately and test through public `Parse` as well as the specialized type.
- JSON tags/`omitempty`, optional contact pointers, statuses/name servers, ASCII/Unicode domains, date strings and `*time.Time` are observable behavior. Avoid changing nil/empty values, inventing unknown data, or altering date/timezone meaning.
- Preserve errors: not registered differs from invalid payload, busy server, and rate limit. Collapsing them can produce wrong availability answers/retry decisions.
- `Version()` is a source string, not proof a module tag was published or selected by a consumer. Do not bump it incidentally.
- Preserve Apache-2.0 licensing and upstream attribution in `LICENSE`/source headers.

## Safe parsing changes

1. Reproduce with a minimal recorded sample and its domain/extension. Prefer synthetic/appropriately redacted input; WHOIS can contain personal contact data.
2. Determine whether the fix belongs in preprocessing, generic extraction, extension-specific handling, or error classification. Avoid broad regex changes for a single registry.
3. Check factory routing and add a public-entry-point regression for specialized parsers. For generic rules, cover reported and nearby formats that must keep working.
4. Assert meaningful fields/errors, including missing/redacted values, dates, Unicode/punycode, repeated/multiline fields, malformed/busy/not-found responses where relevant. Keep parsing deterministic and robust to unexpected text.
5. Inspect proxy `internal/parse/` and `internal/whois/wrapper/` when output changes. Canonical JSON/hashes can turn a normalization change into apparent historical domain changes.

Follow existing Go/testing conventions, explicit errors, focused helpers, `gofmt` on changed files. Keep Go 1.18 source compatibility unless a toolchain change is part of the task; current `go.mod` declares `go 1.18`.

## Development and verification

Run from this repository root:

```sh
go mod download
go test ./v2 -run TestAUParser
go test ./... -run TestParseError
go test ./...
go vet ./...
go test -race ./...
```

Named tests are examples; choose the changed rule's tests. Run the full fixture suite for generic parsing/error changes because rules affect many extensions. Use race checks when relevant or matching release/CI verification. `.github/workflows/gotest.yaml` retains an old upstream Go 1.14–1.18 matrix; that does not override the current module minimum or prove modern CI compatibility.

**Tests can rewrite fixtures:** root `TestParse` writes parsed `.json` under `testdata/noterror/` and regenerates its `README.md`. Capture status before/after tests; inspect generated diffs. Generated output is not an independent expected-value assertion. Add explicit regression assertions; do not accept broad output changes just because tests pass. Preserve pre-existing fixture edits and avoid blanket reset/clean.

There are no runtime services to launch. Tests should use recorded text, not live WHOIS/RDAP. For docs-only work validate links/examples/diffs without unnecessarily regenerating fixtures.

## Consumer integration and releases

Sibling proxy `go.mod` pins this module at `v1.30.4`; it does not automatically use this checkout. For local integration use an external temporary Go workspace containing both absolute module paths, set `GOWORK` for proxy checks, and follow the proxy guide. Do not commit absolute replaces or assume a local test changed the released dependency.

Handoffs should identify affected formats, public-entry-point coverage, generated fixture differences, consumer/canonicalization effects, actual checks. Publishing a parser version and updating proxy `go.mod`/`go.sum` are separate authorized release actions. Local library success does not prove the running product uses the fix.
