# Akamai Edge DNS for [`libdns`](https://github.com/libdns/libdns)

```bash
go get github.com/glennpratt/libdns-akamai
```

This package implements the [libdns interfaces](https://pkg.go.dev/github.com/libdns/libdns)
for [Akamai Edge DNS](https://techdocs.akamai.com/edge-dns/docs), using Akamai's
official [`AkamaiOPEN-edgegrid-golang`](https://github.com/akamai/AkamaiOPEN-edgegrid-golang) v15 client.

It implements `RecordGetter`, `RecordAppender`, `RecordSetter`, `RecordDeleter` and `ZoneLister`.

## Authentication

The provider uses an [EdgeGrid API client](https://techdocs.akamai.com/developer/docs/set-up-authentication-credentials)
with read-write access to the Edge DNS (`/config-dns`) API. Credentials are taken from, in order:

1. The provider's `host`, `client_token`, `client_secret` and `access_token` fields.
2. The `AKAMAI_HOST`, `AKAMAI_CLIENT_TOKEN`, `AKAMAI_CLIENT_SECRET` and `AKAMAI_ACCESS_TOKEN`
   environment variables (`AKAMAI_{SECTION}_*` when `edgerc_section` is set).
3. An `.edgerc` file at `edgerc_path`, section `edgerc_section` (default `default`).

```go
p := &akamai.Provider{
	Host:         "akab-xxxxxxxxxxxxxxxx-xxxxxxxxxxxxxxxx.luna.akamaiapis.net",
	ClientToken:  "akab-...",
	ClientSecret: "...",
	AccessToken:  "akab-...",
}
records, err := p.GetRecords(ctx, "example.com.")
```

| JSON field       | Purpose                                                   |
| ---------------- | --------------------------------------------------------- |
| `host`           | EdgeGrid API host                                         |
| `client_token`   | EdgeGrid client token                                     |
| `client_secret`  | EdgeGrid client secret                                    |
| `access_token`   | EdgeGrid access token                                     |
| `account_key`    | Optional account-switch key                               |
| `edgerc_path`    | Optional `.edgerc` file to read credentials from          |
| `edgerc_section` | Optional `.edgerc` / environment section                  |
| `contract_ids`   | Optional list of contracts that `ListZones` is limited to |

## Behavior

Edge DNS stores records as **record sets**: one per (name, type), with a single TTL and a list of
values. Each value maps to one libdns record, and writes are applied to whole record sets.

- **Atomicity:** none. A call that touches several record sets makes one API request per set; if it
  fails part way, earlier sets have already changed. Edge DNS change lists could make this atomic
  in the future.
- **Concurrency:** writes to the same zone are serialized within a process so read-modify-write
  updates of a record set are not lost. Writers in other processes are not coordinated.
- **TTLs:** `AppendRecords` into an existing record set keeps the set's TTL (it never modifies
  existing records) and returns the TTL in effect. `SetRecords` uses the TTL of the first input
  record of each set. A zero TTL is written as 300 seconds.
- **Targets:** CNAME, NS, PTR, MX and SRV targets are returned fully qualified with a trailing dot.
  On input a target is treated as fully qualified with or without the trailing dot.
- **TXT:** text is quoted and escaped, and values longer than 255 bytes are split into multiple
  character-strings; on read the strings are joined again.
- **GetRecords** returns every record set Edge DNS lists, including SOA and NS at the apex.
- **Retries:** failed GET requests are retried up to 3 times with short backoff. Writes are not
  retried. Supplying a custom `HTTPClient` disables retries.

## Using it with external-dns

external-dns no longer ships an in-tree Akamai provider (removed in v0.22.0). This module can be used
through the libdns webhook ([project0/external-dns-libdns-webhook](https://github.com/project0/external-dns-libdns-webhook))
as provider `akamai`. Because the provider falls back to `AKAMAI_*` environment variables, the
webhook container only needs those variables (from a Secret) plus `--provider.name=akamai` and
`--provider.zones=example.com`.

## Development

Dependencies are managed with [Nix](https://nixos.org): the flake pins Go,
gopls and golangci-lint. `nix develop` (or `direnv allow`, via `.envrc`) gives
a shell with them, with `GOTOOLCHAIN=local` so `go` never downloads another
toolchain.

```bash
nix flake check                   # unit tests and the libdns test suite, in the Nix sandbox
nix develop -c go test ./...      # unit tests against an in-memory fake Edge DNS API
nix develop -c golangci-lint run ./...
```

The checks build the Go modules with `buildGoModule`, so after changing
`go.mod`/`go.sum` (or `libdnstest/go.mod`/`go.sum`) update the matching
`vendorHash` in `flake.nix`: set it to `pkgs.lib.fakeHash`, run
`nix flake check`, and copy the hash from the error.

To run the libdns test suite against a real zone, set `AKAMAI_TEST_ZONE` (for example
`test.example.com.`) and EdgeGrid credentials (`AKAMAI_HOST`, `AKAMAI_CLIENT_TOKEN`,
`AKAMAI_CLIENT_SECRET`, `AKAMAI_ACCESS_TOKEN`), then run `go test ./...` in `libdnstest/`. It creates and
deletes records named `test-*` in that zone. Use a dedicated test zone.

The fake does not reproduce how the real API rewrites rdata (for example TXT escaping, or
trailing dots on targets), so those behaviors still need to be confirmed against a live account.
