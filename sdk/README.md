# hokora SDK

Go client for a [hokora](https://github.com/kan/hokora) secret-management
server. It exchanges a machine credential for a short-lived token and returns
the granted secrets **in memory** — it never writes them to disk and keeps no
cache.

```
go get github.com/kan/hokora/sdk
```

It is a **separate module from the server**, so importing it adds exactly one
module to your build list and nothing else: it has no dependencies outside the
standard library, and it does not drag in the server's SQLite driver or its Go
version requirement. Minimum Go: **1.24**. Both properties are enforced by
tests (`deps_test.go`), not just documented.

**Full API reference:**
[pkg.go.dev/github.com/kan/hokora/sdk](https://pkg.go.dev/github.com/kan/hokora/sdk)

```go
import hokora "github.com/kan/hokora/sdk"

client, err := hokora.New()          // resolves $CREDENTIALS_DIRECTORY/hokora, then the env
secrets, err := client.Fetch(ctx)
dsn := secrets.MustGetString("DATABASE_URL")
defer secrets.Zero()                 // best effort; see the caveats below
```

Configuration is resolved in order: options → credentials file
(`$CREDENTIALS_DIRECTORY/hokora` under systemd, or `WithCredentialsFile`) → the
`HOKORA_ADDR` / `HOKORA_CLIENT_ID` / `HOKORA_CLIENT_SECRET` / `HOKORA_PROJECT` /
`HOKORA_ENV` environment variables.

This package depends on the **Go standard library only**.

## Security

This SDK does not defend against an attacker who has your application's OS user
— they can read the same credential and fetch the same secrets, or read your
process memory. It cannot stop the OS from writing memory to disk via swap, core
dumps, or kernel crash dumps, and `Zero` is best-effort (values obtained through
`GetString` are immutable Go strings and cannot be overwritten). It never
disables TLS verification.

The default client requires TLS 1.3, the only version with post-quantum key
exchange, and leaves the key exchanges to Go's default, which offers the
X25519MLKEM768 hybrid key exchange first. Offering it does not guarantee it:
against a server without ML-KEM, or with `tlsmlkem=0` set for your
application, the connection uses a classical key exchange over TLS 1.3. Do not
turn `tlsmlkem` off, whether through the `GODEBUG` environment variable, a
`godebug` line in your go.mod (`godebug default=go1.23` does it too) or a
`//go:debug` directive. A client passed with
`WithHTTPClient` is used as-is: set `MinVersion: tls.VersionTLS13` yourself
to keep this, and leave `CurvePreferences` empty or include
`tls.X25519MLKEM768` in it.

See the project's
[threat model](https://github.com/kan/hokora/blob/master/docs/THREAT_MODEL.md).
