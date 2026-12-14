# crelalicense (Go / Wails)

License verification SDK for Go tools on the [Crela](https://crela.io) marketplace: Wails, Fyne, Gio, CLI tools and anything else built with `go build`.

Mandatory for paid tools: the review pipeline looks for a per-tool marker inside your binary (KO-10), and this package is what checks the licence at startup.

- Go 1.21 or newer, standard library only (no third-party dependencies)
- Windows, macOS and Linux
- Same behaviour as the [Node.js](https://www.npmjs.com/package/@crela/license) and [Rust](https://crates.io/crates/crela-license) SDKs: all three pass the same shared test cases

## How it works

The SDK never prompts for a licence key. It reads a JWT signed by the Crela launcher, either from the environment variable `CRELA_LICENSE_JWT` or from a cache file, and verifies it **offline** against a compiled-in Ed25519 public key. No network call happens.

Activation, heartbeat and device management are handled entirely by the Crela launcher, so your tool does not need its own licence UI.

## Install

```bash
go get github.com/crela-io/sdk/packages/sdk-go@v1.2.0
```

```go
import crelalicense "github.com/crela-io/sdk/packages/sdk-go"
```

## Usage

```go
// Marker from the developer dashboard (or GET /api/agent/software/{id}/sdk-marker),
// unique per tool.
const crelaMarker = "CRELA_SDKv2_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

func main() {
	crelalicense.VerifyOrExit("my-tool", crelaMarker)
	// start your app
}
```

Pass the marker as a string constant. `VerifyOrExit` reads it at run time, so the Go linker keeps it in the binary, where the review finds it. This holds for stripped release builds (`-ldflags="-s -w"`) as well.

If you prefer to keep the marker out of the source, inject it at build time instead:

```go
var crelaMarker string // set with -ldflags -X
```

```bash
go build -ldflags="-s -w -X main.crelaMarker=CRELA_SDKv2_xxx" .
```

A build without the marker exits at startup with a clear message, and the review rejects the upload under KO-10.

### Exit codes

| Code | Meaning |
|------|---------|
| `0xC1` (193) | No licence, wrong tool, invalid signature, expired, other device |
| `0xC2` (194) | Marker missing or not starting with `CRELA_SDKv2_` |

The reason goes to stderr as `crela-license: <message>`.

## Wails

Call `VerifyOrExit` in `main.go` before `wails.Run`, so the window never opens without a licence:

```go
package main

import (
	"embed"

	crelalicense "github.com/crela-io/sdk/packages/sdk-go"
	"github.com/wailsapp/wails/v2"
	"github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed all:frontend/dist
var assets embed.FS

const crelaMarker = "CRELA_SDKv2_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"

func main() {
	crelalicense.VerifyOrExit("my-tool", crelaMarker)

	app := NewApp()
	err := wails.Run(&options.App{
		Title:       "My Tool",
		AssetServer: &assetserver.Options{Assets: assets},
		OnStartup:   app.startup,
		Bind:        []interface{}{app},
	})
	if err != nil {
		println("Error:", err.Error())
	}
}
```

Notes for Wails:

- On Windows, `wails build` produces a GUI binary without a console, so the stderr message is not visible. The launcher reads the exit code.
- `wails dev` does not start your app through the launcher. Allow dev mode only in dev builds; Wails builds `wails dev` with the `dev` build tag:

```go
//go:build dev

package main

const allowCrelaDevMode = true
```

```go
//go:build !dev

package main

const allowCrelaDevMode = false
```

```go
claims, err := crelalicense.Verify(crelalicense.Options{
	ToolSlug:     "my-tool",
	MarkerToken:  crelaMarker,
	AllowDevMode: allowCrelaDevMode,
})
if err != nil {
	println("crela-license:", err.Error())
	os.Exit(crelalicense.ExitLicence)
}
_ = claims
```

Then run `CRELA_DEV_MODE=1 wails dev`. A shipped `wails build` ignores `CRELA_DEV_MODE`.

## Verification order

1. `CRELA_DEV_MODE=1`, only with `AllowDevMode: true` → `IsDev` claims, no verification
2. `CRELA_LICENSE_JWT` env → verify token
3. Cache file `<DATA_LOCAL>/crela/licenses/<slug>.jwt` → verify token (Windows `%LOCALAPPDATA%`, macOS `~/Library/Application Support`, Linux `$XDG_DATA_HOME` or `~/.local/share`)
4. Nothing found → `NOT_LAUNCHED_FROM_CRELA`

A valid token must be signed by Crela, be issued for your tool slug, not be expired (5 minutes clock tolerance) and be bound to this device.

## Advanced usage

```go
claims, err := crelalicense.Verify(crelalicense.Options{
	ToolSlug:    "my-tool",
	MarkerToken: crelaMarker,
})
var le *crelalicense.LicenseError
if errors.As(err, &le) {
	switch le.Code {
	case crelalicense.CodeExpired:
		// ...
	}
	os.Exit(crelalicense.ExitLicence)
}
fmt.Println("Licence valid for", claims.Tool, "until", claims.Exp)
```

Error codes: `NOT_LAUNCHED_FROM_CRELA`, `INVALID_JWT_FORMAT`, `INVALID_SIGNATURE`, `EXPIRED`, `WRONG_TOOL`, `WRONG_DEVICE`, `MISSING_CLAIM`, `INVALID_PUBKEY`, `INVALID_MARKER`.

`crelalicense.DeviceFingerprint()` returns the device id the licence is bound to: `MachineGuid` on Windows, `IOPlatformUUID` on macOS, `machine-id` on Linux, or an empty string when it cannot be read.

### Self-hosted Crela

The public key defaults to the crela.io production key. For a self-hosted Crela instance, set it at build time:

```bash
go build -ldflags="-X github.com/crela-io/sdk/packages/sdk-go.buildPubkeyHex=<64 hex chars>" .
```

## Age signal (California)

From January 1, 2027, California's Digital Age Assurance Act (Civ. Code §§ 1798.500 to 1798.505) requires the developer of an app to request an age signal when the app is downloaded and launched. The Crela Launcher asks the operating system for the age bracket of the device's primary user at every download and hands the latest answer to your tool at every start:

```go
if bracket, ok := crelalicense.AgeSignal(); ok {
	fmt.Println("age bracket:", bracket) // under-13, 13-15, 16-17, 18-plus
} else {
	fmt.Println("no age signal")
}
```

No signal means the operating system gave none (Linux, Windows without the age API, no age on the account), or the tool was not started by the launcher. Once you receive a bracket, the law treats you as knowing the user's age range; use it only to comply with the law and do not share it. See the [developer guidelines](https://crela.io/developer-guidelines#age-signal).

## Tests

```bash
go test ./...
```

The tests run the shared test cases in `shared/license.vectors.json` of the Crela repository and build `sample/` to check that the marker lands in a stripped binary.

## Licence

MIT
