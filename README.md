# Crela licence SDKs

Licence check for paid tools and games sold on [Crela](https://crela.io). The Crela launcher hands your program a signed licence token; one call at startup verifies it offline (Ed25519 signature, tool, expiry, device binding) and exits with code `0xC1` if the licence is not valid.

Mirror of `crela-io/sdk`; all SDKs share one contract and pass the same test cases in [`shared/license.vectors.json`](shared/license.vectors.json).

| Language / engine | Folder | Install |
|---|---|---|
| Node.js, Electron, NW.js | [`packages/sdk-node`](packages/sdk-node) | `npm install @crela/license` |
| Rust, Tauri | [`packages/sdk-rust`](packages/sdk-rust) | `cargo add crela-license` |
| Go, Wails | [`packages/sdk-go`](packages/sdk-go) | `go get github.com/crela-io/sdk/packages/sdk-go` |
| Godot 4.2+ | [`packages/sdk-godot`](packages/sdk-godot) | zip from the [releases](https://github.com/crela-io/sdk/releases) |
| C, C++, Unreal, FFI (Lua, AutoHotkey, GameMaker, Dart) | [`packages/sdk-c`](packages/sdk-c) | libraries from the [releases](https://github.com/crela-io/sdk/releases) |
| Unity | [`packages/sdk-dotnet/unity`](packages/sdk-dotnet/unity) | Package Manager, git URL `https://github.com/crela-io/sdk.git?path=packages/sdk-dotnet/unity` |
| .NET | [`packages/sdk-dotnet`](packages/sdk-dotnet) | NuGet `Crela.License` (coming soon) |
| Python, Ren'Py | [`packages/sdk-python`](packages/sdk-python) | PyPI `crela-license` (coming soon) |
| Java | [`packages/sdk-java`](packages/sdk-java) | Maven Central `io.crela:crela-license` (coming soon) |

Each folder has its own README with the one-call integration, the marker and the age signal.

Releases are tagged per SDK: `packages/sdk-<name>/v<version>`.

This repository is generated from Crela's internal repository; issues are welcome, pull requests are read but applied there.

## License

MIT
