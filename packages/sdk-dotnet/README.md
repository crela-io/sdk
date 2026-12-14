# Crela.License (.NET / Unity)

License verification SDK for tools and games on the [Crela](https://crela.io) marketplace.

Mandatory for paid tools: the review pipeline looks for a per-tool marker inside your build (KO-10), and this library checks the licence at startup.

## How it works

The SDK never prompts for a licence key. It reads a JWT signed by the Crela launcher - either from the environment variable `CRELA_LICENSE_JWT` or from a cache file - and verifies it **offline** against a compiled-in Ed25519 public key. No network call happens.

Activation, heartbeat and device management are handled entirely by the Crela launcher, so your tool does not need its own licence UI.

The library targets **netstandard2.0** and has **no dependencies**: it runs on .NET 6+, .NET Framework 4.6.1+, Mono and Unity 2021.3 LTS or later (Mono and IL2CPP).

## Install

```bash
dotnet add package Crela.License
```

Unity: Window > Package Manager > + > Add package from git URL:

```
https://github.com/crela-io/sdk.git?path=packages/sdk-dotnet/unity#packages/sdk-dotnet/v1.2.0
```

## Usage

One call at the very start of `Main`:

```csharp
using Crela.License;

static class Program
{
    static void Main()
    {
        CrelaLicense.VerifyOrExit("my-tool", "CRELA_SDKv2_xxxxxxxxxxxxxx");
        // ... start your app
    }
}
```

On failure (no JWT, wrong tool, invalid signature, expired, other device) it writes a message to stderr and exits the process with `0xC1`. A missing or malformed marker exits with `0xC2`.

## The marker

Fetch the marker token for your tool from the developer dashboard (or `GET /api/agent/software/{id}/sdk-marker`) and pass it **as a string literal**, as above. The C# compiler stores literals in your assembly (UTF-16 in the `#US` heap), where the review finds it. Do not read it from a config file or build it at runtime: then it is not in the binary and the review rejects the upload under KO-10.

## Verification order

1. `CRELA_DEV_MODE=1` and `AllowDevMode = true` -> `IsDev = true` claims, no verification
2. `CRELA_LICENSE_JWT` env -> verify token
3. Cache file `<DATA_LOCAL>/crela/licenses/<slug>.jwt` -> verify token (Windows `%LOCALAPPDATA%`, macOS `~/Library/Application Support`, Linux `$XDG_DATA_HOME` or `~/.local/share`)
4. Nothing found -> `NOT_LAUNCHED_FROM_CRELA`

The token's `fp` claim must match this machine's id (`CrelaLicense.DeviceFingerprint()`: `MachineGuid` on Windows, `IOPlatformUUID` on macOS, `machine-id` on Linux), so a copied token does not work on another machine.

## Advanced usage

```csharp
var verifier = new LicenseVerifier(new LicenseVerifierOptions
{
    ToolSlug = "my-tool",
    MarkerToken = "CRELA_SDKv2_xxxxxxxxxxxxxx",
});
try
{
    LicenseClaims claims = verifier.Verify();
    Console.WriteLine($"Licence valid for {claims.Tool}, exp={claims.Exp}");
}
catch (LicenseException e) when (e.Code == LicenseErrorCodes.Expired)
{
    // e.Code is one of LicenseErrorCodes, e.Message explains it in English
}
```

`CrelaLicense.Check(options)` runs the same check as `VerifyOrExit` and returns a `LicenseCheckResult` (exit code, error code, message, claims) instead of exiting - useful when your host has to shut down on its own terms.

`PubkeyHex` overrides the public key (default: the crela.io production key); override it only for a self-hosted Crela instance.

## Development mode

```csharp
var claims = CrelaLicense.VerifyOrExit(new LicenseVerifierOptions
{
    ToolSlug = "my-tool",
    MarkerToken = "CRELA_SDKv2_xxxxxxxxxxxxxx",
#if DEBUG
    AllowDevMode = true,
#endif
});
```

With `AllowDevMode = true`, `CRELA_DEV_MODE=1` skips the verification. It is off by default; never enable it in a shipped build, or end users could bypass the licence check with an environment variable.

## Unity

The package `io.crela.license` checks the licence before the first scene loads. Either call it yourself with the marker as a constant (recommended, the marker then sits in your compiled scripts):

```csharp
using Crela.License;
using UnityEngine;

static class LicenseCheck
{
    [RuntimeInitializeOnLoadMethod(RuntimeInitializeLoadType.BeforeSceneLoad)]
    static void Run() => CrelaLicenseBootstrap.VerifyOrQuit("my-game", "CRELA_SDKv2_xxxxxxxxxxxxxx");
}
```

or create Assets > Create > Crela > License Settings, save it as `Assets/Resources/CrelaLicenseSettings.asset` and fill in slug and marker; the package then runs the check on its own. Keep player data uncompressed in that case, or the review may not find the marker in the build.

On failure the player logs the reason and quits through `Application.Quit` with `0xC1` or `0xC2`. `Environment.Exit` is not used in Unity because it skips the engine's shutdown. `Application.Quit` takes effect at the end of the frame, so the first scene may begin to load. In the Editor a failure is only logged.

## Age signal (California)

From January 1, 2027, California's Digital Age Assurance Act (Civ. Code §§ 1798.500 to 1798.505) requires the developer of an app to request an age signal when the app is downloaded and launched. The Crela Launcher asks the operating system for the age bracket of the device's primary user at every download and hands the latest answer to your tool at every start:

```csharp
string bracket = CrelaLicense.AgeSignal(); // "under-13", "13-15", "16-17", "18-plus" or null
```

`null` means there is no signal: the operating system gave none (Linux, Windows without the age API, no age on the account), or the tool was not started by the launcher. Once you receive a bracket, the law treats you as knowing the user's age range; use it only to comply with the law and do not share it. See the [developer guidelines](https://crela.io/developer-guidelines#age-signal).

## Other languages

Crela also ships SDKs for [Node.js and Electron](https://www.npmjs.com/package/@crela/license) and [Rust / Tauri](https://crates.io/crates/crela-license). See the [developer guidelines](https://crela.io/developer-guidelines#sdk).

## Tests

```bash
dotnet test tests
```

The tests run the shared licence test cases (`shared/license.vectors.json`) and the RFC 8032 Ed25519 test vectors.

## Licence

MIT
