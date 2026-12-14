# crela-license (Java / JavaFX / LibGDX)

License verification SDK for tools on the [Crela](https://crela.io) marketplace.

Mandatory for paid tools: the review pipeline looks for a per-tool marker inside your JAR (KO-10), and this library checks the licence at startup. Java 17 or newer, no runtime dependencies, JPMS module `io.crela.license`.

## How it works

The SDK never prompts for a licence key. It reads a JWT signed by Crela that the launcher hands over, either in the environment variable `CRELA_LICENSE_JWT` or in a cache file, and verifies it **offline** against a compiled-in Ed25519 public key (the JDK's own Ed25519, no network call).

Activation, heartbeat and device management are handled entirely by the Crela launcher, so your tool does not need its own licence UI.

## Installation

Gradle (Kotlin DSL):

```kotlin
dependencies {
    implementation("io.crela:crela-license:1.2.0")
}
```

Gradle (Groovy):

```groovy
dependencies {
    implementation 'io.crela:crela-license:1.2.0'
}
```

Maven:

```xml
<dependency>
  <groupId>io.crela</groupId>
  <artifactId>crela-license</artifactId>
  <version>1.2.0</version>
</dependency>
```

With JPMS, add `requires io.crela.license;` to your `module-info.java`.

## Usage

One call at the very start of `main`:

```java
import io.crela.license.CrelaLicense;

public final class Main {
    // Marker token from the developer dashboard (or GET /api/agent/software/{id}/sdk-marker).
    static final String CRELA_MARKER = "CRELA_SDKv2_xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx";

    public static void main(String[] args) {
        CrelaLicense.verifyOrExit("my-tool", CRELA_MARKER);
        // start your app
    }
}
```

On failure (no licence, wrong tool, invalid signature, expired, other device) it writes the reason to stderr and calls `System.exit(0xC1)`. A missing or malformed marker exits with `0xC2`.

### The marker constant

The review (KO-10) searches your build for the marker, including the compressed classes inside a JAR or fat JAR. Keep it as a plain `static final String` in one of your own classes and pass it to `verifyOrExit`; `javac` stores the literal in the class file. Do not build it at runtime, read it from a file or let an obfuscator encrypt it (ProGuard keeps string literals; tools with string encryption need an exclusion for that class). Shading the SDK into a fat JAR (Shadow, maven-shade, `jar`) is fine.

## Verification order

1. `CRELA_DEV_MODE=1` and dev mode enabled in the builder → `isDev=true` claims, no verification
2. `CRELA_LICENSE_JWT` env → verify token
3. Cache file `<DATA_LOCAL>/crela/licenses/<slug>.jwt` → verify token (Windows `%LOCALAPPDATA%`, macOS `~/Library/Application Support`, Linux `$XDG_DATA_HOME` or `~/.local/share`)
4. Nothing found → `NOT_LAUNCHED_FROM_CRELA`

After the signature: the `tool` claim must match your slug, the licence must not have expired (5 minutes of clock skew allowed), and the `fp` claim must match this machine's id (Windows `MachineGuid`, macOS `IOPlatformUUID`, Linux `machine-id`), exactly the value the launcher binds the licence to. `CrelaLicense.deviceFingerprint()` returns it (empty when it cannot be read).

## Frameworks

**LibGDX:** call it first thing in the desktop launcher, before the application starts:

```java
public static void main(String[] args) {
    CrelaLicense.verifyOrExit("my-game", Main.CRELA_MARKER);
    new Lwjgl3Application(new MyGame(), config);
}
```

**JavaFX:** call it in `main` before `Application.launch(...)`, so no window opens without a licence. With a launcher class for a fat JAR, put the call there.

**jlink / jpackage:** on Java 17 to 21, Ed25519 lives in the module `jdk.crypto.ec`; add `--add-modules jdk.crypto.ec` to your jlink call (from Java 22 it is part of `java.base`). Without it the check fails with `INVALID_PUBKEY` and a message naming the module.

## Advanced usage

```java
LicenseVerifier verifier = LicenseVerifier.builder("my-tool", CRELA_MARKER).build();
try {
    LicenseClaims claims = verifier.verify();
    System.out.println("Licence valid for " + claims.tool() + ", exp=" + claims.exp());
} catch (LicenseException e) {
    System.err.println("Licence invalid (" + e.code() + "): " + e.getMessage());
    System.exit(0xC1);
}
```

`e.code()` is one of `NOT_LAUNCHED_FROM_CRELA`, `INVALID_JWT_FORMAT`, `INVALID_SIGNATURE`, `EXPIRED`, `WRONG_TOOL`, `WRONG_DEVICE`, `MISSING_CLAIM`, `INVALID_PUBKEY`, `INVALID_MARKER`, the same codes as in the Node and Rust SDKs. `pubkeyHex(...)` overrides the key for a self-hosted Crela instance.

## Development mode

Dev mode is **off by default**. Enable it only in builds that never ship, for example from a build-time constant:

```java
LicenseVerifier.builder("my-tool", CRELA_MARKER)
    .allowDevMode(BuildConfig.DEV) // generated per build, false in release builds
    .build()
    .verifyOrExit();
```

Then `CRELA_DEV_MODE=1` skips the verification. Never tie `allowDevMode` to anything the user controls at runtime (a system property, a file, an argument), or every user can bypass the licence.

## Age signal (California)

From January 1, 2027, California's Digital Age Assurance Act (Civ. Code §§ 1798.500 to 1798.505) requires the developer of an app to request an age signal when the app is downloaded and launched. The Crela Launcher asks the operating system for the age bracket of the device's primary user at every download and hands the latest answer to your tool at every start:

```java
CrelaLicense.ageSignal().ifPresentOrElse(
    bracket -> System.out.println("age bracket: " + bracket.value()), // under-13, 13-15, 16-17, 18-plus
    () -> System.out.println("no age signal"));
```

Empty means there is no signal: the operating system gave none (Linux, Windows without the age API, no age on the account), or the tool was not started by the launcher. Once you receive a bracket, the law treats you as knowing the user's age range; use it only to comply with the law and do not share it. See the [developer guidelines](https://crela.io/developer-guidelines#age-signal).

## Other languages

Crela also ships SDKs for [Node.js and Electron](https://www.npmjs.com/package/@crela/license) and [Rust and Tauri](https://crates.io/crates/crela-license). See the [developer guidelines](https://crela.io/developer-guidelines#sdk).

## Tests

```bash
mvn verify
```

The tests read the shared cases of all Crela SDKs from `../../shared/license.vectors.json`, so run them inside the Crela repository.

## Licence

MIT
