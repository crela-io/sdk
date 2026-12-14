package crelalicense

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
)

const testMarker = "CRELA_SDKv2_dGVzdG1hcmtlcl9mb3JfZ29fc2RrX3Rlc3RzXzAwMDAwMDA"

type vectorClaims struct {
	Sub   string `json:"sub"`
	Tool  string `json:"tool"`
	Fp    string `json:"fp"`
	Iat   uint64 `json:"iat"`
	Exp   uint64 `json:"exp"`
	Grace uint64 `json:"grace"`
}

type licenseVectors struct {
	PubkeyHex string   `json:"pubkey_hex"`
	Tool      string   `json:"tool"`
	DeviceFp  string   `json:"device_fp"`
	Codes     []string `json:"codes"`
	Cases     []struct {
		ID     string        `json:"id"`
		Env    *string       `json:"env"`
		Cache  *string       `json:"cache"`
		Expect string        `json:"expect"`
		Claims *vectorClaims `json:"claims"`
	} `json:"cases"`
}

// loadVectors liest die gemeinsamen Testfälle aller Lizenz-SDKs (shared/license.vectors.json).
func loadVectors(t *testing.T) licenseVectors {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "shared", "license.vectors.json"))
	if err != nil {
		t.Fatalf("Testfälle nicht lesbar: %v", err)
	}
	var v licenseVectors
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatalf("Testfälle kein gültiges JSON: %v", err)
	}
	return v
}

// setEnv setzt eine Variable für die Dauer des Tests; nil heißt "nicht gesetzt".
func setEnv(t *testing.T, name string, value *string) {
	t.Helper()
	t.Setenv(name, "")
	if value == nil {
		os.Unsetenv(name)
	} else {
		os.Setenv(name, *value)
	}
}

// signToken signiert eine Nutzlast mit dem Schlüssel der Testfälle
// (Seed sha256("crela-license-vectors-v1") wie in scripts/build-license-vectors.mjs).
func signToken(payload string) string {
	seed := sha256.Sum256([]byte("crela-license-vectors-v1"))
	key := ed25519.NewKeyFromSeed(seed[:])
	b64 := base64.RawURLEncoding
	input := b64.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT"}`)) + "." + b64.EncodeToString([]byte(payload))
	return input + "." + b64.EncodeToString(ed25519.Sign(key, []byte(input)))
}

func codeOf(err error) string {
	if err == nil {
		return "ok"
	}
	var le *LicenseError
	if errors.As(err, &le) {
		return le.Code
	}
	return "kein LicenseError: " + err.Error()
}

func vectorOptions(t *testing.T, v licenseVectors) Options {
	return Options{
		ToolSlug:    v.Tool,
		MarkerToken: testMarker,
		PubkeyHex:   v.PubkeyHex,
		CachePath:   filepath.Join(t.TempDir(), v.Tool+".jwt"),
		DeviceFp:    v.DeviceFp,
	}
}

func TestSharedLicenseVectors(t *testing.T) {
	v := loadVectors(t)
	if len(v.Cases) == 0 {
		t.Fatal("keine Testfälle gefunden")
	}
	for _, c := range v.Cases {
		c := c
		t.Run(c.ID, func(t *testing.T) {
			opts := vectorOptions(t, v)
			if c.Cache != nil {
				if err := os.WriteFile(opts.CachePath, []byte(*c.Cache), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			setEnv(t, "CRELA_LICENSE_JWT", c.Env)
			setEnv(t, "CRELA_DEV_MODE", nil)

			claims, err := Verify(opts)
			if got := codeOf(err); got != c.Expect {
				t.Fatalf("Ergebnis %q, erwartet %q (%v)", got, c.Expect, err)
			}
			if c.Claims != nil {
				want := Claims{Sub: c.Claims.Sub, Tool: c.Claims.Tool, Fp: c.Claims.Fp, Iat: c.Claims.Iat, Exp: c.Claims.Exp, Grace: c.Claims.Grace}
				if claims != want {
					t.Fatalf("Claims %+v, erwartet %+v", claims, want)
				}
			}
		})
	}
}

func TestErrorCodesMatchVectors(t *testing.T) {
	v := loadVectors(t)
	ours := []string{CodeNotLaunchedFromCrela, CodeInvalidJwtFormat, CodeInvalidSignature, CodeExpired, CodeWrongTool, CodeWrongDevice, CodeMissingClaim}
	if strings.Join(ours, ",") != strings.Join(v.Codes, ",") {
		t.Fatalf("Codes %v, Testfälle nennen %v", ours, v.Codes)
	}
}

func TestSigningSeedMatchesVectorKey(t *testing.T) {
	v := loadVectors(t)
	seed := sha256.Sum256([]byte("crela-license-vectors-v1"))
	pub := ed25519.NewKeyFromSeed(seed[:]).Public().(ed25519.PublicKey)
	if hex.EncodeToString(pub) != v.PubkeyHex {
		t.Fatal("Test-Seed passt nicht zum Schlüssel der Testfälle")
	}
}

func TestOptionsAreChecked(t *testing.T) {
	v := loadVectors(t)
	setEnv(t, "CRELA_LICENSE_JWT", nil)
	cases := []struct {
		name   string
		modify func(*Options)
		code   string
	}{
		{"leerer Marker", func(o *Options) { o.MarkerToken = "" }, CodeInvalidMarker},
		{"Marker ohne Prefix", func(o *Options) { o.MarkerToken = "CRELA_SDKv1_abc" }, CodeInvalidMarker},
		{"leerer Slug", func(o *Options) { o.ToolSlug = "" }, CodeMissingClaim},
		{"Schlüssel zu kurz", func(o *Options) { o.PubkeyHex = "abcd" }, CodeInvalidPubkey},
		{"Schlüssel kein Hex", func(o *Options) { o.PubkeyHex = strings.Repeat("zz", 32) }, CodeInvalidPubkey},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			opts := vectorOptions(t, v)
			c.modify(&opts)
			if _, err := Verify(opts); codeOf(err) != c.code {
				t.Fatalf("Ergebnis %q, erwartet %q", codeOf(err), c.code)
			}
		})
	}
}

func TestDefaultPubkeyIsProductionAndOverridable(t *testing.T) {
	v := loadVectors(t)
	if buildPubkeyHex != "c6c37639c659cb9168d6af510d9696d141d980c5145212232f800b21a8210231" {
		t.Fatalf("Standard-Schlüssel ist nicht der Produktionsschlüssel: %s", buildPubkeyHex)
	}
	token := signToken(`{"sub":"s","tool":"vector-tool","fp":"` + v.DeviceFp + `","exp":4102444800}`)
	setEnv(t, "CRELA_LICENSE_JWT", &token)
	opts := vectorOptions(t, v)
	opts.PubkeyHex = ""
	if _, err := Verify(opts); codeOf(err) != CodeInvalidSignature {
		t.Fatalf("mit Produktionsschlüssel %q, erwartet INVALID_SIGNATURE", codeOf(err))
	}

	// Gleicher Weg wie -ldflags "-X github.com/crela-io/sdk/packages/sdk-go.buildPubkeyHex=..."
	saved := buildPubkeyHex
	buildPubkeyHex = v.PubkeyHex
	t.Cleanup(func() { buildPubkeyHex = saved })
	if _, err := Verify(opts); err != nil {
		t.Fatalf("mit eingesetztem Schlüssel: %v", err)
	}
}

func TestDevModeNeedsExplicitOption(t *testing.T) {
	v := loadVectors(t)
	one := "1"
	setEnv(t, "CRELA_DEV_MODE", &one)
	setEnv(t, "CRELA_LICENSE_JWT", nil)

	opts := vectorOptions(t, v)
	if _, err := Verify(opts); codeOf(err) != CodeNotLaunchedFromCrela {
		t.Fatalf("ohne AllowDevMode %q, erwartet NOT_LAUNCHED_FROM_CRELA", codeOf(err))
	}
	opts.AllowDevMode = true
	claims, err := Verify(opts)
	if err != nil || !claims.IsDev || claims.Tool != v.Tool {
		t.Fatalf("mit AllowDevMode: %+v, %v", claims, err)
	}
}

func TestGoSpecificTokenTraps(t *testing.T) {
	v := loadVectors(t)
	valid := signToken(`{"sub":"s","tool":"vector-tool","fp":"` + v.DeviceFp + `","exp":4102444800}`)
	parts := strings.Split(valid, ".")
	cases := []struct {
		name  string
		token string
		code  string
	}{
		// encoding/base64 überspringt \r und \n still; der Vertrag erlaubt nur das Alphabet.
		{"Zeilenumbruch in der Signatur", parts[0] + "." + parts[1] + "." + parts[2][:10] + "\n" + parts[2][10:], CodeInvalidJwtFormat},
		{"Zeilenumbruch in der Nutzlast", parts[0] + "." + parts[1][:8] + "\r\n" + parts[1][8:] + "." + parts[2], CodeInvalidJwtFormat},
		// json.Decoder liest nur den ersten Wert; dahinter darf nichts stehen.
		{"Daten nach dem JSON-Objekt", signToken(`{"sub":"s","tool":"vector-tool","fp":"` + v.DeviceFp + `","exp":4102444800} {}`), CodeInvalidJwtFormat},
		// exp + 300 darf nicht überlaufen und so als abgelaufen gelten.
		{"größtes exp", signToken(`{"sub":"s","tool":"vector-tool","fp":"` + v.DeviceFp + `","exp":18446744073709551615}`), "ok"},
		{"exp über uint64", signToken(`{"sub":"s","tool":"vector-tool","fp":"` + v.DeviceFp + `","exp":18446744073709551616}`), CodeMissingClaim},
		{"exp mit Exponent", signToken(`{"sub":"s","tool":"vector-tool","fp":"` + v.DeviceFp + `","exp":4e9}`), CodeMissingClaim},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			setEnv(t, "CRELA_LICENSE_JWT", &c.token)
			if _, err := Verify(vectorOptions(t, v)); codeOf(err) != c.code {
				t.Fatalf("Ergebnis %q, erwartet %q (%v)", codeOf(err), c.code, err)
			}
		})
	}
}

func TestDefaultCachePath(t *testing.T) {
	v := loadVectors(t)
	data := t.TempDir()
	home := t.TempDir()
	for _, name := range []string{"LOCALAPPDATA", "XDG_DATA_HOME", "HOME", "USERPROFILE"} {
		t.Setenv(name, "")
	}
	var dir string
	switch runtime.GOOS {
	case "windows":
		t.Setenv("LOCALAPPDATA", data)
		dir = data
	case "darwin":
		t.Setenv("HOME", home)
		dir = filepath.Join(home, "Library", "Application Support")
	default:
		t.Setenv("XDG_DATA_HOME", data)
		dir = data
	}
	if got, ok := dataLocalDir(); !ok || got != dir {
		t.Fatalf("dataLocalDir %q, erwartet %q", got, dir)
	}

	cache := filepath.Join(dir, "crela", "licenses", v.Tool+".jwt")
	if err := os.MkdirAll(filepath.Dir(cache), 0o700); err != nil {
		t.Fatal(err)
	}
	token := signToken(`{"sub":"s","tool":"vector-tool","fp":"` + v.DeviceFp + `","exp":4102444800}`)
	if err := os.WriteFile(cache, []byte(token+"\r\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	setEnv(t, "CRELA_LICENSE_JWT", nil)
	opts := vectorOptions(t, v)
	opts.CachePath = ""
	if _, err := Verify(opts); err != nil {
		t.Fatalf("Cache am Standardort nicht gefunden: %v", err)
	}
}

func TestLinuxDataDirFallsBackToHome(t *testing.T) {
	if runtime.GOOS == "windows" || runtime.GOOS == "darwin" {
		t.Skip("nur Linux und andere Unix-Systeme")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	for _, xdg := range []string{"", "relativ/pfad"} {
		t.Setenv("XDG_DATA_HOME", xdg)
		if got, ok := dataLocalDir(); !ok || got != filepath.Join(home, ".local", "share") {
			t.Fatalf("XDG_DATA_HOME=%q: %q", xdg, got)
		}
	}
}

// Kindprozess für TestVerifyOrExitExitCodes: ruft VerifyOrExit mit dem Schlüssel der Testfälle.
func TestMain(m *testing.M) {
	if marker, ok := os.LookupEnv("CRELA_SDK_GO_EXIT_CHILD"); ok {
		buildPubkeyHex = os.Getenv("CRELA_SDK_GO_EXIT_PUBKEY")
		VerifyOrExit("vector-tool", marker)
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func TestVerifyOrExitExitCodes(t *testing.T) {
	v := loadVectors(t)
	local := DeviceFingerprint()
	otherDevice := signToken(`{"sub":"s","tool":"vector-tool","fp":"` + v.DeviceFp + `","exp":4102444800}`)
	thisDevice := signToken(`{"sub":"s","tool":"vector-tool","fp":"` + strings.ToUpper(local) + `","exp":4102444800}`)
	cases := []struct {
		name   string
		marker string
		token  string
		exit   int
	}{
		{"Marker ohne Prefix", "CRELA_SDKv1_x", thisDevice, 0xC2},
		{"leerer Marker", "", thisDevice, 0xC2},
		{"kein Token", testMarker, "", 0xC1},
		{"anderes Gerät", testMarker, otherDevice, 0xC1},
		{"dieses Gerät", testMarker, thisDevice, 0},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if local == "" && c.exit == 0 {
				t.Skip("Maschinen-ID hier nicht lesbar")
			}
			empty := t.TempDir()
			cmd := exec.Command(os.Args[0], "-test.run=^$")
			cmd.Env = append(os.Environ(),
				"CRELA_SDK_GO_EXIT_CHILD="+c.marker,
				"CRELA_SDK_GO_EXIT_PUBKEY="+v.PubkeyHex,
				"CRELA_LICENSE_JWT="+c.token,
				"CRELA_DEV_MODE=1",
				"LOCALAPPDATA="+empty, "XDG_DATA_HOME="+empty, "HOME="+empty,
			)
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			err := cmd.Run()
			code := 0
			var exitErr *exec.ExitError
			if errors.As(err, &exitErr) {
				code = exitErr.ExitCode()
			} else if err != nil {
				t.Fatal(err)
			}
			if code != c.exit {
				t.Fatalf("Exit-Code %d, erwartet %d; stderr: %s", code, c.exit, stderr.String())
			}
			if c.exit != 0 && !strings.HasPrefix(stderr.String(), "crela-license: ") {
				t.Fatalf("stderr ohne Hinweis: %q", stderr.String())
			}
		})
	}
}

// Der Marker muss als Rohtext im gebauten Programm stehen, sonst lehnt KO-10 ab
// (shared/review-core/sdk-marker-scan.ts). Gebaut wird das Beispiel wie ein Release.
func TestSampleMarkerEndsUpInBinary(t *testing.T) {
	goBin := filepath.Join(runtime.GOROOT(), "bin", "go")
	if _, err := os.Stat(goBin); err != nil {
		if goBin, err = exec.LookPath("go"); err != nil {
			t.Skip("keine Go-Werkzeugkette auf diesem Rechner")
		}
	}
	src, err := os.ReadFile(filepath.Join("sample", "main.go"))
	if err != nil {
		t.Fatal(err)
	}
	marker := regexp.MustCompile(`CRELA_SDKv2_[A-Za-z0-9_-]{43}`).Find(src)
	if marker == nil {
		t.Fatal("kein Marker im Beispiel")
	}
	bin := filepath.Join(t.TempDir(), "sample.bin")
	build := exec.Command(goBin, "build", "-trimpath", "-ldflags=-s -w", "-o", bin, "./sample")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("Build fehlgeschlagen: %v\n%s", err, out)
	}
	raw, err := os.ReadFile(bin)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Contains(raw, marker) {
		t.Fatalf("Marker %s fehlt im Binary", marker)
	}
}

// Die Version steht hier, weil ein Go-Modul keine Paketdatei mit Version hat; der Spiegel nach
// crela-io/sdk liest sie für den Tag packages/sdk-go/v<Version>.
func TestVersionIsSemver(t *testing.T) {
	if !regexp.MustCompile(`^\d+\.\d+\.\d+$`).MatchString(Version) {
		t.Fatalf("Version %q ist keine Versionsnummer", Version)
	}
}
