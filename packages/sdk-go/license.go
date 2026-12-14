// Package crelalicense is the Crela licence SDK for Go (Wails, Fyne, CLI and other desktop tools).
//
// Required integration for paid tools on the Crela marketplace. The SDK reads a JWT signed by
// the Crela launcher, either from the environment variable CRELA_LICENSE_JWT or from a shared
// cache file, and verifies it offline against a compiled-in Ed25519 public key. No network call
// happens.
//
// Typical use at the top of main:
//
//	const crelaMarker = "CRELA_SDKv2_..." // from the developer dashboard
//
//	func main() {
//		crelalicense.VerifyOrExit("my-tool", crelaMarker)
//		// start the app
//	}
package crelalicense

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// Version of this SDK, the same as the Crela licence SDKs of the other languages.
const Version = "1.2.0"

// MarkerPrefix is the prefix of every v2 marker. Same name as CRELA_SDK_MARKER_PREFIX in the
// Node and Rust SDKs.
const MarkerPrefix = "CRELA_SDKv2_"

// Error codes, identical in every Crela licence SDK (shared/license.vectors.json).
const (
	CodeNotLaunchedFromCrela = "NOT_LAUNCHED_FROM_CRELA"
	CodeInvalidJwtFormat     = "INVALID_JWT_FORMAT"
	CodeInvalidSignature     = "INVALID_SIGNATURE"
	CodeExpired              = "EXPIRED"
	CodeWrongTool            = "WRONG_TOOL"
	CodeWrongDevice          = "WRONG_DEVICE"
	CodeMissingClaim         = "MISSING_CLAIM"
	CodeInvalidPubkey        = "INVALID_PUBKEY"
	CodeInvalidMarker        = "INVALID_MARKER"
)

// Exit codes of VerifyOrExit.
const (
	ExitLicence = 0xC1
	ExitMarker  = 0xC2
)

// Produktionsschlüssel von crela.io (Feld x des CRELA_LICENSE_SIGNING_JWK, 32 Byte als Hex).
// Absichtlich eine Variable: Für eine selbst betriebene Crela-Instanz setzt der Developer ihn
// beim Build mit -ldflags "-X github.com/crela-io/sdk/packages/sdk-go.buildPubkeyHex=<hex>".
var buildPubkeyHex = "c6c37639c659cb9168d6af510d9696d141d980c5145212232f800b21a8210231"

const skewSeconds = 300 // 5 Minuten Toleranz für abweichende Uhren

// LicenseError is returned by Verify. Code is one of the Code* constants.
type LicenseError struct {
	Code    string
	Message string
}

func (e *LicenseError) Error() string { return e.Message }

func fail(code, format string, args ...any) error {
	return &LicenseError{Code: code, Message: fmt.Sprintf(format, args...)}
}

// Claims are the verified licence claims.
type Claims struct {
	Sub   string `json:"sub"`   // licence id
	Tool  string `json:"tool"`  // tool slug
	Fp    string `json:"fp"`    // device fingerprint
	Iat   uint64 `json:"iat"`   // issued at (Unix seconds)
	Exp   uint64 `json:"exp"`   // expires at (Unix seconds)
	Grace uint64 `json:"grace"` // grace period in seconds
	IsDev bool   `json:"isDev"` // true in dev mode (verification skipped)
}

// Options configure Verify. ToolSlug and MarkerToken are required.
type Options struct {
	// ToolSlug must match the tool claim of the licence.
	ToolSlug string
	// MarkerToken from the developer dashboard; must start with CRELA_SDKv2_.
	MarkerToken string
	// PubkeyHex is the Ed25519 public key (64 hex chars). Empty means the compiled-in key.
	PubkeyHex string
	// CachePath overrides the cache file (default <DATA_LOCAL>/crela/licenses/<slug>.jwt).
	CachePath string
	// AllowDevMode lets CRELA_DEV_MODE=1 skip the check. Keep it off in shipped builds, or end
	// users can bypass the licence with an environment variable.
	AllowDevMode bool
	// DeviceFp overrides the local device fingerprint (tests only).
	DeviceFp string
}

// Verify checks the licence and returns its claims, or a *LicenseError.
func Verify(opts Options) (Claims, error) {
	if err := checkMarker(opts.MarkerToken); err != nil {
		return Claims{}, err
	}
	if opts.ToolSlug == "" {
		return Claims{}, fail(CodeMissingClaim, "ToolSlug is required")
	}
	keyHex := opts.PubkeyHex
	if keyHex == "" {
		keyHex = buildPubkeyHex
	}
	key, err := hex.DecodeString(keyHex)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return Claims{}, fail(CodeInvalidPubkey, "Ed25519 public key is missing or malformed")
	}

	if opts.AllowDevMode && os.Getenv("CRELA_DEV_MODE") == "1" {
		now := uint64(time.Now().Unix())
		return Claims{Sub: "dev-mode", Tool: opts.ToolSlug, Fp: "dev-fingerprint", Iat: now, Exp: now + 86_400, Grace: 86_400, IsDev: true}, nil
	}

	token, ok := resolveToken(opts)
	if !ok {
		return Claims{}, fail(CodeNotLaunchedFromCrela, "No licence token found (neither env var nor cache file). Please start this app through the Crela launcher.")
	}
	claims, err := verifyJwt(token, ed25519.PublicKey(key))
	if err != nil {
		return Claims{}, err
	}

	if claims.Tool != opts.ToolSlug {
		return Claims{}, fail(CodeWrongTool, "Licence was issued for %q, expected %q", claims.Tool, opts.ToolSlug)
	}
	// exp + 300 < jetzt, ohne dass exp + 300 bei sehr großem exp überläuft.
	if now := uint64(time.Now().Unix()); now > skewSeconds && claims.Exp < now-skewSeconds {
		return Claims{}, fail(CodeExpired, "Licence has expired")
	}
	// Gerätebindung: fp muss zur Maschine passen, sonst ließe sich ein gültiges Token auf beliebig
	// viele Rechner kopieren. Ist die Maschinen-ID nicht lesbar, wird abgelehnt (fail-closed).
	localFp := opts.DeviceFp
	if localFp == "" {
		localFp = DeviceFingerprint()
	}
	if localFp == "" || !strings.EqualFold(localFp, claims.Fp) {
		return Claims{}, fail(CodeWrongDevice, "Licence is bound to a different device (it was copied from another machine)")
	}
	return claims, nil
}

// VerifyOrExit verifies the licence with the compiled-in public key. On failure it writes the
// reason to stderr and exits with 0xC1, or with 0xC2 when the marker is missing or malformed.
//
// Pass the marker as a string constant: VerifyOrExit reads it at run time, so it stays in the
// binary, where the Crela review (KO-10) looks for it.
func VerifyOrExit(toolSlug, markerToken string) Claims {
	claims, err := Verify(Options{ToolSlug: toolSlug, MarkerToken: markerToken})
	if err == nil {
		return claims
	}
	fmt.Fprintf(os.Stderr, "crela-license: %s\n", err)
	var le *LicenseError
	if errors.As(err, &le) && le.Code == CodeInvalidMarker {
		os.Exit(ExitMarker)
	}
	os.Exit(ExitLicence)
	return Claims{}
}

func checkMarker(marker string) error {
	if marker == "" {
		return fail(CodeInvalidMarker, "marker token is empty. Fetch the marker from the developer dashboard and pass it to VerifyOrExit - without it the review rejects the upload (KO-10).")
	}
	if !strings.HasPrefix(marker, MarkerPrefix) {
		return fail(CodeInvalidMarker, "invalid marker token (must start with %s)", MarkerPrefix)
	}
	return nil
}

// resolveToken: zuerst CRELA_LICENSE_JWT, ist sie leer oder fehlt, die Cache-Datei ohne Leerraum
// am Rand. Eine fehlende oder unlesbare Datei heißt "kein Token".
func resolveToken(opts Options) (string, bool) {
	if t := os.Getenv("CRELA_LICENSE_JWT"); t != "" {
		return t, true
	}
	path := opts.CachePath
	if path == "" {
		dir, ok := dataLocalDir()
		if !ok {
			return "", false
		}
		path = filepath.Join(dir, "crela", "licenses", opts.ToolSlug+".jwt")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", false
	}
	t := strings.TrimSpace(string(raw))
	return t, t != ""
}

// dataLocalDir entspricht data_local_dir des Rust-Crates directories, das der Launcher nutzt.
func dataLocalDir() (string, bool) {
	switch runtime.GOOS {
	case "windows":
		if d := os.Getenv("LOCALAPPDATA"); d != "" {
			return d, true
		}
		home, err := os.UserHomeDir()
		return filepath.Join(home, "AppData", "Local"), err == nil
	case "darwin":
		home, err := os.UserHomeDir()
		return filepath.Join(home, "Library", "Application Support"), err == nil
	default:
		if d := os.Getenv("XDG_DATA_HOME"); filepath.IsAbs(d) {
			return d, true
		}
		home, err := os.UserHomeDir()
		return filepath.Join(home, ".local", "share"), err == nil
	}
}

// Base64url ohne Polsterzeichen, streng: encoding/base64 übergeht \r und \n, daher zuerst das Alphabet.
func decodeSegment(s string) ([]byte, bool) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return nil, false
		}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	return b, err == nil
}

func verifyJwt(token string, key ed25519.PublicKey) (Claims, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return Claims{}, fail(CodeInvalidJwtFormat, "Malformed licence token")
	}
	payload, okPayload := decodeSegment(parts[1])
	sig, okSig := decodeSegment(parts[2])
	if !okPayload || !okSig {
		return Claims{}, fail(CodeInvalidJwtFormat, "Licence token is not valid base64")
	}
	if len(sig) != ed25519.SignatureSize {
		return Claims{}, fail(CodeInvalidJwtFormat, "Licence signature has wrong length: %d", len(sig))
	}
	// crypto/ed25519 lehnt eine nicht-kanonische Signatur (S nicht kleiner als die Gruppenordnung) ab.
	if !ed25519.Verify(key, []byte(parts[0]+"."+parts[1]), sig) {
		return Claims{}, fail(CodeInvalidSignature, "Licence signature could not be verified")
	}

	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.UseNumber()
	var parsed any
	if err := dec.Decode(&parsed); err != nil {
		return Claims{}, fail(CodeInvalidJwtFormat, "Licence payload is not valid JSON")
	}
	if _, err := dec.Token(); err != io.EOF {
		return Claims{}, fail(CodeInvalidJwtFormat, "Licence payload is not valid JSON")
	}
	raw, isObject := parsed.(map[string]any)
	if !isObject {
		return Claims{}, fail(CodeInvalidJwtFormat, "Licence payload is not a JSON object")
	}

	// Vertrag Punkt 4: sub, tool, fp nicht leere Strings, exp eine nicht negative ganze Zahl;
	// iat und grace mit fehlendem oder falschem Typ zählen als 0.
	var claims Claims
	for _, f := range []struct {
		name string
		dst  *string
	}{{"sub", &claims.Sub}, {"tool", &claims.Tool}, {"fp", &claims.Fp}} {
		s, ok := raw[f.name].(string)
		if !ok || s == "" {
			return Claims{}, fail(CodeMissingClaim, "Licence claim %q is missing or not a string", f.name)
		}
		*f.dst = s
	}
	exp, ok := unsigned(raw["exp"])
	if !ok {
		return Claims{}, fail(CodeMissingClaim, "Licence claim \"exp\" is missing or not a non-negative integer")
	}
	claims.Exp = exp
	claims.Iat, _ = unsigned(raw["iat"])
	claims.Grace, _ = unsigned(raw["grace"])
	return claims, nil
}

// unsigned nimmt nur ganze Zahlen ohne Bruch und Exponent, wie as_u64 im Rust-SDK.
func unsigned(v any) (uint64, bool) {
	n, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	u, err := strconv.ParseUint(string(n), 10, 64)
	return u, err == nil
}
