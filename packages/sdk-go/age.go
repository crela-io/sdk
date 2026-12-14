package crelalicense

import "os"

// AgeBracket is an age bracket of California's Digital Age Assurance Act
// (Civ. Code § 1798.501 (a)(2)), as the launcher writes it to CRELA_AGE_SIGNAL.
type AgeBracket string

// The four age brackets, youngest first.
const (
	AgeUnder13   AgeBracket = "under-13"
	Age13To15    AgeBracket = "13-15"
	Age16To17    AgeBracket = "16-17"
	Age18OrOlder AgeBracket = "18-plus"
)

// AgeBrackets lists all brackets, youngest first.
var AgeBrackets = [...]AgeBracket{AgeUnder13, Age13To15, Age16To17, Age18OrOlder}

// AgeSignal returns the age signal from the Crela launcher (California Digital Age Assurance
// Act, in force from January 1, 2027). The launcher asks the operating system for the age bracket
// of the device's primary user and hands the latest answer to your tool at every start in
// CRELA_AGE_SIGNAL. Call it when your tool starts. ok is false when there is no signal: the
// operating system gave none (Linux, Windows without the age API, no age on the account), or the
// tool was not started by the launcher.
func AgeSignal() (bracket AgeBracket, ok bool) {
	value := os.Getenv("CRELA_AGE_SIGNAL")
	for _, b := range AgeBrackets {
		if string(b) == value {
			return b, true
		}
	}
	return "", false
}
