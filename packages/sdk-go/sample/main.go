// Beispielprogramm für das Go-SDK: prüft die Lizenz beim Start und beendet sich sonst mit
// 0xC1 (Lizenz) oder 0xC2 (Marker). Der Marker steht als Konstante im Code; weil VerifyOrExit
// ihn zur Laufzeit liest, bleibt er als Rohtext im Binary, wo KO-10 ihn sucht.
package main

import (
	"fmt"

	crelalicense "github.com/crela-io/sdk/packages/sdk-go"
)

// Marker aus dem Developer-Dashboard (je Tool eigener Wert).
const crelaMarker = "CRELA_SDKv2_bU-NbWwj2cngR98DruTrNVNwKpcw6FSbct38pBUiK6Q"

func main() {
	claims := crelalicense.VerifyOrExit("go-sample", crelaMarker)
	fmt.Printf("Licence valid for %s until %d\n", claims.Tool, claims.Exp)
}
