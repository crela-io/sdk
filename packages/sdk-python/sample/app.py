"""Beispiel-App für den Selbsttest mit PyInstaller (nicht Teil des Pakets).

Der Marker steht als String-Literal im Code, so wie ihn ein Developer einbettet; die Prüfung (KO-10)
findet ihn im PyInstaller-Archiv. Nur für diesen Test lässt sich der öffentliche Schlüssel über
CRELA_SAMPLE_PUBKEY_HEX ersetzen und mit CRELA_SAMPLE_BAD_MARKER=1 ein falscher Marker übergeben.
"""

import os
import time

import crela_license

CRELA_SDK_MARKER = "CRELA_SDKv2_3YYCcipOi6Wvzd1kLeOqWIIhubceuwSFhJqKhNW1mYA"


def main() -> None:
    marker = "not-a-marker" if os.environ.get("CRELA_SAMPLE_BAD_MARKER") == "1" else CRELA_SDK_MARKER
    start = time.perf_counter()
    claims = crela_license.verify_or_exit("sample-tool", marker, os.environ.get("CRELA_SAMPLE_PUBKEY_HEX"))
    elapsed_ms = (time.perf_counter() - start) * 1000
    print("Licence valid: sub=%s tool=%s (verify took %.1f ms)" % (claims.sub, claims.tool, elapsed_ms))


if __name__ == "__main__":
    main()
