package io.crela.license;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.junit.jupiter.api.Test;

/** Altersignal (California Digital Age Assurance Act), gemeinsame Testvektoren mit Launcher, Node- und Rust-SDK. */
class AgeSignalTest {

    @SuppressWarnings("unchecked")
    private static Map<String, Object> vectors() throws IOException {
        return (Map<String, Object>) Json.parse(Files.readString(Path.of("../../shared/age-signal.vectors.json"), StandardCharsets.UTF_8));
    }

    @Test
    void bracketsMatchTheLauncher() throws IOException {
        Map<String, Object> v = vectors();
        List<String> names = Arrays.stream(AgeBracket.values()).map(AgeBracket::value).toList();
        assertEquals(v.get("brackets"), names);
        String env = (String) v.get("env");
        for (AgeBracket b : AgeBracket.values()) {
            assertEquals(Optional.of(b), AgeBracket.fromSignal(b.value()));
            assertEquals(Optional.of(b), CrelaLicense.ageSignal(name -> env.equals(name) ? b.value() : null));
        }
    }

    @Test
    void noSignalIsEmpty() throws IOException {
        Map<String, Object> v = vectors();
        String env = (String) v.get("env");
        assertEquals(Optional.empty(), CrelaLicense.ageSignal(name -> env.equals(name) ? (String) v.get("none") : null));
        assertEquals(Optional.empty(), CrelaLicense.ageSignal(name -> null));
        assertEquals(Optional.empty(), CrelaLicense.ageSignal(name -> env.equals(name) ? "21" : null));
        assertEquals(Optional.empty(), AgeBracket.fromSignal(""));
        assertEquals(Optional.empty(), AgeBracket.fromSignal(null));
    }

    @Test
    void withoutArgumentReadsTheProcessEnvironment() {
        assertEquals(CrelaLicense.ageSignal(System::getenv), CrelaLicense.ageSignal());
    }
}
