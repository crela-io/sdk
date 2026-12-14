package io.crela.license;

import java.util.Arrays;
import java.util.Optional;

/** Age brackets of California's Digital Age Assurance Act (Civ. Code § 1798.501 (a)(2)), youngest first. */
public enum AgeBracket {
    /** Under 13 years. */
    UNDER_13("under-13"),
    /** 13 to 15 years. */
    FROM_13_TO_15("13-15"),
    /** 16 to 17 years. */
    FROM_16_TO_17("16-17"),
    /** 18 years or older. */
    ADULT("18-plus");

    private final String value;

    AgeBracket(String value) {
        this.value = value;
    }

    /**
     * Value as the launcher writes it to {@code CRELA_AGE_SIGNAL}.
     *
     * @return one of {@code under-13}, {@code 13-15}, {@code 16-17}, {@code 18-plus}
     */
    public String value() {
        return value;
    }

    /**
     * Parses a value of {@code CRELA_AGE_SIGNAL}.
     *
     * @param signal the raw value, may be null
     * @return the bracket; empty for {@code none}, null and unknown values
     */
    public static Optional<AgeBracket> fromSignal(String signal) {
        return Arrays.stream(values()).filter(b -> b.value.equals(signal)).findFirst();
    }
}
