/*
 * Gemeinsame Testfälle aller Lizenz-SDKs (shared/license.vectors.json) und das Altersignal
 * (shared/age-signal.vectors.json), aus C gegen die statische Bibliothek.
 *
 *   vectors_test <license.vectors.json> <age-signal.vectors.json> <temp-dir>
 *
 * Der kleine JSON-Leser unten kennt nur, was die beiden Dateien brauchen: Objekte, Arrays,
 * Strings (mit den üblichen Escapes, \u nur im ASCII-Bereich), ganze Zahlen, true, false, null.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#include <windows.h>
#else
#include <unistd.h>
#endif

#include "crela_license.h"

/* Gleiches Layout wie CrelaLicenseClaims in src/lib.rs. */
typedef char claims_layout_check[sizeof(crela_license_claims) == 3 * CRELA_LICENSE_CLAIM_SIZE + 3 * 8 + 8 ? 1 : -1];

enum kind { J_NULL, J_BOOL, J_NUM, J_STR, J_ARR, J_OBJ };

typedef struct json {
    enum kind kind;
    char *str;           /* J_STR */
    long long num;       /* J_NUM, J_BOOL */
    struct json **items; /* J_ARR: Werte, J_OBJ: abwechselnd Schlüssel und Wert */
    size_t count;
} json;

static const char *src;

static void fail_parse(const char *what) {
    fprintf(stderr, "JSON-Fehler: %s bei \"%.20s\"\n", what, src);
    exit(2);
}

static void skip_ws(void) {
    while (*src == ' ' || *src == '\n' || *src == '\r' || *src == '\t') src++;
}

static json *make(enum kind k) {
    json *j = calloc(1, sizeof *j);
    if (!j) fail_parse("kein Speicher");
    j->kind = k;
    return j;
}

static void push(json *parent, json *child) {
    parent->items = realloc(parent->items, (parent->count + 1) * sizeof *parent->items);
    if (!parent->items) fail_parse("kein Speicher");
    parent->items[parent->count++] = child;
}

static json *parse_value(void);

static json *parse_string(void) {
    json *j = make(J_STR);
    size_t cap = 64, len = 0;
    j->str = malloc(cap);
    if (*src++ != '"') fail_parse("String erwartet");
    while (*src != '"') {
        char c = *src++;
        if (c == '\0') fail_parse("String nicht beendet");
        if (c == '\\') {
            c = *src++;
            switch (c) {
            case 'n': c = '\n'; break;
            case 't': c = '\t'; break;
            case 'r': c = '\r'; break;
            case 'b': c = '\b'; break;
            case 'f': c = '\f'; break;
            case 'u': {
                unsigned v;
                if (sscanf(src, "%4x", &v) != 1 || v > 0x7f) fail_parse("\\u außerhalb ASCII");
                src += 4;
                c = (char)v;
                break;
            }
            default: break; /* \" \\ \/ */
            }
        }
        if (len + 2 > cap) j->str = realloc(j->str, cap *= 2);
        j->str[len++] = c;
    }
    src++;
    j->str[len] = '\0';
    return j;
}

static json *parse_value(void) {
    skip_ws();
    if (*src == '"') return parse_string();
    if (*src == '{' || *src == '[') {
        char close = *src == '{' ? '}' : ']';
        json *j = make(*src == '{' ? J_OBJ : J_ARR);
        src++;
        skip_ws();
        while (*src != close) {
            if (j->kind == J_OBJ) {
                skip_ws();
                push(j, parse_string());
                skip_ws();
                if (*src++ != ':') fail_parse("':' erwartet");
            }
            push(j, parse_value());
            skip_ws();
            if (*src == ',') src++;
            else if (*src != close) fail_parse("',' erwartet");
            skip_ws();
        }
        src++;
        return j;
    }
    if (!strncmp(src, "null", 4)) { src += 4; return make(J_NULL); }
    if (!strncmp(src, "true", 4)) { json *j = make(J_BOOL); j->num = 1; src += 4; return j; }
    if (!strncmp(src, "false", 5)) { src += 5; return make(J_BOOL); }
    {
        char *end;
        json *j = make(J_NUM);
        j->num = strtoll(src, &end, 10);
        if (end == src) fail_parse("Wert erwartet");
        src = end;
        return j;
    }
}

static const json *get(const json *obj, const char *key) {
    size_t i;
    for (i = 0; obj && obj->kind == J_OBJ && i + 1 < obj->count; i += 2)
        if (!strcmp(obj->items[i]->str, key)) return obj->items[i + 1];
    return NULL;
}

static json *load(const char *path) {
    FILE *f = fopen(path, "rb");
    long size;
    char *buf;
    if (!f) { fprintf(stderr, "kann %s nicht öffnen\n", path); exit(2); }
    fseek(f, 0, SEEK_END);
    size = ftell(f);
    fseek(f, 0, SEEK_SET);
    buf = malloc((size_t)size + 1);
    if (fread(buf, 1, (size_t)size, f) != (size_t)size) { fprintf(stderr, "Lesefehler\n"); exit(2); }
    buf[size] = '\0';
    fclose(f);
    src = buf;
    return parse_value();
}

static void set_env(const char *name, const char *value) {
#ifdef _WIN32
    SetEnvironmentVariableA(name, value); /* NULL entfernt die Variable */
#else
    if (value) setenv(name, value, 1);
    else unsetenv(name);
#endif
}

static int failures = 0;

static void check(int ok, const char *id, const char *what) {
    if (!ok) {
        fprintf(stderr, "FEHLER %s: %s\n", id, what);
        failures++;
    }
}

static void run_license_vectors(const char *path, const char *temp_dir) {
    const json *v = load(path);
    const json *cases = get(v, "cases");
    const char *tool = get(v, "tool")->str;
    char cache[1024];
    size_t i;
    crela_license_options opts;
    int ran = 0;

    snprintf(cache, sizeof cache, "%s/%s.jwt", temp_dir, tool);
    memset(&opts, 0, sizeof opts);
    opts.tool_slug = tool;
    opts.marker_token = CRELA_LICENSE_MARKER_PREFIX "ctest";
    opts.pubkey_hex = get(v, "pubkey_hex")->str;
    opts.cache_path = cache;
    opts.device_fp = get(v, "device_fp")->str;
    opts.allow_dev_mode = 0;
    set_env("CRELA_DEV_MODE", NULL);

    for (i = 0; i < cases->count; i++) {
        const json *c = cases->items[i];
        const char *id = get(c, "id")->str;
        const json *env = get(c, "env");
        const json *cached = get(c, "cache");
        const char *expect = get(c, "expect")->str;
        const json *want = get(c, "claims");
        crela_license_claims claims;
        int rc;
        const char *got;

        remove(cache);
        if (cached->kind == J_STR) {
            FILE *f = fopen(cache, "wb");
            fputs(cached->str, f);
            fclose(f);
        }
        set_env("CRELA_LICENSE_JWT", env->kind == J_STR ? env->str : NULL);

        rc = crela_license_verify_with(&opts, &claims);
        got = rc == CRELA_LICENSE_OK ? "ok" : crela_license_error_code_name(rc);
        check(!strcmp(got, expect), id, got);
        check(crela_license_verify_with(&opts, NULL) == rc, id, "anderes Ergebnis ohne Claims-Puffer");
        if (want && rc == CRELA_LICENSE_OK) {
            check(!strcmp(claims.sub, get(want, "sub")->str), id, "sub");
            check(!strcmp(claims.tool, get(want, "tool")->str), id, "tool");
            check(!strcmp(claims.fp, get(want, "fp")->str), id, "fp");
            check(claims.iat == (uint64_t)get(want, "iat")->num, id, "iat");
            check(claims.exp == (uint64_t)get(want, "exp")->num, id, "exp");
            check(claims.grace == (uint64_t)get(want, "grace")->num, id, "grace");
            check(claims.is_dev == 0, id, "is_dev");
        }
        ran++;
    }
    remove(cache);
    set_env("CRELA_LICENSE_JWT", NULL);
    check(ran == 34, "license.vectors.json", "nicht 34 Fälle");
    printf("Lizenz-Testfälle: %d gelaufen\n", ran);
}

static void run_age_vectors(const char *path) {
    const json *v = load(path);
    const json *brackets = get(v, "brackets");
    static const int want[] = {CRELA_LICENSE_AGE_UNDER_13, CRELA_LICENSE_AGE_13_15, CRELA_LICENSE_AGE_16_17,
                               CRELA_LICENSE_AGE_18_PLUS};
    size_t i;

    check(brackets->count == 4, "age-signal", "nicht vier Altersgruppen");
    set_env("CRELA_AGE_SIGNAL", NULL);
    check(crela_license_age_signal() == CRELA_LICENSE_AGE_NONE, "age-signal", "ohne Variable");
    for (i = 0; i < brackets->count && i < 4; i++) {
        set_env("CRELA_AGE_SIGNAL", brackets->items[i]->str);
        check(crela_license_age_signal() == want[i], brackets->items[i]->str, "Altersgruppe");
    }
    set_env("CRELA_AGE_SIGNAL", get(v, "none")->str);
    check(crela_license_age_signal() == CRELA_LICENSE_AGE_NONE, "age-signal", "none");
    set_env("CRELA_AGE_SIGNAL", NULL);
    printf("Altersignal: %u Gruppen geprüft\n", (unsigned)brackets->count);
}

static void run_abi_checks(void) {
    char buf[128] = "x";
    /* 0 heißt: Maschinen-ID nicht lesbar (Container ohne /etc/machine-id); dann bleibt buf leer. */
    size_t n = crela_license_device_fingerprint(NULL, 0);
    check(n < sizeof buf, "fingerprint", "Länge");
    check(crela_license_device_fingerprint(buf, sizeof buf) == n && strlen(buf) == n, "fingerprint", "Wert");
    check(crela_license_verify(NULL, "CRELA_SDKv2_x", NULL) == CRELA_LICENSE_E_INVALID_ARGUMENT, "abi", "NULL-Slug");
    check(crela_license_verify("t", "nope", NULL) == CRELA_LICENSE_E_INVALID_MARKER, "abi", "falscher Marker");
    check(crela_license_verify_with(NULL, NULL) == CRELA_LICENSE_E_INVALID_ARGUMENT, "abi", "NULL-Optionen");
    check(!strcmp(crela_license_error_code_name(12345), "UNKNOWN"), "abi", "unbekannter Code");
}

int main(int argc, char **argv) {
    if (argc != 4) {
        fprintf(stderr, "Aufruf: %s <license.vectors.json> <age-signal.vectors.json> <temp-dir>\n", argv[0]);
        return 2;
    }
    run_license_vectors(argv[1], argv[3]);
    run_age_vectors(argv[2]);
    run_abi_checks();
    if (failures) {
        fprintf(stderr, "%d Fehler\n", failures);
        return 1;
    }
    printf("alles grün\n");
    return 0;
}
