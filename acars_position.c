/*
 * Aircraft-reported positions in ACARS message text
 *
 * Each accepted report type is parsed at its own field position with its
 * own coordinate encoding. No free-text scanning: route and flight plan
 * messages are full of coordinates that are not the aircraft's position.
 *
 * Copyright (c) 2026 CEMAXECUTER LLC
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <ctype.h>
#include <stdlib.h>
#include <string.h>

#include "acars_position.h"

enum coord_units { DEG_MIN, MILLIDEG };

static int ndigits(const char *s)
{
    int n = 0;
    while (isdigit((unsigned char)s[n]))
        n++;
    return n;
}

/* Value of n digits; the caller has checked they are digits. */
static long num(const char *s, int n)
{
    long v = 0;
    for (int i = 0; i < n; i++)
        v = v * 10 + (s[i] - '0');
    return v;
}

static int lbl(const char *label, const char *want)
{
    return label[0] == want[0] && label[1] == want[1];
}

/* [NS]ddddd[EW]dddddd, an optional space before the longitude. DEG_MIN is
 * degrees then minutes and tenths (N43312 = 43 31.2'), MILLIDEG is
 * thousandths of a degree (N43312 = 43.312). */
static int parse_coord(const char *s, enum coord_units u,
                       double *lat, double *lon)
{
    if (*s != 'N' && *s != 'S')
        return 0;
    const char *la = s + 1;
    if (ndigits(la) != 5)
        return 0;
    const char *e = la + 5;
    if (*e == ' ')
        e++;
    if (*e != 'E' && *e != 'W')
        return 0;
    const char *lo = e + 1;
    if (ndigits(lo) != 6)
        return 0;

    long lav = num(la, 5), lov = num(lo, 6);
    double a, b;
    if (u == DEG_MIN) {
        if (lav % 1000 >= 600 || lov % 1000 >= 600)
            return 0;
        a = lav / 1000 + (lav % 1000) / 600.0;
        b = lov / 1000 + (lov % 1000) / 600.0;
    } else {
        a = lav / 1000.0;
        b = lov / 1000.0;
    }
    if (a > 90.0 || b > 180.0)
        return 0;

    *lat = (*s == 'S') ? -a : a;
    *lon = (*e == 'W') ? -b : b;
    return 1;
}

/* H1 text may start with a "- #M1" or "#M1B" header before the type. */
static const char *h1_body(const char *t)
{
    while (*t == ' ' || *t == '-')
        t++;
    if (t[0] == '#' && isalnum((unsigned char)t[1]) &&
        isalnum((unsigned char)t[2])) {
        t += 3;
        if (t[0] == 'B' && strncmp(t + 1, "POS", 3) == 0)
            t++;
    }
    return t;
}

/* 44: [00]TYPE0n,coords,... for POS, ETA, OFF, ON and IN events. */
static int label44(const char *t, double *lat, double *lon)
{
    static const char *const types[] = { "POS", "ETA", "OFF", "ON", "IN" };
    if (t[0] == '0' && t[1] == '0')
        t += 2;
    for (size_t i = 0; i < sizeof(types) / sizeof(types[0]); i++) {
        size_t n = strlen(types[i]);
        if (strncmp(t, types[i], n) == 0 && t[n] == '0' &&
            t[n + 1] >= '1' && t[n + 1] <= '3' && t[n + 2] == ',')
            return parse_coord(t + n + 3, DEG_MIN, lat, lon);
    }
    return 0;
}

/* 15: FST01 + departure + arrival ICAO, then [NS]dddddd[EW]ddddddd in
 * ten-thousandths of a degree. */
static int label15(const char *t, double *lat, double *lon)
{
    if (strncmp(t, "FST01", 5) != 0 || strlen(t) < 13)
        return 0;
    const char *s = t + 13;
    if ((*s != 'N' && *s != 'S') || ndigits(s + 1) != 6)
        return 0;
    const char *e = s + 7;
    if ((*e != 'E' && *e != 'W') || ndigits(e + 1) < 7)
        return 0;
    double a = num(s + 1, 6) / 10000.0;
    double b = num(e + 1, 7) / 10000.0;
    if (a > 90.0 || b > 180.0)
        return 0;
    *lat = (*s == 'S') ? -a : a;
    *lon = (*e == 'W') ? -b : b;
    return 1;
}

/* LAT N 33.917/LON W 77.988 */
static int tagged(const char *t, double *lat, double *lon)
{
    const char *p = strstr(t, "LAT ");
    if (!p)
        return 0;
    p += 4;
    char ns = *p++;
    if (ns != 'N' && ns != 'S')
        return 0;
    while (*p == ' ')
        p++;
    char *end;
    double a = strtod(p, &end);
    if (end == p || strncmp(end, "/LON ", 5) != 0)
        return 0;
    p = end + 5;
    char ew = *p++;
    if (ew != 'E' && ew != 'W')
        return 0;
    while (*p == ' ')
        p++;
    double b = strtod(p, &end);
    if (end == p || a < 0 || a > 90.0 || b < 0 || b > 180.0)
        return 0;
    *lat = (ns == 'S') ? -a : a;
    *lon = (ew == 'W') ? -b : b;
    return 1;
}

int acars_text_position(const char *label, const char *text,
                        double *lat, double *lon)
{
    if (!label || !label[0] || !label[1] || !text || !text[0])
        return 0;

    if (lbl(label, "H1")) {
        const char *b = h1_body(text);
        if (strncmp(b, "POS", 3) == 0 && parse_coord(b + 3, DEG_MIN, lat, lon))
            return 1;
    } else if (lbl(label, "20")) {
        if (strncmp(text, "POS", 3) == 0 &&
            parse_coord(text + 3, MILLIDEG, lat, lon))
            return 1;
    } else if (lbl(label, "44")) {
        if (label44(text, lat, lon))
            return 1;
    } else if (lbl(label, "15")) {
        if (label15(text, lat, lon))
            return 1;
    }
    /* Tagged decimal degrees, only on labels that carry position reports */
    if (lbl(label, "H1") || lbl(label, "20") || lbl(label, "44") ||
        lbl(label, "4J") || lbl(label, "15") || lbl(label, "SA"))
        return tagged(text, lat, lon);
    return 0;
}
