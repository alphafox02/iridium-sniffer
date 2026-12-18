/*
 * acars_text_position() against known reports, and against messages whose
 * coordinates are not the aircraft's position.
 *   make acars_position_test && ./acars_position_test
 * With -: read "LABEL<TAB>TEXT" lines from stdin and print what is found.
 *
 * Copyright (c) 2026 CEMAXECUTER LLC
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#include <math.h>
#include <stdio.h>
#include <string.h>

#include "../acars_position.h"

struct tcase {
    const char *label, *text;
    int found;
    double lat, lon;
};

static const struct tcase cases[] = {
    /* H1 POS: degrees, minutes and tenths */
    { "H1", "POSN43312W123174,EASON,215754,370,EBINY,220601,ELENN,M48,02216,185/TS215754,0921227A40",
      1, 43.52, -123.29 },
    { "H1", "POSN45209W122550,PEGTY,220309,134,MINNE,220424,HISKU,M6,060013,269,366,355K,292K,730A5B",
      1, 45.3483, -122.9167 },
    { "H1", "POSN33225W079428,SCOOB,232933,340,ENEME,235712,FETAL,M42,003051,15857F6",
      1, 33.375, -79.7133 },
    { "H1", "#M1BPOSN37533W096476,ROKNE,185212,330,DOSOA,190059,BUM,M50,272100,1571541",
      1, 37.8883, -96.7933 },
    { "H1", "- #M1BPOSN37533W096476,ROKNE,185212,330,DOSOA,190059,BUM,M50,272100,1571541",
      1, 37.8883, -96.7933 },
    { "H1", "POSN51194E004527,EH556,104241,174,CIV,105208,MEDIL,M20,290016,191",
      1, 51.3233, 4.8783 },
    { "H1", "POS Bogus message", 0, 0, 0 },
    /* H1 flight plans, position requests and routes: no position */
    { "H1", "- #M1FPN/RN10001/RI:DA:KGRR:AA:KUES:F:MINNY,N43092W086556..LYSTR,N43091W087017..SUDDS,N43086W087219:CA:140:DT:1200B1DF",
      0, 0, 0 },
    { "H1", "FPN/FNSWA3553/RP:DA:KSJC:AA:KDEN:D:LOUPE1.SYRAH:F:SYRAH,N37595W121062.Q128.TABLL..HVE,N38250W110420..BUMMP",
      0, 0, 0 },
    { "H1", "- #MDREQPOS037B", 0, 0, 0 },
    { "H1", "- #MDPOS/RFJRDAN.FRRAM.DIZNY.JAZZI.TYCAL.COACH.OHLAA.BRATZ", 0, 0, 0 },
    /* 20 POS: thousandths of a degree */
    { "20", "POSN38160W077075,,211733,360,OTT,212041,,N42,19689,40,544",
      1, 38.16, -77.075 },
    /* 44 event reports: degrees and minutes */
    { "44", "POS02,N38171W077507,319,KJFK,KUZA,0926,0245,0327,004.6",
      1, 38.285, -77.845 },
    { "44", "00POS03,N44100E021513,204,8D4 ,*,1211,1822,1839,*****",
      1, 44.1667, 21.855 },
    { "44", "POS02 Bogus message", 0, 0, 0 },
    /* 15 FST01: decimal degrees */
    { "15", "FST01EGLLKIADN387674W0773669350 4427M12C310 17001750",
      1, 38.7674, -77.3669 },
    { "15", "FST01EGLLKJFKN951560W0002939129  22  15541535", 0, 0, 0 },
    /* Tagged decimal degrees */
    { "H1", "REPORT LAT N 33.917/LON W 77.988 FL350", 1, 33.917, -77.988 },
    /* Coordinates on labels without a position report format */
    { "4J", "N33521W084123 WX", 0, 0, 0 },
    { "A9", "/ATSWSXA.TI2/KMCO DEP ATIS V 1953Z N28250W081190", 0, 0, 0 },
    { "5Z", "LAT N 33.917/LON W 77.988", 0, 0, 0 },
};

int main(int argc, char **argv)
{
    char line[4096];
    double lat, lon;

    if (argc > 1 && strcmp(argv[1], "-") == 0) {
        while (fgets(line, sizeof(line), stdin)) {
            line[strcspn(line, "\r\n")] = '\0';
            char *tab = strchr(line, '\t');
            if (!tab)
                continue;
            *tab = '\0';
            if (acars_text_position(line, tab + 1, &lat, &lon))
                printf("%s\t%.4f\t%.4f\t%s\n", line, lat, lon, tab + 1);
        }
        return 0;
    }

    int fail = 0, n = (int)(sizeof(cases) / sizeof(cases[0]));
    for (int i = 0; i < n; i++) {
        const struct tcase *c = &cases[i];
        lat = lon = 0;
        int got = acars_text_position(c->label, c->text, &lat, &lon);
        int ok = got == c->found &&
                 (!got || (fabs(lat - c->lat) < 0.001 && fabs(lon - c->lon) < 0.001));
        if (!ok) {
            fail++;
            printf("FAIL %s %.50s: got %d %.4f %.4f, want %d %.4f %.4f\n",
                   c->label, c->text, got, lat, lon, c->found, c->lat, c->lon);
        }
    }
    printf("%d/%d passed\n", n - fail, n);
    return fail != 0;
}
