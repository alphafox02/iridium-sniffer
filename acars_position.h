/*
 * Aircraft-reported positions in ACARS message text
 *
 * Copyright (c) 2026 CEMAXECUTER LLC
 * SPDX-License-Identifier: GPL-3.0-or-later
 */

#ifndef __ACARS_POSITION_H__
#define __ACARS_POSITION_H__

/*
 * Position from an ACARS position report, by label and message type:
 *   H1  POS     latitude/longitude in degrees and minutes (N43312 = 43 31.2')
 *   20  POS     latitude/longitude in thousandths of a degree
 *   44  POS/ETA/OFF/ON/IN 01-03 event reports, degrees and minutes
 *   15  FST01   decimal degrees
 *   H1/20/44/4J/15/SA  LAT N dd.ddd/LON W ddd.ddd tagged decimal degrees
 *
 * Anything else (flight plans, route and wind requests, free text) has no
 * position: coordinates there are waypoints, not where the aircraft is.
 * Returns 1 and sets lat/lon (degrees, south/west negative), else 0.
 */
int acars_text_position(const char *label, const char *text,
                        double *lat, double *lon);

#endif
