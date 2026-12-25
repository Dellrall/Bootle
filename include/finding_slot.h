/**
 * @file finding_slot.h
 * @brief Picks where a new finding goes in an engine's fixed table, so harmless findings cannot crowd out a severe one.
 */
#ifndef BOOTLE_FINDING_SLOT_H
#define BOOTLE_FINDING_SLOT_H

#include "bootle.h"

#include <stddef.h>
#include <string.h>

/* Counts the finding in *count, even past a full table. Returns its index: the next free slot, else the least severe
 * stored finding when the new one is worse, else -1 (counted, not stored). */
static inline int finding_slot(int *count, int cap, const void *severity0, size_t stride, bootle_severity_t severity) {
    if ((*count)++ < cap) return *count - 1;
    int slot = -1;
    bootle_severity_t least = severity;
    for (int i = 0; i < cap; i++) {
        bootle_severity_t s;
        memcpy(&s, (const char *)severity0 + (size_t)i * stride, sizeof(s));
        if (s < least || (slot >= 0 && s == least)) {
            least = s;
            slot = i;
        }
    }
    return slot;
}

/* result: a scan result with threats_detected and a findings[] array whose rows have a severity. */
#define FINDING_SLOT(result, sev)                                                                              \
    finding_slot(&(result)->threats_detected, (int)(sizeof((result)->findings) / sizeof((result)->findings[0])), \
                 &(result)->findings[0].severity, sizeof((result)->findings[0]), (sev))

#endif /* BOOTLE_FINDING_SLOT_H */
