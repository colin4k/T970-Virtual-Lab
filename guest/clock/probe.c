// Isolated guest measurements after rtclock_early_init returns.
#include <stdint.h>
typedef int boolean_t;
uint32_t kern_feature_overrides; // Default in the pinned DEVELOPMENT build.
#include "feature.inc"

extern void absolutetime_to_nanoseconds(uint64_t, uint64_t *);
extern void nanoseconds_to_absolutetime(uint64_t, uint64_t *);
struct conversion {
    uint64_t input, ns, ticks, roundtrip;
};
struct conversion lab_samples[8];

void lab_measure(void) {
    static const uint64_t values[] = {
        0, 1, 12, 19200000, 62500000, 999999999, 1000000000, 3000000007ULL
    };
    for (unsigned i = 0; i < 8; ++i) {
        struct conversion *s = &lab_samples[i];
        s->input = values[i];
        absolutetime_to_nanoseconds(s->input, &s->ns);
        nanoseconds_to_absolutetime(s->input, &s->ticks);
        nanoseconds_to_absolutetime(s->ns, &s->roundtrip);
    }
}
