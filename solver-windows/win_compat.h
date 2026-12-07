/* Windows build shim, ours (not from the repo): clock_gettime(CLOCK_MONOTONIC) over timespec_get. Force-included. */
#ifdef _WIN32
#include <time.h>
#ifndef CLOCK_MONOTONIC
#define CLOCK_MONOTONIC 1
static inline int clock_gettime(int, struct timespec *t) { return timespec_get(t, TIME_UTC) ? 0 : -1; }
#endif
#endif
