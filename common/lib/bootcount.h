#ifndef LIB__BOOTCOUNT_H
#define LIB__BOOTCOUNT_H

#include <stdbool.h>
#include <stddef.h>

// The counters of a file named <stem>+<left>[-<done>]<extension>, as the
// UAPI.1 Boot Loader Specification's "Boot counting" has them.
struct bootcount {
    unsigned int left;
    unsigned int done;
    size_t left_width;
    // 0 where the name has no tries done.
    size_t done_width;
};

// plain is the name without its counters.
bool bootcount_name_parse(const char *name, const char *plain, struct bootcount *count);
bool bootcount_name_next(char *buf, size_t buf_size, const char *plain,
                         const struct bootcount *count);

#if defined(UEFI)

// Both take the URI of the file an entry boots. bootcount_use() counts a
// boot attempt and returns the URI to open in its place.
char *bootcount_use(char *uri);
bool bootcount_is_bad(char *uri);

#else

static inline char *bootcount_use(char *uri) {
    return uri;
}

static inline bool bootcount_is_bad(char *uri) {
    (void)uri;
    return false;
}

#endif

#endif
