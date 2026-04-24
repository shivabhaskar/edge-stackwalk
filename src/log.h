#ifndef LOG_H
#define LOG_H

/*
 * log.h — lightweight debug/verbose logging.
 *
 * Define g_verbose (in breakpad_stackwalker.cpp) and set it to true when
 * the -v / --verbose flag is passed.  All other translation units declare
 * it via this header.
 *
 * DLOG(fmt, ...) writes to stderr, prefixed with "[DBG] ", only when
 * g_verbose is true.  Zero overhead when disabled.
 */

#include <stdio.h>

extern bool g_verbose;

#define DLOG(...) \
    do { if (g_verbose) fprintf(stderr, "[DBG] " __VA_ARGS__); } while (0)

#endif /* LOG_H */
