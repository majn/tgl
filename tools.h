/*
    This file is part of tgl-library

    This library is free software; you can redistribute it and/or
    modify it under the terms of the GNU Lesser General Public
    License as published by the Free Software Foundation; either
    version 2.1 of the License, or (at your option) any later version.

    This library is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
    Lesser General Public License for more details.

    You should have received a copy of the GNU Lesser General Public
    License along with this library; if not, write to the Free Software
    Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301  USA

    Copyright Vitaly Valtman 2013-2015
*/

#ifndef __TOOLS_H__
#define __TOOLS_H__
#ifdef _WIN32
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _CRT_NONSTDC_NO_DEPRECATE
#define _CRT_NONSTDC_NO_DEPRECATE
#endif
#endif
#include <time.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdint.h>
#include <stdio.h>
#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <process.h>
#else
#include <unistd.h>
#include <fcntl.h>
#include <sys/types.h>
#include <netdb.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#endif
#include <assert.h>
#include <string.h>

#ifndef CLOCK_REALTIME
#define CLOCK_REALTIME 0
#define CLOCK_MONOTONIC 1
#endif

#if defined(_MSC_VER) || defined(__MINGW32__)
#define INT64_PRINTF_MODIFIER "I64"
#else
#define INT64_PRINTF_MODIFIER "ll"
#endif

#include "tgl.h"

#if defined(__GNUC__) || defined(__clang__)
#define TGL_TREE_ATTR __attribute__ ((warn_unused_result, unused))
#define TGL_UNUSED __attribute__ ((unused))
#else
#define TGL_TREE_ATTR
#define TGL_UNUSED
#endif
#define TGL_TREE_UNUSED TGL_UNUSED

#if defined(__BYTE_ORDER__) && __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
#define TGL_BIG_ENDIAN 1
#else
#define TGL_BIG_ENDIAN 0
#endif

static inline uint32_t tgl_bswap32 (uint32_t x) {
#ifdef _MSC_VER
  return _byteswap_ulong (x);
#else
  return __builtin_bswap32 (x);
#endif
}

static inline uint64_t tgl_bswap64 (uint64_t x) {
#ifdef _MSC_VER
  return _byteswap_uint64 (x);
#else
  return __builtin_bswap64 (x);
#endif
}

static inline uint64_t tgl_htobe64 (uint64_t x) {
  return TGL_BIG_ENDIAN ? x : tgl_bswap64 (x);
}

static inline uint64_t tgl_be64toh (uint64_t x) {
  return TGL_BIG_ENDIAN ? x : tgl_bswap64 (x);
}

static inline uint32_t tgl_htole32 (uint32_t x) {
  return TGL_BIG_ENDIAN ? tgl_bswap32 (x) : x;
}

static inline uint64_t tgl_htole64 (uint64_t x) {
  return TGL_BIG_ENDIAN ? tgl_bswap64 (x) : x;
}

static inline int tgl_getpid (void) {
#ifdef _WIN32
  return _getpid ();
#else
  return getpid ();
#endif
}

static inline long long tgl_ftell (FILE *f) {
#ifdef _WIN32
  return _ftelli64 (f);
#else
  return (long long) ftello (f);
#endif
}

extern char *tgl_optarg;
extern int tgl_optind;
extern int tgl_opterr;
extern int tgl_optopt;
int tgl_getopt (int argc, char *const argv[], const char *optstring);
#include "crypto/err.h"
#include "crypto/rand.h"

struct tgl_allocator {
  void *(*alloc)(size_t size);
  void *(*realloc)(void *ptr, size_t old_size, size_t size);
  void (*free)(void *ptr, int size);
  void (*check)(void);
  void (*exists)(void *ptr, int size);
};

#define talloc tgl_allocator->alloc
#define talloc0 tgl_alloc0
#define tfree tgl_allocator->free
#define tfree_str tgl_free_str
#define tfree_secure tgl_free_secure
#define trealloc tgl_allocator->realloc
#define tcheck tgl_allocator->check
#define texists tgl_allocator->exists
#define tstrdup tgl_strdup
#define tmemdup tgl_memdup
#define tstrndup tgl_strndup
#define tasprintf tgl_asprintf
#define tsnprintf tgl_snprintf


extern struct tgl_allocator *tgl_allocator;
double tglt_get_double_time (void);

int tgl_inflate (void *input, int ilen, void *output, int olen);
//void ensure (int r);
//void ensure_ptr (void *p);

static inline void out_of_memory (void) {
  fprintf (stderr, "Out of memory\n");
  exit (1);
}

static inline void ensure (int r) {
  if (!r) {
    fprintf (stderr, "Crypto error\n");
    TGLC_err_print_errors_fp (stderr);
    abort ();
  }
}

static inline void ensure_ptr (void *p) {
  if (p == NULL) {
    out_of_memory ();
  }
}

void *tgl_alloc_debug (size_t size);
void *tgl_alloc_release (size_t size);

void *tgl_realloc_debug (void *ptr, size_t old_size, size_t size);
void *tgl_realloc_release (void *ptr, size_t old_size, size_t size);

void *tgl_alloc0 (size_t size);
char *tgl_strdup (const char *s);
char *tgl_strndup (const char *s, size_t n);

void tgl_free_debug (void *ptr, int size);
void tgl_free_release (void *ptr, int size);
//void tgl_free_str (void *ptr);
//void tgl_free_secure (void *ptr, int size);

void tgl_check_debug (void);
void tgl_exists_debug (void *ptr, int size);
void tgl_check_release (void);
void tgl_exists_release (void *ptr, int size);

void *tgl_memdup (const void *s, size_t n);

int tgl_snprintf (char *buf, int len, const char *format, ...) TGL_PRINTF_ATTR (__printf__, 3, 4);
int tgl_asprintf (char **res, const char *format, ...) TGL_PRINTF_ATTR (__printf__, 2, 3);

void tglt_secure_random (void *s, int l);
void tgl_my_clock_gettime (int clock_id, struct timespec *T);

static inline void tgl_free_str (void *ptr) {
  if (!ptr) { return; }
  tfree (ptr, strlen ((const char *)ptr) + 1);
}

static inline void tgl_free_secure (void *ptr, int size) {
  memset (ptr, 0, size);
  tfree (ptr, size);
}

static inline void hexdump (void *ptr, void *end_ptr) {
  int total = 0;
  unsigned char *bptr = (unsigned char *)ptr;
  while (bptr < (unsigned char *)end_ptr) {
    fprintf (stderr, "%02x", (int)*bptr);
    bptr ++;
    total ++;
    if (total == 16) {
      fprintf (stderr, "\n");
      total = 0;
    }
  }
  if (total) { fprintf (stderr, "\n"); }
}

#endif
