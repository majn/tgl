AC_PREREQ([2.73])
AC_INIT([tgl], [2.0])
AC_CONFIG_SRCDIR([tgl.c])
AC_CONFIG_HEADERS([config.h])

AC_DEFUN([TGL_CHECK_OPENSSL], [
  OPENSSL_INCLUDES= OPENSSL_LIBS= OPENSSL_LDFLAGS=
  AC_ARG_VAR([PKG_CONFIG], [path to pkg-config])
  tgl_pkg_config_user=no
  AS_IF([test "${PKG_CONFIG+set}" = set && test -n "$PKG_CONFIG"],
    [tgl_pkg_config_user=yes])
  AC_ARG_WITH([openssl],
    [AS_HELP_STRING([--with-openssl=DIR], [root of the OpenSSL installation])],
    [AS_CASE([$withval],
       [no|n], [AC_MSG_ERROR([use --disable-openssl to build without OpenSSL])],
       [""|yes|y|ye], [AC_MSG_ERROR([Invalid --with-openssl value; use --with-openssl=DIR])],
       [AS_IF([test ! -f "$withval/include/openssl/ssl.h"],
          [AC_MSG_ERROR([OpenSSL headers not found in $withval/include])])
        OPENSSL_INCLUDES="-I$withval/include"
        OPENSSL_LDFLAGS="-L$withval/lib"
        AS_IF([test -d "$withval/lib64"],
          [OPENSSL_LDFLAGS="-L$withval/lib64 $OPENSSL_LDFLAGS"])
        OPENSSL_LIBS="-lssl -lcrypto"])],
    [AS_IF([test -z "$PKG_CONFIG"],
       [AC_PATH_TOOL([PKG_CONFIG], [pkg-config])])
     AS_IF([test -n "$PKG_CONFIG" &&
            { test "$cross_compiling" != yes ||
              test -n "$PKG_CONFIG_SYSROOT_DIR" ||
              test -n "$PKG_CONFIG_LIBDIR" ||
              test "$tgl_pkg_config_user" = yes; } &&
            $PKG_CONFIG --exists openssl >/dev/null 2>&1],
       [OPENSSL_INCLUDES=`$PKG_CONFIG openssl --cflags-only-I`
        OPENSSL_LDFLAGS=`$PKG_CONFIG openssl --libs-only-L`
        OPENSSL_LIBS=`$PKG_CONFIG openssl --libs-only-l`])])

  save_CPPFLAGS=$CPPFLAGS
  save_LDFLAGS=$LDFLAGS
  save_LIBS=$LIBS
  CPPFLAGS="$OPENSSL_INCLUDES $CPPFLAGS"
  LDFLAGS="$OPENSSL_LDFLAGS $LDFLAGS"
  LIBS="$OPENSSL_LIBS $LIBS"
  AC_MSG_CHECKING([for OpenSSL])
  AC_LINK_IFELSE([AC_LANG_PROGRAM([#include <openssl/ssl.h>], [SSL_new(NULL)])],
    [AC_MSG_RESULT([yes])
     $1],
    [AC_MSG_RESULT([no])
     $2])
  CPPFLAGS=$save_CPPFLAGS
  LDFLAGS=$save_LDFLAGS
  LIBS=$save_LIBS

  AC_SUBST([OPENSSL_INCLUDES])
  AC_SUBST([OPENSSL_LIBS])
  AC_SUBST([OPENSSL_LDFLAGS])
])

AC_PROG_CC
AC_PROG_AR
AS_IF([test "x$AR" = "x:" || test -z "$AR"],
  [AC_MSG_ERROR([No ar found])])

AC_SEARCH_LIBS([clock_gettime], [rt])

EXTRA_OBJECTS=""
EXTF_OBJECTS=""

AC_ARG_ENABLE([openssl],
  [AS_HELP_STRING([--disable-openssl],
    [disable OpenSSL (use CommonCrypto on macOS, libgcrypt elsewhere)])],
  [enable_openssl=$enableval],
  [enable_openssl=yes])

tgl_have_commoncrypto=no
AC_CHECK_HEADER([CommonCrypto/CommonCrypto.h],
  [AC_MSG_CHECKING([whether CommonCrypto links])
   AC_LINK_IFELSE(
     [AC_LANG_PROGRAM([#include <CommonCrypto/CommonDigest.h>],
        [unsigned char *md = (unsigned char *) 0; (void) md; CC_SHA256((const void *) "", 0, md);])],
     [tgl_have_commoncrypto=yes], [tgl_have_commoncrypto=no])
   AC_MSG_RESULT([$tgl_have_commoncrypto])],
  [], [#include <stddef.h>])

AS_IF([test "x$enable_openssl" = "xno"],
  [AS_IF([test "x$tgl_have_commoncrypto" = "xyes"],
     [AC_DEFINE([TGL_USE_COMMONCRYPTO], [1],
        [use Apple CommonCrypto crypto backend])],
     [AC_DEFINE([TGL_AVOID_OPENSSL], [1],
        [avoid OpenSSL entirely, use libgcrypt instead (this can't read *.pub files, though.)])
      AC_CHECK_LIB([gcrypt], [gcry_mpi_snatch], [],
        [AC_MSG_ERROR([Need libgcrypt >= 1.60])])])],
  [AS_IF([test "x$tgl_have_commoncrypto" = "xyes" && test "${with_openssl+set}" != set],
     [AC_DEFINE([TGL_USE_COMMONCRYPTO], [1],
        [use Apple CommonCrypto crypto backend])],
     [TGL_CHECK_OPENSSL(, [AC_MSG_ERROR([No openssl found. With --disable-openssl, libtgl will use CommonCrypto on macOS or libgcrypt elsewhere.])])])])

AC_CHECK_HEADER([zlib.h], [], [AC_MSG_ERROR([No zlib found])],
  [#include <stddef.h>])
AC_CHECK_LIB([z], [inflateEnd], [], [AC_MSG_ERROR([No zlib found])])

AC_ARG_ENABLE([extf],
  [AS_HELP_STRING([--enable-extf],
    [enable extended queries system (disabled by default)])],
  [AS_IF([test "x$enableval" = "xyes"],
    [EXTF_OBJECTS="objs/auto/auto-fetch.o objs/auto/auto-store.o objs/auto/auto-autocomplete.o objs/auto/auto-print-ds.o"],
    [AC_DEFINE([DISABLE_EXTF], [1], [disable extf queries])])],
  [AC_DEFINE([DISABLE_EXTF], [1], [disable extf queries])])

AC_ARG_ENABLE([libevent],
  [AS_HELP_STRING([--enable-libevent],
    [include libevent-based net and timers])],
  [AS_IF([test "x$enableval" = "xyes"],
    [AC_CHECK_LIB([event], [event_base_new], [],
       [AC_MSG_ERROR([no libevent found])])
     AC_CHECK_HEADER([event2/event.h], [],
       [AC_MSG_ERROR([libevent 2 headers not found])],
       [#include <stddef.h>])
     EXTRA_OBJECTS="${EXTRA_OBJECTS} objs/tgl-net.o objs/tgl-timers.o"])],
  [])

AC_ARG_ENABLE([valgrind],
  [AS_HELP_STRING([--enable-valgrind],
    [add fixes for correct valgrind work])],
  [AS_IF([test "x$enableval" = "xyes"],
    [AC_CHECK_HEADER([valgrind/memcheck.h],
      [AC_DEFINE([VALGRIND_FIXES], [1], [fixed for correct valgrind work])],
      [], [#include <stddef.h>])])],
  [])

AC_CHECK_HEADERS([execinfo.h],
  [AC_SEARCH_LIBS([backtrace_symbols_fd], [execinfo])],
  [], [#include <stddef.h>])

AC_ARG_ENABLE([silent-rules],
  [AS_HELP_STRING([--enable-silent-rules],
    [less verbose build output (undo: "make V=1")])],
  [AS_IF([test "x$enableval" = "xno"], [V=1], [V=0])],
  [V=0])

AC_SUBST(EXTRA_LIBS)
AC_SUBST(EXTRA_OBJECTS)
AC_SUBST(EXTF_OBJECTS)
AC_SUBST(V)
AC_CONFIG_FILES([Makefile])
AC_OUTPUT
