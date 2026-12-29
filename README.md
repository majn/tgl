# Telegram library

C library implementing the Telegram MTProto protocol and client API.

This is a revived fork of [vysheng's tgl](https://github.com/vysheng/tgl),
based on the [majn/tgl](https://github.com/majn/tgl) variant and the
layer-224 port from [whoreson/tgl](https://github.com/whoreson/tgl), now
updated for current Telegram servers.

## Why this fork exists

The original tgl code targets the 2016 Telegram API and protocol: its
original API layer (38), old RSA handshake, MTProto 1 message envelope,
obsolete `req_pq`/`p_q_inner_data` handshake and old 2FA password hash are
rejected by current Telegram servers.

This fork keeps the C library/object model and the existing net/timer
callback contract, but updates the wire protocol and API schema so the
library can authenticate and talk to Telegram again:

- Modern auth-key handshake (`req_pq_multi`, `p_q_inner_data_dc` /
  `p_q_inner_data_temp_dc`, current RSA_PAD) and the current Telegram RSA
  key.
- MTProto 2.0 auth-key message envelope with direction-dependent SHA-256
  key derivation and random padding.
- Telegram SRP-2048 password check (`passwordKdfAlgo...ModPow`,
  `auth.checkPassword` with `InputCheckPasswordSRP`), plus password
  settings via `account.updatePasswordSettings`.
- Current API schema (`scheme.tl` is layer 239, `invokeWithLayer(239)`).
- MTProto transports: abridged, intermediate, padded intermediate, full,
  and obfuscated variants of abridged/intermediate/padded intermediate.
- OpenSSL 3 compatibility, gcrypt alternative, native Apple
  CommonCrypto/CoreCrypto backend on macOS (system only, no third-party crypto
  dependencies; uses Apple's private CoreCrypto library), and a Windows MSVC
  backend using CNG (BCrypt) plus libtommath for integer arithmetic.
- Hand-written query, media, update and download paths re-audited for
  layer 239 field layouts and file references.

## Current state

`scheme.tl` is **Layer 239**. `encrypted_scheme.tl` / secret chats are
still the legacy layer-17 implementation and are not functional: secret
chat key-exchange entry points are stubs and encrypted media/actions are
not implemented.

### Working and live-verified

Verified against current Telegram servers:

- Auth-key handshake, all transports, `help.getConfig`
- Phone login (`auth.sendCode` / `auth.signIn`), 2FA SRP password check
- Session resume (auth key + self/updates state restored by the
  application)
- Dialog list, history and history ranges
- Sending text messages, editing/receiving updates, deleting messages,
  marking user/chat/channel history read
- Searching messages locally and globally, forwarding, `messages.getMessages`
- Uploading documents via `messages.sendMedia` and downloading them via
  `upload.getFile` with `inputDocumentFileLocation` and `file_reference`
- Basic contacts, profile updates, channels and groups (join/leave,
  read/title/about/photo, members, invites)
- Basic update processing: new/edit/delete messages, read-history and
  channel-read updates, typing, user status, short updates

### Implemented but not exhaustively live-tested

- Password change via `account.updatePasswordSettings`
- Contact token export/import (`exportedContactToken`)
- Some channel administration/rights calls
- Photo/document thumbnail download paths
- Terms-of-service fetch via `help.getTermsOfServiceUpdate`

### Not implemented / known gaps

- **Secret chats** — legacy layer 17, exchange/media/action stubs; not
  usable against current Telegram.
- **Forum topics in supergroups** — no topic list/create/edit APIs,
  topic-aware dialog/difference parsing, or posting into a topic
  (`InputReplyToMessage.top_msg_id`).
- **Reactions** — message reactions are not parsed/stored, no
  `messages.sendReaction` wrapper, `updateMessageReactions` is ignored.
- Rich media and features outside the core chat path: polls, games,
  payments/stars/premium, stories, invoices, live streams, and many
  newer layer-239 methods.
- Message entities beyond the basic set degrade to `unknown`.
- Partial update coverage (reactions, many service/bot/premium updates).
- The optional libevent adapter (`tgl-net.c`) has not been updated to the
  new transport/packet-send path; current live testing uses the custom
  net/timer callbacks.
- Windows uses the CMake build with either the OpenSSL or CNG backend; it is
  not covered by CI yet.

## Current versions

- `scheme.tl`: Layer 239
- `encrypted_scheme.tl`: legacy Layer 17 (not functional)

### API, Protocol documentation

Telegram API documentation: https://core.telegram.org/api

MTProto documentation: https://core.telegram.org/mtproto

### Installation

Clone this GitHub repository with `--recursive` parameter to clone submodules.

     git clone --recursive https://github.com/SpectrumIM/tgl.git && cd tgl

The build uses CMake 3.20 or newer. `TGL_CRYPTO` selects the crypto backend
(`AUTO`, `OPENSSL`, `CNG`, `GCRYPT`, `COMMONCRYPTO`); `AUTO` picks
CommonCrypto on macOS, OpenSSL or gcrypt on other systems, and CNG when
libtommath is found on MSVC or OpenSSL otherwise.

#### macOS

No third-party crypto libraries are needed: the default backend uses the
system CommonCrypto and private CoreCrypto libraries plus system zlib.

     cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo
     cmake --build build --parallel
     ctest --test-dir build --output-on-failure

#### Linux and BSDs

Install OpenSSL (OpenSSL 3 is supported), zlib and CMake.

     cmake -S . -B build -DCMAKE_BUILD_TYPE=RelWithDebInfo -DTGL_CRYPTO=OPENSSL
     cmake --build build --parallel
     ctest --test-dir build --output-on-failure

You can avoid the OpenSSL dependency by installing gcrypt
(`libgcrypt20-dev` on Debian/Ubuntu) and configuring with
`-DTGL_CRYPTO=GCRYPT`.

#### Windows (MSVC)

Run CMake from an x64 or x86 Native Tools Command Prompt and pass the
dependency prefix explicitly with `CMAKE_PREFIX_PATH`, `ZLIB_ROOT`, or
`TOMMATH_DIR`. Ninja is recommended for parallel builds.

Using the native CNG (BCrypt) backend with libtommath for big integer
arithmetic:

     cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo ^
           -DTGL_CRYPTO=CNG ^
           -DCMAKE_PREFIX_PATH=C:/path/to/deps ^
           -DTOMMATH_DIR=C:/path/to/tommath
     cmake --build build
     ctest --test-dir build --output-on-failure

`TOMMATH_DIR` may contain `tommath.h` in `include\` and `tommath.lib` in
`lib\`, or libtommath can be found through `CMAKE_PREFIX_PATH` or vcpkg.

Using the OpenSSL backend instead:

     cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=RelWithDebInfo ^
           -DTGL_CRYPTO=OPENSSL -DCMAKE_PREFIX_PATH=C:/path/to/openssl
     cmake --build build
     ctest --test-dir build --output-on-failure
