# The ucode language

ucode is a small scripting language for Linux systems. It features an
ECMAScript-like syntax, native JSON datatypes, a built-in template engine and
an embeddable C core, and it ships preinstalled on OpenWrt, where it powers
the nftables firewall and the LuCI web interface.

For a comprehensive treatment of the language, the standard library and the C
embedding API, see the [ucode manual](https://ucode-lang.org/manual/).

## Tutorials

- [Usage](https://ucode-lang.org/ucode/tutorial-01-usage.html) — the `ucode`
  command line options and how scripts receive arguments and data.
- [Arrays](https://ucode-lang.org/ucode/tutorial-02-arrays.html) — recipes
  for set operations, chunking, flattening and deep copying, and a common
  pitfall when mapping builtins.
- [Objects](https://ucode-lang.org/ucode/tutorial-03-objects.html) — recipes
  for merging, filtering and comparing objects, and using them as caches and
  lookup tables.
- [Metamethods](https://ucode-lang.org/ucode/tutorial-04-metamethods.html) —
  patterns for making values callable, synthesizing properties and routing
  writes to backing stores.

## Module reference

- [core](https://ucode-lang.org/ucode/module-core.html) — the builtin
  functions available to every script.
- [crypto](https://ucode-lang.org/ucode/module-crypto.html) — hashes, HMAC,
  ciphers, signatures, keys, X.509 certificates and TLS.
- [debug](https://ucode-lang.org/ucode/module-debug.html) — breakpoints,
  backtraces, memory dumps and the line-based debug protocol.
- [digest](https://ucode-lang.org/ucode/module-digest.html) — MD2/4/5,
  SHA1/256/384/512 and FNV-1a digests.
- [ffi](https://ucode-lang.org/ucode/module-ffi.html) — foreign function
  interface to C libraries.
- [fs](https://ucode-lang.org/ucode/module-fs.html) — file and directory
  operations, `popen()` and friends.
- [io](https://ucode-lang.org/ucode/module-io.html) — POSIX file descriptor
  I/O.
- [log](https://ucode-lang.org/ucode/module-log.html) — syslog and OpenWrt
  ulog output.
- [math](https://ucode-lang.org/ucode/module-math.html) — mathematical
  functions and pseudo-random numbers.
- [netaddr](https://ucode-lang.org/ucode/module-netaddr.html) — IPv4, IPv6 and
  MAC address validation and range operations.
- [nl80211](https://ucode-lang.org/ucode/module-nl80211.html) — wireless
  extension over the nl80211 netlink interface.
- [resolv](https://ucode-lang.org/ucode/module-resolv.html) — DNS name
  resolution.
- [rtnl](https://ucode-lang.org/ucode/module-rtnl.html) — interfaces,
  addresses and routes over rtnetlink.
- [serial](https://ucode-lang.org/ucode/module-serial.html) — serial port
  attributes and I/O.
- [socket](https://ucode-lang.org/ucode/module-socket.html) — BSD sockets.
- [struct](https://ucode-lang.org/ucode/module-struct.html) — packing and
  unpacking binary data.
- [ubus](https://ucode-lang.org/ucode/module-ubus.html) — ubus IPC: object
  calls, events and subscriptions.
- [uci](https://ucode-lang.org/ucode/module-uci.html) — OpenWrt configuration
  (UCI) access.
- [uloop](https://ucode-lang.org/ucode/module-uloop.html) — the event loop:
  timers, signals, processes and tasks.
- [zlib](https://ucode-lang.org/ucode/module-zlib.html) — gzip and deflate
  compression and decompression.
