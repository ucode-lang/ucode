/*
 * Copyright (C) 2026 The ucode authors
 *
 * Permission to use, copy, modify, and/or distribute this software for any
 * purpose with or without fee is hereby granted, provided that the above
 * copyright notice and this permission notice appear in all copies.
 *
 * THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
 * WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
 * MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
 * ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
 * WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
 * ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
 * OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
 */

/**
 * # Crypto Module
 *
 * The `crypto` module exposes cryptographic primitives and TLS facilities
 * backed by OpenSSL.  Its API deliberately follows the shape of the `crypto`
 * and `tls` modules of Node.js, with conveniences familiar from Python's
 * `hashlib`/`ssl` and PHP's `openssl_*` functions.
 *
 * The module is organised around resource objects:
 *
 *   - `Hash` and `Hmac` for streaming message digests and keyed digests
 *   - `Cipher` and `Decipher` for symmetric encryption, including AEAD modes
 *   - `Sign` and `Verify` for asymmetric signatures
 *   - `Key` for public/private keys, and `Certificate` for X.509 certificates
 *   - `DiffieHellman` for agreeing on a shared secret with another key
 *   - `TLSContext` and `TLSSocket` for TLS client and server connections
 *
 * One-shot helpers are provided for the common cases:
 *
 *   ```javascript
 *   import * as crypto from 'crypto';
 *
 *   let h = crypto.createHash('sha256');
 *   h.update('hello ');
 *   h.update('world');
 *   printf('%s\n', h.digest('hex'));
 *
 *   let random = crypto.random(32);
 *   let key = crypto.pbkdf2('correct horse', 'salt', 100000, 32, 'sha256');
 *   ```
 *
 * Data can be sealed for a public key, signed and verified without the
 * streaming objects too:
 *
 *   ```javascript
 *   import * as crypto from 'crypto';
 *
 *   let pair = crypto.generateKeyPair('rsa', { modulusLength: 2048 });
 *   let sealed = crypto.publicEncrypt(pair.publicKey, 'for the holder of the key');
 *
 *   printf('%s\n', crypto.privateDecrypt(pair.privateKey, sealed));
 *
 *   let signature = crypto.sign('sha256', 'a statement', pair.privateKey);
 *
 *   if (crypto.verify('sha256', 'a statement', pair.publicKey, signature))
 *     print('signed by the key\n');
 *   ```
 *
 * Two sides derive the same secret from their own private key and the public
 * key of the other side, which then serves as key material for `hkdf()` or
 * `pbkdf2()`:
 *
 *   ```javascript
 *   import * as crypto from 'crypto';
 *
 *   let alice = crypto.diffieHellman({ type: 'x25519' });
 *   let bob = crypto.diffieHellman({ type: 'x25519' });
 *
 *   let secret = alice.computeSecret(bob.publicKey());
 *
 *   print(secret == bob.computeSecret(alice.publicKey()), '\n');
 *   ```
 *
 * A TLS connection is made from a context, and the session it establishes can
 * be handed to a later connection of the same context to resume it:
 *
 *   ```javascript
 *   import * as crypto from 'crypto';
 *
 *   let ctx = crypto.createSecureContext({ ca: caPem });
 *   let first = ctx.connect({ host: 'example.com', port: 443 });
 *   let session = first.getSession();
 *
 *   first.close();
 *
 *   let later = ctx.connect({ host: 'example.com', port: 443, session: session });
 *
 *   print(later.resumed(), '\n');
 *   ```
 *
 * @module crypto
 */

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <unistd.h>
#include <fcntl.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <netdb.h>
#include <ctype.h>
#include <arpa/inet.h>

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/crypto.h>
#include <openssl/ec.h>
#include <openssl/err.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/objects.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <openssl/rsa.h>
#include <openssl/ssl.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

#include "ucode/module.h"

static uc_resource_type_t *hash_type;
static uc_resource_type_t *hmac_type;
static uc_resource_type_t *cipher_type;
static uc_resource_type_t *decipher_type;
static uc_resource_type_t *sign_type;
static uc_resource_type_t *verify_type;
static uc_resource_type_t *key_type;
static uc_resource_type_t *cert_type;
static uc_resource_type_t *dh_type;
static uc_resource_type_t *tlsctx_type;
static uc_resource_type_t *tlssock_type;

/* OpenSSL keeps the reasons for a failed operation in a queue belonging to
 * the thread.  A function which rejects an operation on its own leaves the
 * reasons of an earlier failed operation in it, which the next function to
 * report one would then present as its own reason, so rejecting anything
 * clears the queue. */
#define crypto_raise(vm, ...) do { \
	ERR_clear_error(); \
	uc_vm_raise_exception((vm), EXCEPTION_RUNTIME, __VA_ARGS__); \
	return NULL; \
} while (0)

#define crypto_type_raise(vm, ...) do { \
	ERR_clear_error(); \
	uc_vm_raise_exception((vm), EXCEPTION_TYPE, __VA_ARGS__); \
	return NULL; \
} while (0)

static void
uc_crypto_raise_openssl(uc_vm_t *vm, const char *what)
{
	unsigned long err = ERR_get_error();
	char buf[256];

	if (err) {
		ERR_error_string_n(err, buf, sizeof(buf));
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "%s: %s", what, buf);
	}
	else {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "%s failed", what);
	}

	ERR_clear_error();
}

static bool
uc_crypto_is_encoding(const char *enc, const char *name)
{
	return enc && !strcasecmp(enc, name);
}

static int
uc_crypto_hexval(char c)
{
	if (c >= '0' && c <= '9')
		return c - '0';

	if (c >= 'a' && c <= 'f')
		return c - 'a' + 10;

	if (c >= 'A' && c <= 'F')
		return c - 'A' + 10;

	return -1;
}

static unsigned char *
uc_crypto_hex_decode(const char *in, size_t inlen, size_t *outlen)
{
	unsigned char *out;
	size_t i;

	if (inlen % 2 != 0)
		return NULL;

	out = xalloc(inlen / 2 + 1);

	for (i = 0; i < inlen; i += 2) {
		int hi = uc_crypto_hexval(in[i]);
		int lo = uc_crypto_hexval(in[i + 1]);

		if (hi < 0 || lo < 0) {
			free(out);
			return NULL;
		}

		out[i / 2] = (unsigned char)((hi << 4) | lo);
	}

	*outlen = inlen / 2;

	return out;
}

static int
uc_crypto_b64val(char c)
{
	if (c >= 'A' && c <= 'Z')
		return c - 'A';

	if (c >= 'a' && c <= 'z')
		return c - 'a' + 26;

	if (c >= '0' && c <= '9')
		return c - '0' + 52;

	if (c == '+' || c == '-')
		return 62;

	if (c == '/' || c == '_')
		return 63;

	return -1;
}

static unsigned char *
uc_crypto_b64_decode(const char *in, size_t inlen, size_t *outlen)
{
	unsigned char *out = xalloc((inlen * 3) / 4 + 4);
	size_t i = 0, o = 0;
	int quad[4], qn = 0;

	while (i < inlen) {
		char c = in[i++];

		if (c == ' ' || c == '\t' || c == '\r' || c == '\n')
			continue;

		if (c == '=')
			break;

		int v = uc_crypto_b64val(c);

		if (v < 0) {
			free(out);
			return NULL;
		}

		quad[qn++] = v;

		if (qn == 4) {
			out[o++] = (unsigned char)((quad[0] << 2) | (quad[1] >> 4));
			out[o++] = (unsigned char)(((quad[1] & 0x0f) << 4) | (quad[2] >> 2));
			out[o++] = (unsigned char)(((quad[2] & 0x03) << 6) | quad[3]);
			qn = 0;
		}
	}

	if (qn == 2) {
		out[o++] = (unsigned char)((quad[0] << 2) | (quad[1] >> 4));
	}
	else if (qn == 3) {
		out[o++] = (unsigned char)((quad[0] << 2) | (quad[1] >> 4));
		out[o++] = (unsigned char)(((quad[1] & 0x0f) << 4) | (quad[2] >> 2));
	}
	else if (qn != 0) {
		free(out);
		return NULL;
	}

	*outlen = o;

	return out;
}

static uc_value_t *
uc_crypto_hex_encode(const unsigned char *buf, size_t len)
{
	static const char hex[] = "0123456789abcdef";
	char *out = xalloc(len * 2 + 1);
	size_t i;

	for (i = 0; i < len; i++) {
		out[i * 2] = hex[buf[i] >> 4];
		out[i * 2 + 1] = hex[buf[i] & 0x0f];
	}

	out[len * 2] = '\0';

	uc_value_t *rv = ucv_string_new_length(out, len * 2);

	free(out);

	return rv;
}

static uc_value_t *
uc_crypto_b64_encode(const unsigned char *buf, size_t len, bool url)
{
	size_t olen = 4 * ((len + 2) / 3);
	unsigned char *out = xalloc(olen + 1);
	int n = EVP_EncodeBlock(out, buf, (int)len);
	size_t i;

	out[n] = '\0';

	if (url) {
		for (i = 0; i < (size_t)n; i++) {
			if (out[i] == '+')
				out[i] = '-';
			else if (out[i] == '/')
				out[i] = '_';
		}

		while (n > 0 && out[n - 1] == '=')
			n--;
	}

	uc_value_t *rv = ucv_string_new_length((char *)out, (size_t)n);

	free(out);

	return rv;
}

static uc_value_t *
uc_crypto_encode(uc_vm_t *vm, const unsigned char *buf, size_t len,
                 uc_value_t *encval, const char *defenc)
{
	const char *enc = defenc;

	if (encval) {
		if (ucv_type(encval) != UC_STRING)
			crypto_type_raise(vm, "Encoding must be a string");

		enc = ucv_string_get(encval);
	}

	if (uc_crypto_is_encoding(enc, "binary") ||
	    uc_crypto_is_encoding(enc, "buffer") ||
	    uc_crypto_is_encoding(enc, "raw") ||
	    uc_crypto_is_encoding(enc, "latin1") ||
	    uc_crypto_is_encoding(enc, "utf8") ||
	    uc_crypto_is_encoding(enc, "utf-8"))
		return ucv_string_new_length((const char *)buf, len);

	if (uc_crypto_is_encoding(enc, "hex"))
		return uc_crypto_hex_encode(buf, len);

	if (uc_crypto_is_encoding(enc, "base64"))
		return uc_crypto_b64_encode(buf, len, false);

	if (uc_crypto_is_encoding(enc, "base64url"))
		return uc_crypto_b64_encode(buf, len, true);

	crypto_raise(vm, "Unsupported encoding '%s'", enc);
}

static bool
uc_crypto_decode(uc_vm_t *vm, uc_value_t *val, uc_value_t *encval,
                 const char *defenc, const unsigned char **buf,
                 size_t *len, unsigned char **tofree)
{
	const char *enc = defenc;
	unsigned char *tmp;

	*tofree = NULL;

	if (ucv_type(val) != UC_STRING) {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "Data must be a string");
		return false;
	}

	if (encval) {
		if (ucv_type(encval) != UC_STRING) {
			uc_vm_raise_exception(vm, EXCEPTION_TYPE, "Encoding must be a string");
			return false;
		}

		enc = ucv_string_get(encval);
	}

	if (uc_crypto_is_encoding(enc, "binary") ||
	    uc_crypto_is_encoding(enc, "buffer") ||
	    uc_crypto_is_encoding(enc, "raw") ||
	    uc_crypto_is_encoding(enc, "latin1") ||
	    uc_crypto_is_encoding(enc, "utf8") ||
	    uc_crypto_is_encoding(enc, "utf-8")) {
		const char *src = ucv_string_get(val);

		*len = ucv_string_length(val);
		tmp = xalloc(*len + 1);
		memcpy(tmp, src, *len);
		tmp[*len] = '\0';

		*buf = tmp;
		*tofree = tmp;

		return true;
	}

	if (uc_crypto_is_encoding(enc, "hex")) {
		tmp = uc_crypto_hex_decode(ucv_string_get(val), ucv_string_length(val), len);

		if (!tmp) {
			uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "Invalid hexadecimal data");
			return false;
		}

		*buf = tmp;
		*tofree = tmp;

		return true;
	}

	if (uc_crypto_is_encoding(enc, "base64") ||
	    uc_crypto_is_encoding(enc, "base64url")) {
		tmp = uc_crypto_b64_decode(ucv_string_get(val), ucv_string_length(val), len);

		if (!tmp) {
			uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "Invalid base64 data");
			return false;
		}

		*buf = tmp;
		*tofree = tmp;

		return true;
	}

	uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "Unsupported encoding '%s'", enc);

	return false;
}

/* OpenSSL caches the algorithms it fetched, the module only has to remember
 * which algorithm belongs to which name.  It has no teardown which knows when
 * a script stops using an algorithm, so the fetched algorithms are kept for
 * the lifetime of the process.  The number of names is bounded by the number
 * of algorithms the loaded providers implement. */
struct uc_crypto_md {
	struct uc_crypto_md *next;
	char *name;
	EVP_MD *md;
};

struct uc_crypto_cipher {
	struct uc_crypto_cipher *next;
	char *name;
	EVP_CIPHER *cipher;
};

static struct uc_crypto_md *uc_crypto_md_cache;
static struct uc_crypto_cipher *uc_crypto_cipher_cache;

/* Fetching asks the loaded providers, which makes it the lookup which decides
 * whether an algorithm can be used: the name tables of OpenSSL also know the
 * algorithms of providers which are not loaded. */
static EVP_MD *
uc_crypto_md_fetch(const char *name)
{
	struct uc_crypto_md *e;

	for (e = uc_crypto_md_cache; e; e = e->next)
		if (!strcasecmp(e->name, name))
			return e->md;

	EVP_MD *md = EVP_MD_fetch(NULL, name, NULL);

	if (!md) {
		/* a failed lookup is handled here, its reason is not meant for the
		 * script; leaving it in the queue would make it surface as the reason
		 * of some later failed operation */
		ERR_clear_error();

		return NULL;
	}

	e = xalloc(sizeof(*e));
	e->name = xstrdup(name);
	e->md = md;
	e->next = uc_crypto_md_cache;
	uc_crypto_md_cache = e;

	return md;
}

static EVP_CIPHER *
uc_crypto_cipher_fetch(const char *name)
{
	struct uc_crypto_cipher *e;

	for (e = uc_crypto_cipher_cache; e; e = e->next)
		if (!strcasecmp(e->name, name))
			return e->cipher;

	EVP_CIPHER *cipher = EVP_CIPHER_fetch(NULL, name, NULL);

	if (!cipher) {
		ERR_clear_error();

		return NULL;
	}

	e = xalloc(sizeof(*e));
	e->name = xstrdup(name);
	e->cipher = cipher;
	e->next = uc_crypto_cipher_cache;
	uc_crypto_cipher_cache = e;

	return cipher;
}

static const EVP_MD *
uc_crypto_digest(const char *name)
{
	const EVP_MD *md = EVP_get_digestbyname(name);
	const char *canonical;
	char buf[64];
	size_t i;

	if (!md && strlen(name) < sizeof(buf)) {
		for (i = 0; name[i]; i++)
			buf[i] = (char)((name[i] >= 'a' && name[i] <= 'z') ? name[i] - 32 : name[i]);

		buf[i] = '\0';

		md = EVP_get_digestbyname(buf);

		if (!md) {
			char collapsed[64];
			size_t j = 0;

			for (i = 0; buf[i]; i++)
				if (buf[i] != '-' && buf[i] != '_')
					collapsed[j++] = buf[i];

			collapsed[j] = '\0';

			/* Removing all separators would also collapse names like SHA3-256
			 * into SHA3256, which OpenSSL does not know.  Only try the collapsed
			 * form for the classic SHA-1/SHA-2 spellings. */
			if (!strcmp(collapsed, "SHA256") || !strcmp(collapsed, "SHA1") ||
			    !strcmp(collapsed, "SHA512") || !strcmp(collapsed, "SHA384") ||
			    !strcmp(collapsed, "SHA224"))
				md = EVP_get_digestbyname(collapsed);
		}
	}

	/* the name tables know aliases the providers do not, the providers know
	 * algorithms the tables of older OpenSSL versions do not */
	canonical = md ? EVP_MD_get0_name(md) : NULL;

	return uc_crypto_md_fetch(canonical ? canonical : name);
}

static const EVP_CIPHER *
uc_crypto_cipher(const char *name)
{
	const EVP_CIPHER *cipher = EVP_get_cipherbyname(name);
	const char *canonical;
	char buf[64];
	size_t i;

	if (!cipher && strlen(name) < sizeof(buf)) {
		for (i = 0; name[i]; i++)
			buf[i] = (char)((name[i] >= 'a' && name[i] <= 'z') ? name[i] - 32 : name[i]);

		buf[i] = '\0';

		cipher = EVP_get_cipherbyname(buf);
	}

	canonical = cipher ? EVP_CIPHER_get0_name(cipher) : NULL;

	return uc_crypto_cipher_fetch(canonical ? canonical : name);
}

static const char *
uc_crypto_key_type_name(const char *type)
{
	if (!strcasecmp(type, "rsa"))
		return "RSA";

	if (!strcasecmp(type, "ec") || !strcasecmp(type, "ecdsa"))
		return "EC";

	if (!strcasecmp(type, "ed25519"))
		return "ED25519";

	if (!strcasecmp(type, "ed448"))
		return "ED448";

	if (!strcasecmp(type, "x25519"))
		return "X25519";

	if (!strcasecmp(type, "x448"))
		return "X448";

	if (!strcasecmp(type, "dsa"))
		return "DSA";

	if (!strcasecmp(type, "dh"))
		return "DH";

	return NULL;
}

static bool
uc_crypto_is_aead(const EVP_CIPHER *cipher)
{
	return (EVP_CIPHER_get_flags(cipher) & EVP_CIPH_FLAG_AEAD_CIPHER) != 0;
}

static bool
uc_crypto_get_bool(uc_value_t *obj, const char *name, bool def)
{
	uc_value_t *v = ucv_object_get(obj, name, NULL);

	return (ucv_type(v) == UC_BOOLEAN) ? ucv_boolean_get(v) : def;
}

static uc_value_t *
uc_crypto_get_string(uc_value_t *obj, const char *name)
{
	uc_value_t *v = ucv_object_get(obj, name, NULL);

	return (ucv_type(v) == UC_STRING) ? v : NULL;
}

/* === SECTION MARKER === */

/* -------------------------------------------------------------------------
 * Streaming hash (Node.js crypto.createHash / Python hashlib)
 * ---------------------------------------------------------------------- */

/**
 * Represents a streaming message digest.
 *
 * @class module:crypto.Hash
 * @hideconstructor
 */
typedef struct {
	EVP_MD_CTX *ctx;
	const EVP_MD *md;
	bool finalized;
} uc_hash_t;

static void
uc_crypto_hash_destroy(void *ud)
{
	uc_hash_t *h = ud;

	if (h) {
		EVP_MD_CTX_free(h->ctx);
		free(h);
	}
}

/**
 * Updates the hash with the given data.
 *
 * The optional encoding may be `binary` (the default), `hex` or `base64`.
 *
 * @function module:crypto.Hash#update
 *
 * @param {string} data
 * The data to hash.
 *
 * @param {string} [encoding]
 * The encoding of `data`.
 *
 * @returns {module:crypto.Hash}
 * The hash object itself, for chaining.
 */
static uc_value_t *
uc_crypto_hash_update(uc_vm_t *vm, size_t nargs)
{
	uc_hash_t *h = uc_fn_thisval("crypto.Hash");
	const unsigned char *buf;
	unsigned char *tofree;
	size_t len;

	if (!h)
		crypto_raise(vm, "Invalid hash object");

	if (h->finalized)
		crypto_raise(vm, "Hash has already been finalized");

	if (!uc_crypto_decode(vm, uc_fn_arg(0), uc_fn_arg(1), "binary",
	                      &buf, &len, &tofree))
		return NULL;

	if (!EVP_DigestUpdate(h->ctx, buf, len)) {
		free(tofree);
		uc_crypto_raise_openssl(vm, "EVP_DigestUpdate");
		return NULL;
	}

	free(tofree);

	return ucv_get(_uc_fn_this_res(vm));
}

/**
 * Finalises the hash and returns the digest.
 *
 * The optional encoding may be `hex` (the default), `binary` or `base64`.
 *
 * @function module:crypto.Hash#digest
 *
 * @param {string} [encoding]
 * The output encoding.
 *
 * @returns {string}
 * The message digest.
 */
static uc_value_t *
uc_crypto_hash_digest(uc_vm_t *vm, size_t nargs)
{
	uc_hash_t *h = uc_fn_thisval("crypto.Hash");
	unsigned char out[EVP_MAX_MD_SIZE];
	unsigned int outlen = 0;

	if (!h)
		crypto_raise(vm, "Invalid hash object");

	if (h->finalized)
		crypto_raise(vm, "Hash has already been finalized");

	if (!EVP_DigestFinal_ex(h->ctx, out, &outlen)) {
		uc_crypto_raise_openssl(vm, "EVP_DigestFinal_ex");
		return NULL;
	}

	h->finalized = true;

	return uc_crypto_encode(vm, out, outlen, uc_fn_arg(0), "hex");
}

/**
 * Returns an independent copy of the current hash state.
 *
 * @function module:crypto.Hash#copy
 *
 * @returns {module:crypto.Hash}
 * The copied hash object.
 */
static uc_value_t *
uc_crypto_hash_copy(uc_vm_t *vm, size_t nargs)
{
	uc_hash_t *h = uc_fn_thisval("crypto.Hash");
	uc_hash_t *copy;

	if (!h)
		crypto_raise(vm, "Invalid hash object");

	copy = xalloc(sizeof(*copy));
	copy->md = h->md;
	copy->finalized = h->finalized;
	copy->ctx = EVP_MD_CTX_new();

	if (!copy->ctx || !EVP_MD_CTX_copy_ex(copy->ctx, h->ctx)) {
		EVP_MD_CTX_free(copy->ctx);
		free(copy);
		uc_crypto_raise_openssl(vm, "EVP_MD_CTX_copy_ex");
		return NULL;
	}

	return ucv_resource_new(hash_type, copy);
}

/**
 * Resets the hash to its initial state.
 *
 * @function module:crypto.Hash#reset
 *
 * @returns {module:crypto.Hash}
 * The hash object itself.
 */
static uc_value_t *
uc_crypto_hash_reset(uc_vm_t *vm, size_t nargs)
{
	uc_hash_t *h = uc_fn_thisval("crypto.Hash");

	if (!h)
		crypto_raise(vm, "Invalid hash object");

	if (!EVP_DigestInit_ex(h->ctx, h->md, NULL)) {
		uc_crypto_raise_openssl(vm, "EVP_DigestInit_ex");
		return NULL;
	}

	h->finalized = false;

	return ucv_get(_uc_fn_this_res(vm));
}

/**
 * Returns the name of the digest algorithm.
 *
 * @function module:crypto.Hash#algorithm
 *
 * @returns {string}
 * The OpenSSL digest name.
 */
static uc_value_t *
uc_crypto_hash_algorithm(uc_vm_t *vm, size_t nargs)
{
	uc_hash_t *h = uc_fn_thisval("crypto.Hash");

	if (!h)
		crypto_raise(vm, "Invalid hash object");

	return ucv_string_new(EVP_MD_get0_name(h->md));
}

static const uc_function_list_t hash_fns[] = {
	{ "update",		uc_crypto_hash_update },
	{ "digest",		uc_crypto_hash_digest },
	{ "copy",		uc_crypto_hash_copy },
	{ "reset",		uc_crypto_hash_reset },
	{ "algorithm",	uc_crypto_hash_algorithm },
};

/**
 * Creates a streaming hash object for the given digest algorithm.
 *
 * The algorithm name is resolved through OpenSSL and accepts the usual
 * spellings (`sha256`, `sha-256`, `SHA3-256`, `md5`, …).
 *
 * @function module:crypto#createHash
 *
 * @param {string} algorithm
 * The digest algorithm name.
 *
 * @returns {module:crypto.Hash}
 * A new hash object.
 *
 * @example
 * let h = crypto.createHash('sha256');
 * h.update('hello world');
 * h.digest('hex');
 */
static uc_value_t *
uc_crypto_create_hash(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *alg = uc_fn_arg(0);
	const EVP_MD *md;
	uc_hash_t *h;

	if (ucv_type(alg) != UC_STRING)
		crypto_type_raise(vm, "Digest algorithm must be a string");

	md = uc_crypto_digest(ucv_string_get(alg));

	if (!md)
		crypto_raise(vm, "Unknown digest algorithm '%s'", ucv_string_get(alg));

	h = xalloc(sizeof(*h));
	h->md = md;
	h->finalized = false;
	h->ctx = EVP_MD_CTX_new();

	if (!h->ctx || !EVP_DigestInit_ex(h->ctx, md, NULL)) {
		EVP_MD_CTX_free(h->ctx);
		free(h);
		uc_crypto_raise_openssl(vm, "EVP_DigestInit_ex");
		return NULL;
	}

	return ucv_resource_new(hash_type, h);
}

/* === SECTION MARKER === */

/* -------------------------------------------------------------------------
 * Streaming HMAC (Node.js crypto.createHmac / Python hmac)
 * ---------------------------------------------------------------------- */

/**
 * Represents a streaming HMAC.
 *
 * @class module:crypto.Hmac
 * @hideconstructor
 */
typedef struct {
	EVP_MAC *mac;
	EVP_MAC_CTX *ctx;
	const EVP_MD *md;
	bool finalized;
} uc_hmac_t;

static void
uc_crypto_hmac_destroy(void *ud)
{
	uc_hmac_t *h = ud;

	if (h) {
		EVP_MAC_CTX_free(h->ctx);
		EVP_MAC_free(h->mac);
		free(h);
	}
}

/**
 * Updates the HMAC with the given data.
 *
 * @function module:crypto.Hmac#update
 *
 * @param {string} data
 * The data to authenticate.
 *
 * @param {string} [encoding]
 * The encoding of `data` (`binary` by default, `hex` or `base64`).
 *
 * @returns {module:crypto.Hmac}
 * The HMAC object itself, for chaining.
 */
static uc_value_t *
uc_crypto_hmac_update(uc_vm_t *vm, size_t nargs)
{
	uc_hmac_t *h = uc_fn_thisval("crypto.Hmac");
	const unsigned char *buf;
	unsigned char *tofree;
	size_t len;

	if (!h)
		crypto_raise(vm, "Invalid HMAC object");

	if (h->finalized)
		crypto_raise(vm, "HMAC has already been finalized");

	if (!uc_crypto_decode(vm, uc_fn_arg(0), uc_fn_arg(1), "binary",
	                      &buf, &len, &tofree))
		return NULL;

	if (!EVP_MAC_update(h->ctx, buf, len)) {
		free(tofree);
		uc_crypto_raise_openssl(vm, "EVP_MAC_update");
		return NULL;
	}

	free(tofree);

	return ucv_get(_uc_fn_this_res(vm));
}

/**
 * Finalises the HMAC and returns the authentication code.
 *
 * @function module:crypto.Hmac#digest
 *
 * @param {string} [encoding]
 * The output encoding (`hex` by default, `binary` or `base64`).
 *
 * @returns {string}
 * The HMAC value.
 */
static uc_value_t *
uc_crypto_hmac_digest(uc_vm_t *vm, size_t nargs)
{
	uc_hmac_t *h = uc_fn_thisval("crypto.Hmac");
	unsigned char out[EVP_MAX_MD_SIZE];
	size_t outlen = sizeof(out);

	if (!h)
		crypto_raise(vm, "Invalid HMAC object");

	if (h->finalized)
		crypto_raise(vm, "HMAC has already been finalized");

	if (!EVP_MAC_final(h->ctx, out, &outlen, sizeof(out))) {
		uc_crypto_raise_openssl(vm, "EVP_MAC_final");
		return NULL;
	}

	h->finalized = true;

	return uc_crypto_encode(vm, out, outlen, uc_fn_arg(0), "hex");
}

/**
 * Returns an independent copy of the current HMAC state.
 *
 * @function module:crypto.Hmac#copy
 *
 * @returns {module:crypto.Hmac}
 * The copied HMAC object.
 */
static uc_value_t *
uc_crypto_hmac_copy(uc_vm_t *vm, size_t nargs)
{
	uc_hmac_t *h = uc_fn_thisval("crypto.Hmac");
	uc_hmac_t *copy;

	if (!h)
		crypto_raise(vm, "Invalid HMAC object");

	copy = xalloc(sizeof(*copy));
	copy->mac = NULL;
	copy->md = h->md;
	copy->finalized = h->finalized;
	copy->ctx = EVP_MAC_CTX_dup(h->ctx);

	if (!copy->ctx) {
		free(copy);
		uc_crypto_raise_openssl(vm, "EVP_MAC_CTX_dup");
		return NULL;
	}

	return ucv_resource_new(hmac_type, copy);
}

/**
 * Resets the HMAC to its initial state.
 *
 * @function module:crypto.Hmac#reset
 *
 * @returns {module:crypto.Hmac}
 * The HMAC object itself.
 */
static uc_value_t *
uc_crypto_hmac_reset(uc_vm_t *vm, size_t nargs)
{
	uc_hmac_t *h = uc_fn_thisval("crypto.Hmac");

	if (!h)
		crypto_raise(vm, "Invalid HMAC object");

	/* EVP_MAC_init() without a key reuses the key supplied to the original
	 * initialisation. */
	if (!EVP_MAC_init(h->ctx, NULL, 0, NULL)) {
		uc_crypto_raise_openssl(vm, "EVP_MAC_init");
		return NULL;
	}

	h->finalized = false;

	return ucv_get(_uc_fn_this_res(vm));
}

/**
 * Returns the name of the underlying digest algorithm.
 *
 * @function module:crypto.Hmac#algorithm
 *
 * @returns {string}
 * The OpenSSL digest name.
 */
static uc_value_t *
uc_crypto_hmac_algorithm(uc_vm_t *vm, size_t nargs)
{
	uc_hmac_t *h = uc_fn_thisval("crypto.Hmac");

	if (!h)
		crypto_raise(vm, "Invalid HMAC object");

	return ucv_string_new(EVP_MD_get0_name(h->md));
}

static const uc_function_list_t hmac_fns[] = {
	{ "update",		uc_crypto_hmac_update },
	{ "digest",		uc_crypto_hmac_digest },
	{ "copy",		uc_crypto_hmac_copy },
	{ "reset",		uc_crypto_hmac_reset },
	{ "algorithm",	uc_crypto_hmac_algorithm },
};

/**
 * Creates a streaming HMAC object.
 *
 * @function module:crypto#createHmac
 *
 * @param {string} algorithm
 * The digest algorithm used inside the HMAC.
 *
 * @param {string} key
 * The secret key.
 *
 * @param {string} [encoding]
 * The encoding of `key` (`binary` by default, `hex` or `base64`).
 *
 * @returns {module:crypto.Hmac}
 * A new HMAC object.
 *
 * @example
 * let h = crypto.createHmac('sha256', 'secret');
 * h.update('message');
 * h.digest('hex');
 */
static uc_value_t *
uc_crypto_create_hmac(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *alg = uc_fn_arg(0);
	uc_value_t *key = uc_fn_arg(1);
	const EVP_MD *md;
	const unsigned char *keybuf;
	unsigned char *tofree;
	size_t keylen;
	uc_hmac_t *h;
	OSSL_PARAM params[2];

	if (ucv_type(alg) != UC_STRING)
		crypto_type_raise(vm, "Digest algorithm must be a string");

	if (!uc_crypto_decode(vm, key, uc_fn_arg(2), "binary",
	                      &keybuf, &keylen, &tofree))
		return NULL;

	md = uc_crypto_digest(ucv_string_get(alg));

	if (!md) {
		free(tofree);
		crypto_raise(vm, "Unknown digest algorithm '%s'", ucv_string_get(alg));
	}

	h = xalloc(sizeof(*h));
	h->md = md;
	h->finalized = false;
	h->mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
	h->ctx = h->mac ? EVP_MAC_CTX_new(h->mac) : NULL;

	if (!h->ctx) {
		EVP_MAC_free(h->mac);
		free(h);
		free(tofree);
		uc_crypto_raise_openssl(vm, "EVP_MAC_CTX_new");
		return NULL;
	}

	params[0] = OSSL_PARAM_construct_utf8_string(
		OSSL_MAC_PARAM_DIGEST, (char *)EVP_MD_get0_name(md), 0);
	params[1] = OSSL_PARAM_construct_end();

	if (!EVP_MAC_init(h->ctx, keybuf, keylen, params)) {
		EVP_MAC_CTX_free(h->ctx);
		EVP_MAC_free(h->mac);
		free(h);
		free(tofree);
		uc_crypto_raise_openssl(vm, "EVP_MAC_init");
		return NULL;
	}

	free(tofree);

	return ucv_resource_new(hmac_type, h);
}

/* === SECTION MARKER === */

/* -------------------------------------------------------------------------
 * Symmetric ciphers (Node.js createCipheriv/createDecipheriv, PHP openssl_*)
 * ---------------------------------------------------------------------- */

/**
 * Represents a symmetric cipher or decipher operation.
 *
 * @class module:crypto.Cipher
 * @hideconstructor
 */
typedef struct {
	EVP_CIPHER_CTX *ctx;
	const EVP_CIPHER *cipher;
	bool encrypt;
	bool aead;
	bool finalized;
	int tag_len;
} uc_cipher_t;

static void
uc_crypto_cipher_destroy(void *ud)
{
	uc_cipher_t *c = ud;

	if (c) {
		EVP_CIPHER_CTX_free(c->ctx);
		free(c);
	}
}

/**
 * Updates the cipher with data and returns the produced output.
 *
 * For AEAD ciphers the authentication tag is only validated by `final()`;
 * use `setAAD()` before the first `update()` on the decrypt side.
 *
 * @function module:crypto.Cipher#update
 *
 * @param {string} data
 * The input data.
 *
 * @param {string} [inputEncoding]
 * The encoding of `data` (`binary` by default, `hex` or `base64`).
 *
 * @param {string} [outputEncoding]
 * The encoding of the returned data (`hex` by default).
 *
 * @returns {string}
 * The processed data.
 */
static uc_value_t *
uc_crypto_cipher_update(uc_vm_t *vm, size_t nargs)
{
	uc_cipher_t *c = uc_fn_thisval("crypto.Cipher");
	uc_cipher_t *d = uc_fn_thisval("crypto.Decipher");
	const unsigned char *buf;
	unsigned char *tofree, *out;
	size_t len;
	int outlen = 0, block_size;

	if (!c)
		c = d;

	if (!c)
		crypto_raise(vm, "Invalid cipher object");

	if (c->finalized)
		crypto_raise(vm, "Cipher has already been finalized");

	if (!uc_crypto_decode(vm, uc_fn_arg(0), uc_fn_arg(1), "binary",
	                      &buf, &len, &tofree))
		return NULL;

	block_size = EVP_CIPHER_get_block_size(c->cipher);

	/* EVP_CipherUpdate() may add a partial block to the output and the
	 * ciphers which authenticate while encrypting add a MAC as well, so the
	 * output is not bounded by the length of the input. */
	out = xalloc(len + (size_t)block_size + EVP_MAX_MD_SIZE + EVP_MAX_BLOCK_LENGTH + 1);

	if (!EVP_CipherUpdate(c->ctx, out, &outlen, buf, (int)len)) {
		free(out);
		free(tofree);
		uc_crypto_raise_openssl(vm, "EVP_CipherUpdate");
		return NULL;
	}

	free(tofree);

	uc_value_t *rv = uc_crypto_encode(vm, out, (size_t)outlen,
	                                  uc_fn_arg(2), "hex");

	free(out);

	return rv;
}

/**
 * Finalises the cipher operation and returns any remaining output.
 *
 * For AEAD decryption this is where the authentication tag is checked.
 *
 * @function module:crypto.Cipher#final
 *
 * @param {string} [encoding]
 * The output encoding (`hex` by default, `binary` or `base64`).
 *
 * @returns {string}
 * The remaining cipher output.
 */
static uc_value_t *
uc_crypto_cipher_final(uc_vm_t *vm, size_t nargs)
{
	uc_cipher_t *c = uc_fn_thisval("crypto.Cipher");
	uc_cipher_t *d = uc_fn_thisval("crypto.Decipher");
	unsigned char *out;
	int outlen = 0, block_size;

	if (!c)
		c = d;

	if (!c)
		crypto_raise(vm, "Invalid cipher object");

	if (c->finalized)
		crypto_raise(vm, "Cipher has already been finalized");

	block_size = EVP_CIPHER_get_block_size(c->cipher);
	out = xalloc((size_t)block_size + EVP_MAX_MD_SIZE + EVP_MAX_BLOCK_LENGTH + 1);

	if (!EVP_CipherFinal_ex(c->ctx, out, &outlen)) {
		free(out);
		uc_crypto_raise_openssl(vm, "EVP_CipherFinal_ex");
		return NULL;
	}

	c->finalized = true;

	uc_value_t *rv = uc_crypto_encode(vm, out, (size_t)outlen,
	                                  uc_fn_arg(0), "hex");

	free(out);

	return rv;
}

/**
 * Supplies additional authenticated data to an AEAD cipher.
 *
 * This must be called before the first `update()`.
 *
 * @function module:crypto.Cipher#setAAD
 *
 * @param {string} data
 * The additional authenticated data.
 *
 * @param {string} [encoding]
 * The encoding of `data` (`binary` by default, `hex` or `base64`).
 *
 * @returns {module:crypto.Cipher}
 * The cipher object itself.
 */
static uc_value_t *
uc_crypto_cipher_set_aad(uc_vm_t *vm, size_t nargs)
{
	uc_cipher_t *c = uc_fn_thisval("crypto.Cipher");
	uc_cipher_t *d = uc_fn_thisval("crypto.Decipher");
	const unsigned char *buf;
	unsigned char *tofree;
	size_t len;
	int outlen = 0;

	if (!c)
		c = d;

	if (!c)
		crypto_raise(vm, "Invalid cipher object");

	if (!c->aead)
		crypto_raise(vm, "setAAD() requires an AEAD cipher");

	if (c->finalized)
		crypto_raise(vm, "Cipher has already been finalized");

	if (!uc_crypto_decode(vm, uc_fn_arg(0), uc_fn_arg(1), "binary",
	                      &buf, &len, &tofree))
		return NULL;

	if (!EVP_CipherUpdate(c->ctx, NULL, &outlen, buf, (int)len)) {
		free(tofree);
		uc_crypto_raise_openssl(vm, "EVP_CipherUpdate");
		return NULL;
	}

	free(tofree);

	return ucv_get(_uc_fn_this_res(vm));
}

/**
 * Returns the authentication tag produced by an AEAD encryption.
 *
 * This must be called after `final()`.
 *
 * @function module:crypto.Cipher#getAuthTag
 *
 * @param {string} [encoding]
 * The output encoding (`hex` by default, `binary` or `base64`).
 *
 * @returns {string}
 * The authentication tag.
 */
static uc_value_t *
uc_crypto_cipher_get_tag(uc_vm_t *vm, size_t nargs)
{
	uc_cipher_t *c = uc_fn_thisval("crypto.Cipher");
	unsigned char tag[16];

	if (!c)
		crypto_raise(vm, "Invalid cipher object");

	if (!c->encrypt || !c->aead)
		crypto_raise(vm, "getAuthTag() requires an AEAD encryption cipher");

	if (!c->finalized)
		crypto_raise(vm, "getAuthTag() must be called after final()");

	if (!EVP_CIPHER_CTX_ctrl(c->ctx, EVP_CTRL_AEAD_GET_TAG,
	                         c->tag_len, tag)) {
		uc_crypto_raise_openssl(vm, "EVP_CTRL_AEAD_GET_TAG");
		return NULL;
	}

	return uc_crypto_encode(vm, tag, (size_t)c->tag_len,
	                        uc_fn_arg(0), "hex");
}

/**
 * Sets the authentication tag expected by an AEAD decryption.
 *
 * This must be called before `final()`.
 *
 * @function module:crypto.Decipher#setAuthTag
 *
 * @param {string} tag
 * The authentication tag.
 *
 * @param {string} [encoding]
 * The encoding of `tag` (`hex` by default, `binary` or `base64`).
 *
 * @returns {module:crypto.Decipher}
 * The decipher object itself.
 */
static uc_value_t *
uc_crypto_cipher_set_tag(uc_vm_t *vm, size_t nargs)
{
	uc_cipher_t *d = uc_fn_thisval("crypto.Decipher");
	const unsigned char *buf;
	unsigned char *tofree;
	size_t len;

	if (!d)
		crypto_raise(vm, "Invalid decipher object");

	if (d->encrypt || !d->aead)
		crypto_raise(vm, "setAuthTag() requires an AEAD decipher");

	if (d->finalized)
		crypto_raise(vm, "Cipher has already been finalized");

	if (!uc_crypto_decode(vm, uc_fn_arg(0), uc_fn_arg(1), "hex",
	                      &buf, &len, &tofree))
		return NULL;

	if (len < 1 || len > 16) {
		free(tofree);
		crypto_raise(vm, "Authentication tag length must be between 1 and 16");
	}

	if (!EVP_CIPHER_CTX_ctrl(d->ctx, EVP_CTRL_AEAD_SET_TAG,
	                         (int)len, (void *)buf)) {
		free(tofree);
		uc_crypto_raise_openssl(vm, "EVP_CTRL_AEAD_SET_TAG");
		return NULL;
	}

	free(tofree);

	return ucv_get(_uc_fn_this_res(vm));
}

/**
 * Returns the name of the cipher algorithm.
 *
 * @function module:crypto.Cipher#algorithm
 *
 * @returns {string}
 * The OpenSSL cipher name.
 */
static uc_value_t *
uc_crypto_cipher_algorithm(uc_vm_t *vm, size_t nargs)
{
	uc_cipher_t *c = uc_fn_thisval("crypto.Cipher");
	uc_cipher_t *d = uc_fn_thisval("crypto.Decipher");

	if (!c)
		c = d;

	if (!c)
		crypto_raise(vm, "Invalid cipher object");

	return ucv_string_new(EVP_CIPHER_get0_name(c->cipher));
}

static const uc_function_list_t cipher_fns[] = {
	{ "update",		uc_crypto_cipher_update },
	{ "final",		uc_crypto_cipher_final },
	{ "setAAD",		uc_crypto_cipher_set_aad },
	{ "getAuthTag",	uc_crypto_cipher_get_tag },
	{ "algorithm",	uc_crypto_cipher_algorithm },
};

static const uc_function_list_t decipher_fns[] = {
	{ "update",		uc_crypto_cipher_update },
	{ "final",		uc_crypto_cipher_final },
	{ "setAAD",		uc_crypto_cipher_set_aad },
	{ "setAuthTag",	uc_crypto_cipher_set_tag },
	{ "algorithm",	uc_crypto_cipher_algorithm },
};

static uc_value_t *
uc_crypto_cipher_create(uc_vm_t *vm, size_t nargs, bool encrypt)
{
	uc_value_t *alg = uc_fn_arg(0);
	uc_value_t *key = uc_fn_arg(1);
	uc_value_t *iv = uc_fn_arg(2);
	uc_value_t *options = uc_fn_arg(3);
	const EVP_CIPHER *cipher;
	const unsigned char *keybuf, *ivbuf = NULL;
	unsigned char *key_tofree = NULL, *iv_tofree = NULL;
	size_t keylen, ivlen = 0;
	uc_cipher_t *c;
	int expected_key_len, expected_iv_len, tag_len = 16;
	bool padding = true;

	if (ucv_type(alg) != UC_STRING)
		crypto_type_raise(vm, "Cipher algorithm must be a string");

	if (!uc_crypto_decode(vm, key, NULL, "binary", &keybuf, &keylen, &key_tofree))
		return NULL;

	if (ucv_type(iv) == UC_STRING) {
		if (!uc_crypto_decode(vm, iv, NULL, "binary", &ivbuf, &ivlen, &iv_tofree)) {
			free(key_tofree);
			return NULL;
		}
	}
	else if (iv != NULL && ucv_type(iv) != UC_NULL) {
		free(key_tofree);
		crypto_type_raise(vm, "Initialisation vector must be a string or null");
	}

	cipher = uc_crypto_cipher(ucv_string_get(alg));

	if (!cipher) {
		free(key_tofree);
		free(iv_tofree);
		crypto_raise(vm, "Unknown cipher algorithm '%s'", ucv_string_get(alg));
	}

	expected_key_len = EVP_CIPHER_get_key_length(cipher);

	if ((int)keylen != expected_key_len) {
		free(key_tofree);
		free(iv_tofree);
		crypto_raise(vm, "Cipher '%s' requires a %d byte key, got %zu",
		             ucv_string_get(alg), expected_key_len, keylen);
	}

	expected_iv_len = EVP_CIPHER_get_iv_length(cipher);

	if (expected_iv_len > 0 && (!ivbuf || ivlen == 0)) {
		free(key_tofree);
		free(iv_tofree);
		crypto_raise(vm, "Cipher '%s' requires an IV", ucv_string_get(alg));
	}

	if (expected_iv_len > 0 && ivbuf && (int)ivlen != expected_iv_len &&
	    !uc_crypto_is_aead(cipher)) {
		free(key_tofree);
		free(iv_tofree);
		crypto_raise(vm, "Cipher '%s' requires a %d byte IV, got %zu",
		             ucv_string_get(alg), expected_iv_len, ivlen);
	}

	if (ucv_type(options) == UC_OBJECT) {
		uc_value_t *pad = ucv_object_get(options, "padding", NULL);
		uc_value_t *tag = ucv_object_get(options, "authTagLength", NULL);

		if (ucv_type(pad) == UC_BOOLEAN)
			padding = ucv_boolean_get(pad);

		if (ucv_type(tag) == UC_INTEGER)
			tag_len = (int)ucv_int64_get(tag);
	}

	if (tag_len < 1 || tag_len > 16) {
		free(key_tofree);
		free(iv_tofree);
		crypto_raise(vm, "Authentication tag length must be between 1 and 16");
	}

	c = xalloc(sizeof(*c));
	c->cipher = cipher;
	c->encrypt = encrypt;
	c->aead = uc_crypto_is_aead(cipher);
	c->finalized = false;
	c->tag_len = tag_len;
	c->ctx = EVP_CIPHER_CTX_new();

	if (!c->ctx) {
		free(c);
		free(key_tofree);
		free(iv_tofree);
		uc_crypto_raise_openssl(vm, "EVP_CIPHER_CTX_new");
		return NULL;
	}

	if (c->aead) {
		if (!(encrypt ? EVP_EncryptInit_ex(c->ctx, cipher, NULL, NULL, NULL)
		              : EVP_DecryptInit_ex(c->ctx, cipher, NULL, NULL, NULL))) {
			EVP_CIPHER_CTX_free(c->ctx);
			free(c);
			free(key_tofree);
			free(iv_tofree);
			uc_crypto_raise_openssl(vm, "EVP_CipherInit_ex");
			return NULL;
		}

		int set_ivlen = ivbuf ? (int)ivlen : expected_iv_len;

		if (set_ivlen <= 0)
			set_ivlen = 12;

		if (!EVP_CIPHER_CTX_ctrl(c->ctx, EVP_CTRL_AEAD_SET_IVLEN,
		                         set_ivlen, NULL)) {
			EVP_CIPHER_CTX_free(c->ctx);
			free(c);
			free(key_tofree);
			free(iv_tofree);
			uc_crypto_raise_openssl(vm, "EVP_CTRL_AEAD_SET_IVLEN");
			return NULL;
		}
	}

	if (!(encrypt ? EVP_EncryptInit_ex(c->ctx, cipher, NULL, keybuf, ivbuf)
	              : EVP_DecryptInit_ex(c->ctx, cipher, NULL, keybuf, ivbuf)) ||
	    (!padding && !EVP_CIPHER_CTX_set_padding(c->ctx, 0))) {
		EVP_CIPHER_CTX_free(c->ctx);
		free(c);
		free(key_tofree);
		free(iv_tofree);
		uc_crypto_raise_openssl(vm, "EVP_CipherInit_ex");
		return NULL;
	}

	free(key_tofree);
	free(iv_tofree);

	return ucv_resource_new(encrypt ? cipher_type : decipher_type, c);
}

/**
 * Creates a symmetric encryption object.
 *
 * The algorithm name follows OpenSSL (`aes-256-cbc`, `aes-128-gcm`, …).
 * The key and IV are raw binary strings.  The optional `options` object
 * supports `padding` (default `true`) and `authTagLength` (default `16`).
 *
 * @function module:crypto#createCipheriv
 *
 * @param {string} algorithm
 * The cipher algorithm.
 *
 * @param {string} key
 * The raw key.
 *
 * @param {?string} iv
 * The raw initialisation vector, or `null` for ECB mode.
 *
 * @param {object} [options]
 * Cipher options.
 *
 * @returns {module:crypto.Cipher}
 * A new cipher object.
 *
 * @example
 * let key = crypto.random(32);
 * let iv = crypto.random(16);
 * let c = crypto.createCipheriv('aes-256-cbc', key, iv);
 * let out = c.update('secret') + c.final();
 */
static uc_value_t *
uc_crypto_create_cipher(uc_vm_t *vm, size_t nargs)
{
	return uc_crypto_cipher_create(vm, nargs, true);
}

/**
 * Creates a symmetric decryption object.
 *
 * @function module:crypto#createDecipheriv
 *
 * @param {string} algorithm
 * The cipher algorithm.
 *
 * @param {string} key
 * The raw key.
 *
 * @param {?string} iv
 * The raw initialisation vector, or `null` for ECB mode.
 *
 * @param {object} [options]
 * Cipher options.
 *
 * @returns {module:crypto.Decipher}
 * A new decipher object.
 */
static uc_value_t *
uc_crypto_create_decipher(uc_vm_t *vm, size_t nargs)
{
	return uc_crypto_cipher_create(vm, nargs, false);
}

/* === SECTION MARKER === */

/* -------------------------------------------------------------------------
 * Keys (Node.js KeyObject / Python cryptography keys)
 * ---------------------------------------------------------------------- */

/**
 * Represents an X.509 certificate.
 *
 * @class module:crypto.Certificate
 * @hideconstructor
 */
typedef struct {
	X509 *cert;
} uc_cert_t;

/**
 * Represents a public or private key.
 *
 * @class module:crypto.Key
 * @hideconstructor
 */
typedef struct {
	EVP_PKEY *pkey;
	bool is_private;
} uc_key_t;

static void
uc_crypto_key_destroy(void *ud)
{
	uc_key_t *k = ud;

	if (k) {
		EVP_PKEY_free(k->pkey);
		free(k);
	}
}

static int
uc_crypto_pem_pass_cb(char *buf, int size, int rwflag, void *u)
{
	const char *pass = u;
	size_t len;

	if (!pass)
		return 0;

	len = strlen(pass);

	if (len > (size_t)size)
		len = (size_t)size;

	memcpy(buf, pass, len);

	return (int)len;
}

static EVP_PKEY *
uc_crypto_parse_pkey_der(const unsigned char *der, size_t len, bool private_first)
{
	const unsigned char *p = der;
	EVP_PKEY *pkey = NULL;

	if (private_first) {
		pkey = d2i_AutoPrivateKey(NULL, &p, (long)len);

		if (!pkey) {
			ERR_clear_error();
			p = der;
			pkey = d2i_PUBKEY(NULL, &p, (long)len);
		}
	}
	else {
		pkey = d2i_PUBKEY(NULL, &p, (long)len);

		if (!pkey) {
			ERR_clear_error();
			p = der;
			pkey = d2i_AutoPrivateKey(NULL, &p, (long)len);
		}
	}

	return pkey;
}

static EVP_PKEY *
uc_crypto_parse_pkey(const char *pem, size_t len, bool private_first,
                     const char *passphrase)
{
	BIO *bio = BIO_new_mem_buf(pem, (int)len);
	EVP_PKEY *pkey = NULL;

	if (!bio)
		return NULL;

	if (private_first) {
		pkey = PEM_read_bio_PrivateKey(bio, NULL,
		                               uc_crypto_pem_pass_cb,
		                               (void *)passphrase);

		if (!pkey) {
			ERR_clear_error();
			BIO_free(bio);
			bio = BIO_new_mem_buf(pem, (int)len);

			if (!bio)
				return NULL;

			pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
		}
	}
	else {
		pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);

		if (!pkey) {
			ERR_clear_error();
			BIO_free(bio);
			bio = BIO_new_mem_buf(pem, (int)len);

			if (!bio)
				return NULL;

			pkey = PEM_read_bio_PrivateKey(bio, NULL,
			                               uc_crypto_pem_pass_cb,
			                               (void *)passphrase);
		}
	}

	BIO_free(bio);

	return pkey;
}

static uc_value_t *
uc_crypto_object_pem(uc_value_t *obj, size_t *len)
{
	uc_value_t *v = ucv_object_get(obj, "key", NULL);

	if (ucv_type(v) != UC_STRING)
		v = ucv_object_get(obj, "pem", NULL);

	if (ucv_type(v) != UC_STRING)
		return NULL;

	*len = ucv_string_length(v);

	return v;
}

static uc_value_t *
uc_crypto_object_passphrase(uc_value_t *obj)
{
	uc_value_t *v = ucv_object_get(obj, "passphrase", NULL);

	return (ucv_type(v) == UC_STRING) ? v : NULL;
}

static bool
uc_crypto_get_pkey(uc_vm_t *vm, uc_value_t *val, bool private_first,
                   EVP_PKEY **pkey, bool *owned)
{
	*pkey = NULL;
	*owned = false;

	if (ucv_type(val) == UC_RESOURCE) {
		uc_key_t *k = ucv_resource_data(val, "crypto.Key");

		if (k) {
			*pkey = k->pkey;
			return true;
		}

		uc_cert_t *cert = ucv_resource_data(val, "crypto.Certificate");

		if (cert) {
			*pkey = X509_get0_pubkey(cert->cert);

			if (!*pkey) {
				uc_crypto_raise_openssl(vm, "X509_get0_pubkey");
				return false;
			}

			return true;
		}

		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "Argument is not a key or certificate");
		return false;
	}

	if (ucv_type(val) == UC_STRING) {
		*pkey = uc_crypto_parse_pkey(ucv_string_get(val),
		                             ucv_string_length(val),
		                             private_first, NULL);

		if (!*pkey) {
			uc_crypto_raise_openssl(vm, "Unable to parse PEM key");
			return false;
		}

		*owned = true;
		return true;
	}

	if (ucv_type(val) == UC_OBJECT) {
		uc_value_t *pemval;
		uc_value_t *passval;
		uc_value_t *formatval;
		uc_value_t *inner;
		const char *pem, *pass = NULL, *format = NULL;
		size_t len;

		pemval = uc_crypto_object_pem(val, &len);

		if (!pemval) {
			/* an options object may carry the key handle itself, which is how
			 * the padding and digest options of a single operation are passed */
			inner = ucv_object_get(val, "key", NULL);

			if (!inner || ucv_type(inner) == UC_NULL)
				inner = ucv_object_get(val, "pem", NULL);

			if (ucv_type(inner) == UC_RESOURCE)
				return uc_crypto_get_pkey(vm, inner, private_first, pkey, owned);

			uc_vm_raise_exception(vm, EXCEPTION_TYPE,
			                      "Key object requires a 'key' or 'pem' string");

			return false;
		}

		pem = ucv_string_get(pemval);
		passval = uc_crypto_object_passphrase(val);

		if (passval)
			pass = ucv_string_get(passval);

		formatval = uc_crypto_get_string(val, "format");

		if (!formatval)
			formatval = uc_crypto_get_string(val, "type");

		if (formatval)
			format = ucv_string_get(formatval);

		if (format && !strcasecmp(format, "der"))
			*pkey = uc_crypto_parse_pkey_der((const unsigned char *)pem, len,
			                                 private_first);
		else
			*pkey = uc_crypto_parse_pkey(pem, len, private_first, pass);

		if (!*pkey) {
			uc_crypto_raise_openssl(vm, "Unable to parse key");
			return false;
		}

		*owned = true;
		return true;
	}

	uc_vm_raise_exception(vm, EXCEPTION_TYPE,
	                      "Key must be a Key resource, PEM string or options object");

	return false;
}

static uc_value_t *
uc_crypto_key_wrap(uc_vm_t *vm, EVP_PKEY *pkey, bool is_private)
{
	uc_key_t *k = xalloc(sizeof(*k));

	k->pkey = pkey;
	k->is_private = is_private;

	return ucv_resource_new(key_type, k);
}

/**
 * Returns an owned copy of `pkey` containing public key material only.
 *
 * The copy is made by re-serializing the SubjectPublicKeyInfo of the key,
 * which discards any private key material.  Duplicating a key with
 * EVP_PKEY_dup() would retain the private components, which would allow a
 * handle presented as a public key to be used for signing.
 *
 * On failure NULL is returned and the OpenSSL error queue is left intact
 * for uc_crypto_raise_openssl().
 */
static EVP_PKEY *
uc_crypto_public_pkey(EVP_PKEY *pkey)
{
	EVP_PKEY *pub = NULL;
	const unsigned char *p;
	unsigned char *der = NULL;
	int len;

	len = i2d_PUBKEY(pkey, &der);

	if (len <= 0)
		return NULL;

	p = der;
	pub = d2i_PUBKEY(NULL, &p, len);

	OPENSSL_free(der);

	return pub;
}

/**
 * Returns the key type, either `private` or `public`.
 *
 * @function module:crypto.Key#type
 *
 * @returns {string}
 * The key type.
 */
static uc_value_t *
uc_crypto_key_type(uc_vm_t *vm, size_t nargs)
{
	uc_key_t *k = uc_fn_thisval("crypto.Key");

	if (!k)
		crypto_raise(vm, "Invalid key object");

	return ucv_string_new(k->is_private ? "private" : "public");
}

/**
 * Exports the key as PEM or DER.
 *
 * The optional options argument may be a format string (`pem` or `der`) or
 * an object with `type` (`pem` or `der`).
 *
 * @function module:crypto.Key#export
 *
 * @param {?(string|object)} [options]
 * Export options.
 *
 * @returns {string}
 * The encoded key.
 */
static uc_value_t *
uc_crypto_key_export(uc_vm_t *vm, size_t nargs)
{
	uc_key_t *k = uc_fn_thisval("crypto.Key");
	uc_value_t *options = uc_fn_arg(0);
	uc_value_t *typeval = NULL;
	const char *type = "pem";
	uc_value_t *rv = NULL;
	BIO *bio;
	int ok;

	if (!k)
		crypto_raise(vm, "Invalid key object");

	if (ucv_type(options) == UC_STRING) {
		type = ucv_string_get(options);
	}
	else if (ucv_type(options) == UC_OBJECT) {
		typeval = uc_crypto_get_string(options, "type");
		type = typeval ? ucv_string_get(typeval) : "pem";
	}

	if (!strcasecmp(type, "der")) {
		unsigned char *der = NULL;
		int len;

		if (k->is_private)
			len = i2d_PrivateKey(k->pkey, &der);
		else
			len = i2d_PUBKEY(k->pkey, &der);

		if (len <= 0) {
			uc_crypto_raise_openssl(vm, "i2d key");
			return NULL;
		}

		rv = ucv_string_new_length((char *)der, (size_t)len);
		OPENSSL_free(der);

		return rv;
	}

	if (strcasecmp(type, "pem"))
		crypto_raise(vm, "Unsupported key export type '%s'", type);

	bio = BIO_new(BIO_s_mem());

	if (!bio) {
		uc_crypto_raise_openssl(vm, "BIO_new");
		return NULL;
	}

	if (k->is_private)
		ok = PEM_write_bio_PrivateKey(bio, k->pkey, NULL, NULL, 0, NULL, NULL);
	else
		ok = PEM_write_bio_PUBKEY(bio, k->pkey);

	if (!ok) {
		BIO_free(bio);
		uc_crypto_raise_openssl(vm, "PEM_write_bio");
		return NULL;
	}

	char *data;
	long len = BIO_get_mem_data(bio, &data);

	if (len > 0)
		rv = ucv_string_new_length(data, (size_t)len);

	BIO_free(bio);

	return rv;
}

/**
 * Returns the public part of a private key.
 *
 * @function module:crypto.Key#publicKey
 *
 * @returns {module:crypto.Key}
 * The public key object.
 */
static uc_value_t *
uc_crypto_key_public(uc_vm_t *vm, size_t nargs)
{
	uc_key_t *k = uc_fn_thisval("crypto.Key");
	EVP_PKEY *pkey;

	if (!k)
		crypto_raise(vm, "Invalid key object");

	pkey = uc_crypto_public_pkey(k->pkey);

	if (!pkey) {
		uc_crypto_raise_openssl(vm, "Unable to extract public key");
		return NULL;
	}

	return uc_crypto_key_wrap(vm, pkey, false);
}

/**
 * Compares two keys for equality.
 *
 * @function module:crypto.Key#equals
 *
 * @param {module:crypto.Key} other
 * The key to compare against.
 *
 * @returns {boolean}
 * Whether the keys are equal.
 */
static uc_value_t *
uc_crypto_key_equals(uc_vm_t *vm, size_t nargs)
{
	uc_key_t *k = uc_fn_thisval("crypto.Key");
	EVP_PKEY *other;
	bool owned;
	int eq;

	if (!k)
		crypto_raise(vm, "Invalid key object");

	if (!uc_crypto_get_pkey(vm, uc_fn_arg(0), false, &other, &owned))
		return NULL;

	eq = EVP_PKEY_eq(k->pkey, other);

	if (owned)
		EVP_PKEY_free(other);

	if (eq < 0) {
		uc_crypto_raise_openssl(vm, "EVP_PKEY_eq");
		return NULL;
	}

	return ucv_boolean_new(eq == 1);
}

static const char *
uc_crypto_pkey_type_name(int id)
{
	switch (id) {
	case EVP_PKEY_RSA:
		return "rsa";

	case EVP_PKEY_RSA_PSS:
		return "rsa-pss";

	case EVP_PKEY_EC:
		return "ec";

	case EVP_PKEY_ED25519:
		return "ed25519";

	case EVP_PKEY_ED448:
		return "ed448";

	case EVP_PKEY_X25519:
		return "x25519";

	case EVP_PKEY_X448:
		return "x448";

	case EVP_PKEY_DSA:
		return "dsa";

	case EVP_PKEY_DH:
		return "dh";

	default:
		return "unknown";
	}
}

/**
 * Returns metadata about the key.
 *
 * @function module:crypto.Key#details
 *
 * @returns {object}
 * An object with `type`, `bits` and, for EC keys, `curve`.
 */
static uc_value_t *
uc_crypto_key_details(uc_vm_t *vm, size_t nargs)
{
	uc_key_t *k = uc_fn_thisval("crypto.Key");
	uc_value_t *rv;
	int id;

	if (!k)
		crypto_raise(vm, "Invalid key object");

	id = EVP_PKEY_get_base_id(k->pkey);
	rv = ucv_object_new(vm);

	ucv_object_add(rv, "type",
		ucv_string_new(uc_crypto_pkey_type_name(id)));
	ucv_object_add(rv, "bits",
		ucv_int64_new(EVP_PKEY_bits(k->pkey)));
	ucv_object_add(rv, "private",
		ucv_boolean_new(k->is_private));

	if (id == EVP_PKEY_EC) {
		char group[80];

		if (EVP_PKEY_get_utf8_string_param(k->pkey,
		        OSSL_PKEY_PARAM_GROUP_NAME, group, sizeof(group), NULL))
			ucv_object_add(rv, "curve", ucv_string_new(group));
	}

	return rv;
}

/**
 * Returns the SHA-256 (or other digest) fingerprint of the public key.
 *
 * @function module:crypto.Key#fingerprint
 *
 * @param {string} [digest]
 * The digest algorithm, `sha256` by default.
 *
 * @returns {string}
 * The hexadecimal fingerprint.
 */
static uc_value_t *
uc_crypto_key_fingerprint(uc_vm_t *vm, size_t nargs)
{
	uc_key_t *k = uc_fn_thisval("crypto.Key");
	uc_value_t *alg = uc_fn_arg(0);
	const EVP_MD *md = EVP_sha256();
	unsigned char *der = NULL;
	unsigned char out[EVP_MAX_MD_SIZE];
	unsigned int outlen = 0;
	int len;

	if (!k)
		crypto_raise(vm, "Invalid key object");

	if (ucv_type(alg) == UC_STRING) {
		md = uc_crypto_digest(ucv_string_get(alg));

		if (!md)
			crypto_raise(vm, "Unknown digest algorithm '%s'", ucv_string_get(alg));
	}

	len = i2d_PUBKEY(k->pkey, &der);

	if (len <= 0) {
		uc_crypto_raise_openssl(vm, "i2d_PUBKEY");
		return NULL;
	}

	if (!EVP_Digest(der, (size_t)len, out, &outlen, md, NULL)) {
		OPENSSL_free(der);
		uc_crypto_raise_openssl(vm, "EVP_Digest");
		return NULL;
	}

	OPENSSL_free(der);

	return uc_crypto_hex_encode(out, outlen);
}

static const uc_function_list_t key_fns[] = {
	{ "type",		uc_crypto_key_type },
	{ "export",		uc_crypto_key_export },
	{ "publicKey",	uc_crypto_key_public },
	{ "equals",		uc_crypto_key_equals },
	{ "details",	uc_crypto_key_details },
	{ "fingerprint",uc_crypto_key_fingerprint },
};

/**
 * Loads a private key from a PEM string or options object.
 *
 * The object form accepts `key` (or `pem`), an optional `passphrase`, and an
 * optional `format` or `type` of `der` for DER-encoded input.
 *
 * @function module:crypto#createPrivateKey
 *
 * @param {string|object} key
 * The PEM encoded private key or an options object.
 *
 * @returns {module:crypto.Key}
 * The private key object.
 */
static uc_value_t *
uc_crypto_create_private_key(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *arg = uc_fn_arg(0);
	uc_value_t *pemval = NULL, *passval = NULL;
	const char *pem, *pass = NULL;
	size_t len;
	EVP_PKEY *pkey = NULL;
	BIO *bio;

	if (ucv_type(arg) == UC_RESOURCE) {
		uc_key_t *k = ucv_resource_data(arg, "crypto.Key");

		if (!k || !k->is_private)
			crypto_raise(vm, "Argument is not a private key");

		pkey = EVP_PKEY_dup(k->pkey);

		if (!pkey) {
			uc_crypto_raise_openssl(vm, "EVP_PKEY_dup");
			return NULL;
		}

		return uc_crypto_key_wrap(vm, pkey, true);
	}

	if (ucv_type(arg) == UC_STRING) {
		pem = ucv_string_get(arg);
		len = ucv_string_length(arg);
	}
	else if (ucv_type(arg) == UC_OBJECT) {
		uc_value_t *formatval;

		pemval = uc_crypto_object_pem(arg, &len);
		passval = uc_crypto_object_passphrase(arg);

		if (!pemval)
			crypto_type_raise(vm, "Key object requires a 'key' or 'pem' string");

		pem = ucv_string_get(pemval);

		if (passval)
			pass = ucv_string_get(passval);

		formatval = uc_crypto_get_string(arg, "format");

		if (!formatval)
			formatval = uc_crypto_get_string(arg, "type");

		if (formatval && !strcasecmp(ucv_string_get(formatval), "der")) {
			const unsigned char *p = (const unsigned char *)pem;
			EVP_PKEY *pkey = d2i_AutoPrivateKey(NULL, &p, (long)len);

			if (!pkey) {
				uc_crypto_raise_openssl(vm, "Unable to parse DER private key");
				return NULL;
			}

			return uc_crypto_key_wrap(vm, pkey, true);
		}
	}
	else {
		crypto_type_raise(vm, "Key must be a PEM string or options object");
	}

	bio = BIO_new_mem_buf(pem, (int)len);

	if (!bio) {
		uc_crypto_raise_openssl(vm, "BIO_new_mem_buf");
		return NULL;
	}

	pkey = PEM_read_bio_PrivateKey(bio, NULL, uc_crypto_pem_pass_cb,
	                               (void *)pass);
	BIO_free(bio);

	if (!pkey) {
		uc_crypto_raise_openssl(vm, "Unable to parse private key");
		return NULL;
	}

	return uc_crypto_key_wrap(vm, pkey, true);
}

/**
 * Loads a public key from a PEM string, options object or private key.
 *
 * The object form accepts `key` (or `pem`) and an optional `format` or `type`
 * of `der`. A certificate resource is also accepted.
 *
 * The returned key always contains public key material only, even when a
 * private key is passed in.
 *
 * @function module:crypto#createPublicKey
 *
 * @param {string|object|module:crypto.Key|module:crypto.Certificate} key
 * The public key source.
 *
 * @returns {module:crypto.Key}
 * The public key object.
 */
static uc_value_t *
uc_crypto_create_public_key(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *arg = uc_fn_arg(0);
	EVP_PKEY *pkey = NULL, *pub;

	if (ucv_type(arg) == UC_RESOURCE) {
		uc_key_t *k = ucv_resource_data(arg, "crypto.Key");

		if (k) {
			pkey = uc_crypto_public_pkey(k->pkey);

			if (!pkey) {
				uc_crypto_raise_openssl(vm, "Unable to extract public key");
				return NULL;
			}

			return uc_crypto_key_wrap(vm, pkey, false);
		}

		uc_cert_t *cert = ucv_resource_data(arg, "crypto.Certificate");

		if (cert) {
			pkey = X509_get_pubkey(cert->cert);

			if (!pkey) {
				uc_crypto_raise_openssl(vm, "X509_get_pubkey");
				return NULL;
			}

			return uc_crypto_key_wrap(vm, pkey, false);
		}

		crypto_type_raise(vm, "Argument is not a key or certificate");
	}

	bool owned;

	if (!uc_crypto_get_pkey(vm, arg, false, &pkey, &owned))
		return NULL;

	if (!owned) {
		/* the key belongs to somebody else, make an owned copy of it */
		pkey = uc_crypto_public_pkey(pkey);

		if (!pkey) {
			uc_crypto_raise_openssl(vm, "Unable to extract public key");
			return NULL;
		}

		return uc_crypto_key_wrap(vm, pkey, false);
	}

	/* we own the parsed key; replace it with its public-only counterpart */
	pub = uc_crypto_public_pkey(pkey);
	EVP_PKEY_free(pkey);

	if (!pub) {
		uc_crypto_raise_openssl(vm, "Unable to extract public key");
		return NULL;
	}

	return uc_crypto_key_wrap(vm, pub, false);
}

/**
 * Generates a finite field (DH or DSA) private key.
 *
 * Since OpenSSL 3 the public parameters of finite field keys must be
 * generated first through EVP_PKEY_paramgen(); calling EVP_PKEY_keygen() on
 * a freshly created context fails with a provider keymgmt error otherwise.
 * DH keys using a named group are exempt from this since their parameters
 * are predefined.
 */
static EVP_PKEY *
uc_crypto_generate_ffc_pkey(uc_vm_t *vm, const char *name, uc_value_t *options)
{
	bool is_dh = (strcasecmp(name, "DH") == 0);
	uc_value_t *arg = ucv_object_get(options, "modulusLength", NULL);
	uc_value_t *alt = ucv_object_get(options, "bits", NULL);
	uc_value_t *group = ucv_object_get(options, "namedGroup", NULL);
	uc_value_t *genarg = ucv_object_get(options, "generator", NULL);
	EVP_PKEY_CTX *ctx, *kctx;
	EVP_PKEY *params = NULL, *pkey = NULL;
	const char *groupname = NULL;
	int bits = 2048;
	int generator = 2;

	if (ucv_type(arg) != UC_INTEGER && ucv_type(alt) == UC_INTEGER)
		arg = alt;

	if (ucv_type(arg) == UC_INTEGER)
		bits = (int)ucv_int64_get(arg);

	if (ucv_type(genarg) == UC_INTEGER)
		generator = (int)ucv_int64_get(genarg);

	if (ucv_type(group) == UC_STRING) {
		groupname = ucv_string_get(group);
	}
	else if (ucv_type(arg) == UC_INTEGER) {
		/* an explicit key size asks for freshly generated parameters */
		if (is_dh) {
			if (bits < 256 || bits > 16384)
				crypto_raise(vm, "DH key size must be between 256 and 16384 bits");

			if (generator < 2)
				crypto_raise(vm, "DH generator must be 2 or larger");
		}
		else if (bits < 1024 || bits > 3072) {
			crypto_raise(vm, "DSA key size must be between 1024 and 3072 bits");
		}
	}
	else if (is_dh) {
		/* fall back to the predefined RFC 7919 group */
		groupname = "ffdhe2048";
	}

	if (groupname) {
		ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);

		if (!ctx) {
			uc_crypto_raise_openssl(vm, "EVP_PKEY_CTX_new_from_name");
			return NULL;
		}

		if (EVP_PKEY_keygen_init(ctx) <= 0 ||
		    EVP_PKEY_CTX_set_group_name(ctx, groupname) <= 0 ||
		    EVP_PKEY_keygen(ctx, &pkey) <= 0) {
			EVP_PKEY_CTX_free(ctx);
			uc_crypto_raise_openssl(vm, "DH key generation");
			return NULL;
		}

		EVP_PKEY_CTX_free(ctx);

		return pkey;
	}

	ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);

	if (!ctx) {
		uc_crypto_raise_openssl(vm, "EVP_PKEY_CTX_new_from_name");
		return NULL;
	}

	if (EVP_PKEY_paramgen_init(ctx) <= 0 ||
	    (is_dh && (EVP_PKEY_CTX_set_dh_paramgen_prime_len(ctx, bits) <= 0 ||
	               EVP_PKEY_CTX_set_dh_paramgen_generator(ctx, generator) <= 0)) ||
	    (!is_dh && EVP_PKEY_CTX_set_dsa_paramgen_bits(ctx, bits) <= 0) ||
	    EVP_PKEY_paramgen(ctx, &params) <= 0) {
		EVP_PKEY_CTX_free(ctx);
		uc_crypto_raise_openssl(vm, is_dh ? "DH key parameter setup" : "DSA key parameter setup");
		return NULL;
	}

	EVP_PKEY_CTX_free(ctx);

	kctx = EVP_PKEY_CTX_new(params, NULL);

	if (!kctx) {
		EVP_PKEY_free(params);
		uc_crypto_raise_openssl(vm, "EVP_PKEY_CTX_new");
		return NULL;
	}

	if (EVP_PKEY_keygen_init(kctx) <= 0 ||
	    EVP_PKEY_keygen(kctx, &pkey) <= 0) {
		EVP_PKEY_CTX_free(kctx);
		EVP_PKEY_free(params);
		uc_crypto_raise_openssl(vm, "EVP_PKEY_keygen");
		return NULL;
	}

	EVP_PKEY_CTX_free(kctx);
	EVP_PKEY_free(params);

	return pkey;
}

static EVP_PKEY *
uc_crypto_generate_pkey(uc_vm_t *vm, const char *type, uc_value_t *options)
{
	const char *name = uc_crypto_key_type_name(type);
	EVP_PKEY_CTX *ctx;
	EVP_PKEY *pkey = NULL;

	if (!name)
		crypto_raise(vm, "Unsupported key type '%s'", type);

	/* finite field algorithms need a separate parameter generation step */
	if (!strcasecmp(name, "DH") || !strcasecmp(name, "DSA"))
		return uc_crypto_generate_ffc_pkey(vm, name, options);

	ctx = EVP_PKEY_CTX_new_from_name(NULL, name, NULL);

	if (!ctx) {
		uc_crypto_raise_openssl(vm, "EVP_PKEY_CTX_new_from_name");
		return NULL;
	}

	if (EVP_PKEY_keygen_init(ctx) <= 0) {
		EVP_PKEY_CTX_free(ctx);
		uc_crypto_raise_openssl(vm, "EVP_PKEY_keygen_init");
		return NULL;
	}

	if (!strcasecmp(name, "RSA")) {
		int bits = 2048;
		uc_value_t *b = ucv_object_get(options, "modulusLength", NULL);

		if (ucv_type(b) == UC_INTEGER)
			bits = (int)ucv_int64_get(b);

		if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0) {
			EVP_PKEY_CTX_free(ctx);
			uc_crypto_raise_openssl(vm, "EVP_PKEY_CTX_set_rsa_keygen_bits");
			return NULL;
		}
	}
	else if (!strcasecmp(name, "EC")) {
		const char *curve = "prime256v1";
		uc_value_t *c = ucv_object_get(options, "namedCurve", NULL);

		if (!c || ucv_type(c) != UC_STRING)
			c = ucv_object_get(options, "curve", NULL);

		if (ucv_type(c) == UC_STRING)
			curve = ucv_string_get(c);

		/* the provider group name API accepts curve names, aliases and OIDs */
		if (EVP_PKEY_CTX_set_group_name(ctx, curve) <= 0) {
			EVP_PKEY_CTX_free(ctx);
			ERR_clear_error();
			crypto_raise(vm, "Unknown elliptic curve '%s'", curve);

			return NULL;
		}
	}

	if (EVP_PKEY_keygen(ctx, &pkey) <= 0) {
		EVP_PKEY_CTX_free(ctx);
		uc_crypto_raise_openssl(vm, "EVP_PKEY_keygen");
		return NULL;
	}

	EVP_PKEY_CTX_free(ctx);

	return pkey;
}

/**
 * Generates an asymmetric key pair.
 *
 * Supported types are `rsa`, `ec`, `ed25519`, `ed448`, `x25519`, `x448`,
 * `dsa` and `dh`.  For RSA the options object accepts `modulusLength`
 * (default `2048`); for EC it accepts `namedCurve` (default `prime256v1`);
 * for DH it accepts `namedGroup` (default `ffdhe2048`) or `modulusLength`
 * (256 - 16384) together with `generator` (default `2`); for DSA it accepts
 * `modulusLength` or `bits` (1024 - 3072, default `2048`).
 *
 * Specifying a key size for DH or DSA makes OpenSSL generate a fresh set of
 * group parameters which can take considerable time for large key sizes.
 * Predefined DH groups are used when `namedGroup` is given or when no key
 * size was requested at all.
 *
 * @function module:crypto#generateKeyPair
 *
 * @param {string} type
 * The key type.
 *
 * @param {object} [options]
 * Key generation options.
 *
 * @returns {object}
 * An object with `publicKey` and `privateKey` members.
 *
 * @example
 * let pair = crypto.generateKeyPair('ec', { namedCurve: 'prime256v1' });
 * printf('%s\n', pair.publicKey.export());
 */
static uc_value_t *
uc_crypto_generate_key_pair(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *type = uc_fn_arg(0);
	uc_value_t *options = uc_fn_arg(1);
	EVP_PKEY *pkey, *pub;
	uc_value_t *rv;

	if (ucv_type(type) != UC_STRING)
		crypto_type_raise(vm, "Key type must be a string");

	pkey = uc_crypto_generate_pkey(vm, ucv_string_get(type), options);

	if (!pkey)
		return NULL;

	pub = uc_crypto_public_pkey(pkey);

	if (!pub) {
		EVP_PKEY_free(pkey);
		uc_crypto_raise_openssl(vm, "Unable to extract public key");
		return NULL;
	}

	rv = ucv_object_new(vm);

	ucv_object_add(rv, "privateKey", uc_crypto_key_wrap(vm, pkey, true));
	ucv_object_add(rv, "publicKey", uc_crypto_key_wrap(vm, pub, false));

	return rv;
}

/**
 * Generates a single asymmetric key.
 *
 * This is a convenience wrapper around `generateKeyPair()` which returns
 * only the private key.
 *
 * @function module:crypto#generateKey
 *
 * @param {string} type
 * The key type.
 *
 * @param {object} [options]
 * Key generation options.
 *
 * @returns {module:crypto.Key}
 * The generated private key.
 */
static uc_value_t *
uc_crypto_generate_key(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *type = uc_fn_arg(0);
	uc_value_t *options = uc_fn_arg(1);
	EVP_PKEY *pkey;

	if (ucv_type(type) != UC_STRING)
		crypto_type_raise(vm, "Key type must be a string");

	if (!uc_crypto_key_type_name(ucv_string_get(type)))
		crypto_raise(vm, "Symmetric key generation is not supported; use random()");

	pkey = uc_crypto_generate_pkey(vm, ucv_string_get(type), options);

	if (!pkey)
		return NULL;

	return uc_crypto_key_wrap(vm, pkey, true);
}

/* === SECTION MARKER === */

/* -------------------------------------------------------------------------
 * Asymmetric signatures (Node.js createSign/createVerify)
 * ---------------------------------------------------------------------- */

/**
 * Represents a streaming signer.
 *
 * @class module:crypto.Sign
 * @hideconstructor
 */
typedef struct {
	EVP_MD_CTX *ctx;
	const EVP_MD *md;
	uc_stringbuf_t *buf;
	bool finalized;
} uc_sign_t;

/**
 * Represents a streaming verifier.
 *
 * @class module:crypto.Verify
 * @hideconstructor
 */
typedef struct {
	EVP_MD_CTX *ctx;
	const EVP_MD *md;
	uc_stringbuf_t *buf;
	bool finalized;
} uc_verify_t;

static void
uc_crypto_sign_destroy(void *ud)
{
	uc_sign_t *s = ud;

	if (s) {
		if (s->buf) {
			uc_value_t *v = ucv_stringbuf_finish(s->buf);
			ucv_put(v);
		}

		EVP_MD_CTX_free(s->ctx);
		free(s);
	}
}

static void
uc_crypto_verify_destroy(void *ud)
{
	uc_verify_t *v = ud;

	if (v) {
		if (v->buf) {
			uc_value_t *s = ucv_stringbuf_finish(v->buf);
			ucv_put(s);
		}

		EVP_MD_CTX_free(v->ctx);
		free(v);
	}
}

static const EVP_MD *
uc_crypto_sign_digest(const char *name)
{
	if (!strncasecmp(name, "RSA-", 4))
		name += 4;

	return uc_crypto_digest(name);
}

/* EdDSA keys carry their own digest, which no caller may choose. */
static bool
uc_crypto_check_sign_digest(uc_vm_t *vm, EVP_PKEY *pkey, const EVP_MD *md)
{
	int id = EVP_PKEY_get_base_id(pkey);

	if (md && (id == EVP_PKEY_ED25519 || id == EVP_PKEY_ED448)) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
		                      "%s keys sign with their own digest, pass null for it",
		                      uc_crypto_pkey_type_name(id));

		return false;
	}

	return true;
}

/**
 * Updates the signer with the given data.
 *
 * @function module:crypto.Sign#update
 *
 * @param {string} data
 * The data to sign.
 *
 * @param {string} [encoding]
 * The encoding of `data` (`binary` by default).
 *
 * @returns {module:crypto.Sign}
 * The signer object itself.
 */
static uc_value_t *
uc_crypto_sign_update(uc_vm_t *vm, size_t nargs)
{
	uc_sign_t *s = uc_fn_thisval("crypto.Sign");
	const unsigned char *buf;
	unsigned char *tofree;
	size_t len;

	if (!s)
		crypto_raise(vm, "Invalid signer object");

	if (s->finalized)
		crypto_raise(vm, "Signer has already been finalized");

	if (!uc_crypto_decode(vm, uc_fn_arg(0), uc_fn_arg(1), "binary",
	                      &buf, &len, &tofree))
		return NULL;

	ucv_stringbuf_addstr(s->buf, (const char *)buf, len);

	free(tofree);

	return ucv_get(_uc_fn_this_res(vm));
}

/**
 * Signs the accumulated data and returns the signature.
 *
 * The key argument may be a `Key` resource, a PEM string or an options
 * object.  The optional encoding controls the signature output (`hex` by
 * default, `binary` or `base64`).
 *
 * @function module:crypto.Sign#sign
 *
 * @param {module:crypto.Key|string|object} key
 * The signing key.
 *
 * @param {string} [encoding]
 * The signature encoding.
 *
 * @returns {string}
 * The signature.
 */
static uc_value_t *
uc_crypto_sign_final(uc_vm_t *vm, size_t nargs)
{
	uc_sign_t *s = uc_fn_thisval("crypto.Sign");
	EVP_PKEY *pkey;
	bool owned;
	unsigned char *sig = NULL;
	size_t siglen = 0;
	uc_value_t *rv = NULL;
	uc_value_t *msg = NULL;

	if (!s)
		crypto_raise(vm, "Invalid signer object");

	if (s->finalized)
		crypto_raise(vm, "Signer has already been finalized");

	if (!uc_crypto_get_pkey(vm, uc_fn_arg(0), true, &pkey, &owned))
		return NULL;

	if (!uc_crypto_check_sign_digest(vm, pkey, s->md)) {
		if (owned)
			EVP_PKEY_free(pkey);

		return NULL;
	}

	if (!EVP_DigestSignInit(s->ctx, NULL, s->md, NULL, pkey)) {
		if (owned)
			EVP_PKEY_free(pkey);

		uc_crypto_raise_openssl(vm, "EVP_DigestSignInit");
		return NULL;
	}

	if (s->md) {
		msg = ucv_stringbuf_finish(s->buf);
		s->buf = NULL;

		if (!EVP_DigestSignUpdate(s->ctx, (const unsigned char *)ucv_string_get(msg),
		                          ucv_string_length(msg))) {
			ucv_put(msg);
			if (owned)
				EVP_PKEY_free(pkey);

			uc_crypto_raise_openssl(vm, "EVP_DigestSignUpdate");
			return NULL;
		}

		if (!EVP_DigestSignFinal(s->ctx, NULL, &siglen)) {
			ucv_put(msg);
			if (owned)
				EVP_PKEY_free(pkey);

			uc_crypto_raise_openssl(vm, "EVP_DigestSignFinal");
			return NULL;
		}

		sig = xalloc(siglen + 1);

		if (!EVP_DigestSignFinal(s->ctx, sig, &siglen)) {
			free(sig);
			ucv_put(msg);
			if (owned)
				EVP_PKEY_free(pkey);

			uc_crypto_raise_openssl(vm, "EVP_DigestSignFinal");
			return NULL;
		}

		ucv_put(msg);
	}
	else {
		msg = ucv_stringbuf_finish(s->buf);
		s->buf = NULL;

		if (!EVP_DigestSign(s->ctx, NULL, &siglen,
		                    (const unsigned char *)ucv_string_get(msg),
		                    ucv_string_length(msg))) {
			ucv_put(msg);
			if (owned)
				EVP_PKEY_free(pkey);

			uc_crypto_raise_openssl(vm, "EVP_DigestSign");
			return NULL;
		}

		sig = xalloc(siglen + 1);

		if (!EVP_DigestSign(s->ctx, sig, &siglen,
		                    (const unsigned char *)ucv_string_get(msg),
		                    ucv_string_length(msg))) {
			free(sig);
			ucv_put(msg);
			if (owned)
				EVP_PKEY_free(pkey);

			uc_crypto_raise_openssl(vm, "EVP_DigestSign");
			return NULL;
		}

		ucv_put(msg);
	}

	if (owned)
		EVP_PKEY_free(pkey);

	s->finalized = true;

	rv = uc_crypto_encode(vm, sig, siglen, uc_fn_arg(1), "hex");

	free(sig);

	return rv;
}

static const uc_function_list_t sign_fns[] = {
	{ "update",	uc_crypto_sign_update },
	{ "sign",	uc_crypto_sign_final },
};

/**
 * Updates the verifier with the given data.
 *
 * @function module:crypto.Verify#update
 *
 * @param {string} data
 * The data to verify.
 *
 * @param {string} [encoding]
 * The encoding of `data` (`binary` by default).
 *
 * @returns {module:crypto.Verify}
 * The verifier object itself.
 */
static uc_value_t *
uc_crypto_verify_update(uc_vm_t *vm, size_t nargs)
{
	uc_verify_t *v = uc_fn_thisval("crypto.Verify");
	const unsigned char *buf;
	unsigned char *tofree;
	size_t len;

	if (!v)
		crypto_raise(vm, "Invalid verifier object");

	if (v->finalized)
		crypto_raise(vm, "Verifier has already been finalized");

	if (!uc_crypto_decode(vm, uc_fn_arg(0), uc_fn_arg(1), "binary",
	                      &buf, &len, &tofree))
		return NULL;

	ucv_stringbuf_addstr(v->buf, (const char *)buf, len);

	free(tofree);

	return ucv_get(_uc_fn_this_res(vm));
}

/**
 * Verifies a signature over the accumulated data.
 *
 * @function module:crypto.Verify#verify
 *
 * @param {module:crypto.Key|string|object} key
 * The verification key.
 *
 * @param {string} signature
 * The signature to verify.
 *
 * @param {string} [encoding]
 * The encoding of `signature` (`hex` by default, `binary` or `base64`).
 *
 * @returns {boolean}
 * Whether the signature is valid.
 */
static uc_value_t *
uc_crypto_verify_final(uc_vm_t *vm, size_t nargs)
{
	uc_verify_t *v = uc_fn_thisval("crypto.Verify");
	EVP_PKEY *pkey;
	bool owned;
	const unsigned char *sig;
	unsigned char *tofree;
	size_t siglen;
	uc_value_t *msg = NULL;
	int rc;

	if (!v)
		crypto_raise(vm, "Invalid verifier object");

	if (v->finalized)
		crypto_raise(vm, "Verifier has already been finalized");

	if (!uc_crypto_get_pkey(vm, uc_fn_arg(0), false, &pkey, &owned))
		return NULL;

	if (!uc_crypto_check_sign_digest(vm, pkey, v->md)) {
		if (owned)
			EVP_PKEY_free(pkey);

		return NULL;
	}

	if (!uc_crypto_decode(vm, uc_fn_arg(1), uc_fn_arg(2), "hex",
	                      &sig, &siglen, &tofree)) {
		if (owned)
			EVP_PKEY_free(pkey);

		return NULL;
	}

	if (!EVP_DigestVerifyInit(v->ctx, NULL, v->md, NULL, pkey)) {
		free(tofree);
		if (owned)
			EVP_PKEY_free(pkey);

		uc_crypto_raise_openssl(vm, "EVP_DigestVerifyInit");
		return NULL;
	}

	if (v->md) {
		msg = ucv_stringbuf_finish(v->buf);
		v->buf = NULL;

		if (!EVP_DigestVerifyUpdate(v->ctx, (const unsigned char *)ucv_string_get(msg),
		                            ucv_string_length(msg))) {
			ucv_put(msg);
			free(tofree);
			if (owned)
				EVP_PKEY_free(pkey);

			uc_crypto_raise_openssl(vm, "EVP_DigestVerifyUpdate");
			return NULL;
		}

		rc = EVP_DigestVerifyFinal(v->ctx, sig, siglen);
		ucv_put(msg);
	}
	else {
		msg = ucv_stringbuf_finish(v->buf);
		v->buf = NULL;

		rc = EVP_DigestVerify(v->ctx, sig, siglen,
		                      (const unsigned char *)ucv_string_get(msg),
		                      ucv_string_length(msg));

		ucv_put(msg);
	}

	free(tofree);
	if (owned)
		EVP_PKEY_free(pkey);

	if (rc < 0) {
		uc_crypto_raise_openssl(vm, "Signature verification");
		return NULL;
	}

	v->finalized = true;

	return ucv_boolean_new(rc == 1);
}

static const uc_function_list_t verify_fns[] = {
	{ "update",	uc_crypto_verify_update },
	{ "verify",	uc_crypto_verify_final },
};

static uc_value_t *
uc_crypto_sign_new(uc_vm_t *vm, size_t nargs, bool verify)
{
	uc_value_t *alg = uc_fn_arg(0);
	const EVP_MD *md = NULL;
	EVP_MD_CTX *ctx;

	if (ucv_type(alg) == UC_STRING) {
		const char *name = ucv_string_get(alg);

		if (strcasecmp(name, "null") && strcasecmp(name, "none")) {
			md = uc_crypto_sign_digest(name);

			if (!md)
				crypto_raise(vm, "Unknown digest algorithm '%s'", name);
		}
	}
	else if (alg != NULL && ucv_type(alg) != UC_NULL) {
		crypto_type_raise(vm, "Signature algorithm must be a string or null");
	}

	ctx = EVP_MD_CTX_new();

	if (!ctx) {
		uc_crypto_raise_openssl(vm, "EVP_MD_CTX_new");
		return NULL;
	}

	if (verify) {
		uc_verify_t *v = xalloc(sizeof(*v));

		v->ctx = ctx;
		v->md = md;
		v->finalized = false;
		v->buf = ucv_stringbuf_new();

		return ucv_resource_new(verify_type, v);
	}

	uc_sign_t *s = xalloc(sizeof(*s));

	s->ctx = ctx;
	s->md = md;
	s->finalized = false;
	s->buf = ucv_stringbuf_new();

	return ucv_resource_new(sign_type, s);
}

/**
 * Creates a streaming signer.
 *
 * The algorithm is an OpenSSL digest name (`sha256`, `sha512`, …).  Pass
 * `null` or `none` for one-shot algorithms such as Ed25519.
 *
 * @function module:crypto#createSign
 *
 * @param {?string} algorithm
 * The signature digest algorithm.
 *
 * @returns {module:crypto.Sign}
 * A new signer object.
 *
 * @example
 * let s = crypto.createSign('sha256');
 * s.update('message');
 * let sig = s.sign(privateKey, 'hex');
 */
static uc_value_t *
uc_crypto_create_sign(uc_vm_t *vm, size_t nargs)
{
	return uc_crypto_sign_new(vm, nargs, false);
}

/**
 * Creates a streaming verifier.
 *
 * @function module:crypto#createVerify
 *
 * @param {?string} algorithm
 * The signature digest algorithm.
 *
 * @returns {module:crypto.Verify}
 * A new verifier object.
 */
static uc_value_t *
uc_crypto_create_verify(uc_vm_t *vm, size_t nargs)
{
	return uc_crypto_sign_new(vm, nargs, true);
}

/* === SECTION MARKER === */

/* -------------------------------------------------------------------------
 * X.509 certificates (Node.js X509Certificate)
 * ---------------------------------------------------------------------- */

static void
uc_crypto_cert_destroy(void *ud)
{
	uc_cert_t *c = ud;

	if (c) {
		X509_free(c->cert);
		free(c);
	}
}

static char *
uc_crypto_x509_name_string(X509_NAME *name)
{
	BIO *bio = BIO_new(BIO_s_mem());
	char *data, *out;
	long len;

	if (!bio)
		return NULL;

	X509_NAME_print_ex(bio, name, 0, XN_FLAG_RFC2253);

	len = BIO_get_mem_data(bio, &data);
	out = xalloc((size_t)len + 1);
	memcpy(out, data, (size_t)len);
	out[len] = '\0';

	BIO_free(bio);

	return out;
}

static char *
uc_crypto_asn1_time_string(const ASN1_TIME *time)
{
	BIO *bio = BIO_new(BIO_s_mem());
	char *data, *out;
	long len;

	if (!bio)
		return NULL;

	ASN1_TIME_print(bio, time);

	len = BIO_get_mem_data(bio, &data);
	out = xalloc((size_t)len + 1);
	memcpy(out, data, (size_t)len);
	out[len] = '\0';

	BIO_free(bio);

	return out;
}

static char *
uc_crypto_asn1_integer_string(const ASN1_INTEGER *integer)
{
	BIO *bio = BIO_new(BIO_s_mem());
	char *data, *out;
	long len;

	if (!bio)
		return NULL;

	i2a_ASN1_INTEGER(bio, integer);

	len = BIO_get_mem_data(bio, &data);
	out = xalloc((size_t)len + 1);
	memcpy(out, data, (size_t)len);
	out[len] = '\0';

	BIO_free(bio);

	return out;
}

static uc_value_t *
uc_crypto_cert_name(uc_vm_t *vm, size_t nargs, bool issuer)
{
	uc_cert_t *c = uc_fn_thisval("crypto.Certificate");
	char *str;
	uc_value_t *rv;

	if (!c)
		crypto_raise(vm, "Invalid certificate object");

	str = uc_crypto_x509_name_string(issuer
		? X509_get_issuer_name(c->cert)
		: X509_get_subject_name(c->cert));

	if (!str) {
		uc_crypto_raise_openssl(vm, "X509_NAME_print_ex");
		return NULL;
	}

	rv = ucv_string_new(str);
	free(str);

	return rv;
}

/**
 * Returns the X.509v3 extensions of the certificate.
 *
 * Each entry has a `name`, a `critical` flag and a human readable `value` as
 * rendered by OpenSSL.  An extension which OpenSSL does not know is returned
 * with its object identifier as name and its contents as hex string.
 *
 * @function module:crypto.Certificate#extensions
 *
 * @returns {array}
 * An array of extension objects.
 *
 * @example
 * let cert = crypto.parseCertificate(fs.readfile('server.pem'));
 *
 * for (let ext in cert.extensions())
 * 	printf('%s%s = %s\n', ext.critical ? 'critical ' : '', ext.name, ext.value);
 */
static uc_value_t *
uc_crypto_cert_ext_list(uc_vm_t *vm, size_t nargs)
{
	uc_cert_t *c = uc_fn_thisval("crypto.Certificate");
	STACK_OF(X509_EXTENSION) *exts;
	uc_value_t *rv, *item;
	int i;

	if (!c)
		crypto_raise(vm, "Invalid certificate object");

	rv = ucv_array_new(vm);
	exts = (STACK_OF(X509_EXTENSION) *)X509_get0_extensions(c->cert);

	for (i = 0; exts && i < sk_X509_EXTENSION_num(exts); i++) {
		X509_EXTENSION *ext = sk_X509_EXTENSION_value(exts, i);
		const ASN1_OBJECT *obj = X509_EXTENSION_get_object(ext);
		int nid = OBJ_obj2nid(obj);
		const char *lname = (nid != NID_undef) ? OBJ_nid2ln(nid) : NULL;
		char oid[128];
		BIO *bio;

		item = ucv_object_new(vm);

		if (lname && isprint((unsigned char)lname[0])) {
			ucv_object_add(item, "name", ucv_string_new(lname));
		}
		else {
			OBJ_obj2txt(oid, sizeof(oid), obj, 1);
			ucv_object_add(item, "name", ucv_string_new(oid));
		}

		ucv_object_add(item, "critical", ucv_boolean_new(X509_EXTENSION_get_critical(ext)));

		bio = BIO_new(BIO_s_mem());

		if (!bio) {
			ucv_array_push(rv, item);

			continue;
		}

		if (X509V3_EXT_print(bio, ext, 0, 0) > 0) {
			char *data;
			long len = BIO_get_mem_data(bio, &data);

			ucv_object_add(item, "value", ucv_string_new_length(data, (size_t)(len > 0 ? len : 0)));
		}
		else {
			ASN1_OCTET_STRING *contents = X509_EXTENSION_get_data(ext);

			ucv_object_add(item, "value",
			                 uc_crypto_hex_encode(contents ? ASN1_STRING_get0_data(contents) : NULL,
			                                        contents ? (size_t)ASN1_STRING_length(contents) : 0));
		}

		BIO_free(bio);

		ucv_array_push(rv, item);
	}

	return rv;
}

/**
 * Returns the certificate subject in RFC 2253 form.
 *
 * @function module:crypto.Certificate#subject
 *
 * @returns {string}
 * The subject distinguished name.
 */
static uc_value_t *
uc_crypto_cert_subject(uc_vm_t *vm, size_t nargs)
{
	return uc_crypto_cert_name(vm, nargs, false);
}

/**
 * Returns the certificate issuer in RFC 2253 form.
 *
 * @function module:crypto.Certificate#issuer
 *
 * @returns {string}
 * The issuer distinguished name.
 */
static uc_value_t *
uc_crypto_cert_issuer(uc_vm_t *vm, size_t nargs)
{
	return uc_crypto_cert_name(vm, nargs, true);
}

/**
 * Returns the certificate serial number as a hexadecimal string.
 *
 * @function module:crypto.Certificate#serialNumber
 *
 * @returns {string}
 * The serial number.
 */
static uc_value_t *
uc_crypto_cert_serial(uc_vm_t *vm, size_t nargs)
{
	uc_cert_t *c = uc_fn_thisval("crypto.Certificate");
	char *str;
	uc_value_t *rv;

	if (!c)
		crypto_raise(vm, "Invalid certificate object");

	str = uc_crypto_asn1_integer_string(X509_get_serialNumber(c->cert));

	if (!str) {
		uc_crypto_raise_openssl(vm, "i2a_ASN1_INTEGER");
		return NULL;
	}

	rv = ucv_string_new(str);
	free(str);

	return rv;
}

static uc_value_t *
uc_crypto_cert_validity(uc_vm_t *vm, size_t nargs, bool not_before)
{
	uc_cert_t *c = uc_fn_thisval("crypto.Certificate");
	char *str;
	uc_value_t *rv;

	if (!c)
		crypto_raise(vm, "Invalid certificate object");

	str = uc_crypto_asn1_time_string(not_before
		? X509_get0_notBefore(c->cert)
		: X509_get0_notAfter(c->cert));

	if (!str) {
		uc_crypto_raise_openssl(vm, "ASN1_TIME_print");
		return NULL;
	}

	rv = ucv_string_new(str);
	free(str);

	return rv;
}

/**
 * Returns the certificate's `notBefore` timestamp.
 *
 * @function module:crypto.Certificate#validFrom
 *
 * @returns {string}
 * The validity start time.
 */
static uc_value_t *
uc_crypto_cert_valid_from(uc_vm_t *vm, size_t nargs)
{
	return uc_crypto_cert_validity(vm, nargs, true);
}

/**
 * Returns the certificate's `notAfter` timestamp.
 *
 * @function module:crypto.Certificate#validTo
 *
 * @returns {string}
 * The validity end time.
 */
static uc_value_t *
uc_crypto_cert_valid_to(uc_vm_t *vm, size_t nargs)
{
	return uc_crypto_cert_validity(vm, nargs, false);
}

/**
 * Returns a certificate fingerprint.
 *
 * @function module:crypto.Certificate#fingerprint
 *
 * @param {string} [digest]
 * The digest algorithm, `sha256` by default.
 *
 * @returns {string}
 * The hexadecimal fingerprint.
 */
static uc_value_t *
uc_crypto_cert_fingerprint(uc_vm_t *vm, size_t nargs)
{
	uc_cert_t *c = uc_fn_thisval("crypto.Certificate");
	uc_value_t *alg = uc_fn_arg(0);
	const EVP_MD *md = EVP_sha256();
	unsigned char out[EVP_MAX_MD_SIZE];
	unsigned int outlen = 0;

	if (!c)
		crypto_raise(vm, "Invalid certificate object");

	if (ucv_type(alg) == UC_STRING) {
		md = uc_crypto_digest(ucv_string_get(alg));

		if (!md)
			crypto_raise(vm, "Unknown digest algorithm '%s'", ucv_string_get(alg));
	}

	if (!X509_digest(c->cert, md, out, &outlen)) {
		uc_crypto_raise_openssl(vm, "X509_digest");
		return NULL;
	}

	return uc_crypto_hex_encode(out, outlen);
}

/**
 * Returns the certificate's public key.
 *
 * @function module:crypto.Certificate#publicKey
 *
 * @returns {module:crypto.Key}
 * The public key object.
 */
static uc_value_t *
uc_crypto_cert_public_key(uc_vm_t *vm, size_t nargs)
{
	uc_cert_t *c = uc_fn_thisval("crypto.Certificate");
	EVP_PKEY *pkey;

	if (!c)
		crypto_raise(vm, "Invalid certificate object");

	pkey = X509_get_pubkey(c->cert);

	if (!pkey) {
		uc_crypto_raise_openssl(vm, "X509_get_pubkey");
		return NULL;
	}

	return uc_crypto_key_wrap(vm, pkey, false);
}

/**
 * Verifies the certificate signature with the given public key.
 *
 * @function module:crypto.Certificate#verify
 *
 * @param {module:crypto.Key|string|object} key
 * The issuer's public key.
 *
 * @returns {boolean}
 * Whether the certificate signature is valid.
 */
static uc_value_t *
uc_crypto_cert_verify(uc_vm_t *vm, size_t nargs)
{
	uc_cert_t *c = uc_fn_thisval("crypto.Certificate");
	EVP_PKEY *pkey;
	bool owned;
	int rc;

	if (!c)
		crypto_raise(vm, "Invalid certificate object");

	if (!uc_crypto_get_pkey(vm, uc_fn_arg(0), false, &pkey, &owned))
		return NULL;

	rc = X509_verify(c->cert, pkey);

	if (owned)
		EVP_PKEY_free(pkey);

	if (rc < 0) {
		uc_crypto_raise_openssl(vm, "X509_verify");
		return NULL;
	}

	return ucv_boolean_new(rc == 1);
}

static uc_value_t *
uc_crypto_cert_check(uc_vm_t *vm, size_t nargs, int mode)
{
	uc_cert_t *c = uc_fn_thisval("crypto.Certificate");
	uc_value_t *arg = uc_fn_arg(0);
	const char *name;
	int rc;

	if (!c)
		crypto_raise(vm, "Invalid certificate object");

	if (ucv_type(arg) != UC_STRING)
		crypto_type_raise(vm, "Name must be a string");

	name = ucv_string_get(arg);

	switch (mode) {
	case 0:
		rc = X509_check_host(c->cert, name, strlen(name), 0, NULL);
		break;

	case 1:
		rc = X509_check_ip_asc(c->cert, name, 0);
		break;

	default:
		rc = X509_check_email(c->cert, name, strlen(name), 0);
		break;
	}

	if (rc < 0) {
		uc_crypto_raise_openssl(vm, "X509_check");
		return NULL;
	}

	return ucv_boolean_new(rc == 1);
}

/**
 * Checks whether the certificate matches a DNS host name.
 *
 * @function module:crypto.Certificate#checkHost
 *
 * @param {string} name
 * The host name.
 *
 * @returns {boolean}
 * Whether the name matches.
 */
static uc_value_t *
uc_crypto_cert_check_host(uc_vm_t *vm, size_t nargs)
{
	return uc_crypto_cert_check(vm, nargs, 0);
}

/**
 * Checks whether the certificate matches an IP address.
 *
 * @function module:crypto.Certificate#checkIP
 *
 * @param {string} address
 * The IP address.
 *
 * @returns {boolean}
 * Whether the address matches.
 */
static uc_value_t *
uc_crypto_cert_check_ip(uc_vm_t *vm, size_t nargs)
{
	return uc_crypto_cert_check(vm, nargs, 1);
}

/**
 * Checks whether the certificate matches an email address.
 *
 * @function module:crypto.Certificate#checkEmail
 *
 * @param {string} email
 * The email address.
 *
 * @returns {boolean}
 * Whether the address matches.
 */
static uc_value_t *
uc_crypto_cert_check_email(uc_vm_t *vm, size_t nargs)
{
	return uc_crypto_cert_check(vm, nargs, 2);
}

/**
 * Returns the certificate as PEM.
 *
 * @function module:crypto.Certificate#toPEM
 *
 * @returns {string}
 * The PEM encoded certificate.
 */
static uc_value_t *
uc_crypto_cert_to_pem(uc_vm_t *vm, size_t nargs)
{
	uc_cert_t *c = uc_fn_thisval("crypto.Certificate");
	BIO *bio;
	char *data;
	long len;
	uc_value_t *rv = NULL;

	if (!c)
		crypto_raise(vm, "Invalid certificate object");

	bio = BIO_new(BIO_s_mem());

	if (!bio) {
		uc_crypto_raise_openssl(vm, "BIO_new");
		return NULL;
	}

	if (!PEM_write_bio_X509(bio, c->cert)) {
		BIO_free(bio);
		uc_crypto_raise_openssl(vm, "PEM_write_bio_X509");
		return NULL;
	}

	len = BIO_get_mem_data(bio, &data);

	if (len > 0)
		rv = ucv_string_new_length(data, (size_t)len);

	BIO_free(bio);

	return rv;
}

static const uc_function_list_t cert_fns[] = {
	{ "subject",		uc_crypto_cert_subject },
	{ "issuer",			uc_crypto_cert_issuer },
	{ "serialNumber",	uc_crypto_cert_serial },
	{ "validFrom",		uc_crypto_cert_valid_from },
	{ "validTo",		uc_crypto_cert_valid_to },
	{ "fingerprint",	uc_crypto_cert_fingerprint },
	{ "publicKey",		uc_crypto_cert_public_key },
	{ "verify",			uc_crypto_cert_verify },
	{ "checkHost",		uc_crypto_cert_check_host },
	{ "checkIP",		uc_crypto_cert_check_ip },
	{ "checkEmail",		uc_crypto_cert_check_email },
	{ "extensions",		uc_crypto_cert_ext_list },
	{ "toPEM",			uc_crypto_cert_to_pem },
};

/**
 * Parses an X.509 certificate from PEM.
 *
 * @function module:crypto#parseCertificate
 *
 * @param {string|object} pem
 * The PEM encoded certificate or an options object with a `pem` member.
 *
 * @returns {module:crypto.Certificate}
 * The parsed certificate.
 *
 * @example
 * let cert = crypto.parseCertificate(pem);
 * printf('subject: %s\n', cert.subject());
 * printf('expires: %s\n', cert.validTo());
 */
static uc_value_t *
uc_crypto_parse_certificate(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *arg = uc_fn_arg(0);
	uc_value_t *pemval = NULL;
	const char *pem;
	size_t len;
	BIO *bio;
	X509 *cert;
	uc_cert_t *c;

	if (ucv_type(arg) == UC_STRING) {
		pem = ucv_string_get(arg);
		len = ucv_string_length(arg);
	}
	else if (ucv_type(arg) == UC_OBJECT) {
		pemval = uc_crypto_object_pem(arg, &len);

		if (!pemval)
			crypto_type_raise(vm, "Certificate object requires a 'pem' string");

		pem = ucv_string_get(pemval);
	}
	else {
		crypto_type_raise(vm, "Certificate must be a PEM string");
	}

	bio = BIO_new_mem_buf(pem, (int)len);

	if (!bio) {
		uc_crypto_raise_openssl(vm, "BIO_new_mem_buf");
		return NULL;
	}

	cert = PEM_read_bio_X509(bio, NULL, NULL, NULL);
	BIO_free(bio);

	if (!cert) {
		uc_crypto_raise_openssl(vm, "Unable to parse certificate");
		return NULL;
	}

	c = xalloc(sizeof(*c));
	c->cert = cert;

	return ucv_resource_new(cert_type, c);
}

/* -------------------------------------------------------------------------
 * X.509 certificate creation
 * ---------------------------------------------------------------------- */

/* Distinguished name fields accepted as shorthands, mapped to the names
 * OpenSSL expects. */
static const char *const uc_crypto_dn_fields[][2] = {
	{ "cn", "CN" },
	{ "commonname", "CN" },
	{ "c", "C" },
	{ "country", "C" },
	{ "countryname", "C" },
	{ "l", "L" },
	{ "locality", "L" },
	{ "localityname", "L" },
	{ "st", "ST" },
	{ "state", "ST" },
	{ "statename", "ST" },
	{ "stateorprovincename", "ST" },
	{ "o", "O" },
	{ "organization", "O" },
	{ "organizationname", "O" },
	{ "ou", "OU" },
	{ "organizationalunit", "OU" },
	{ "organizationalunitname", "OU" },
	{ "email", "emailAddress" },
	{ "emailaddress", "emailAddress" },
	{ "dc", "DC" },
	{ "domaincomponent", "DC" },
	{ "uid", "UID" },
	{ "userid", "UID" },
	{ "sn", "SN" },
	{ "surname", "SN" },
	{ "gn", "GN" },
	{ "givenname", "GN" },
	{ "t", "T" },
	{ "title", "T" },
	{ "initials", "initials" },
	{ "pseudonym", "pseudonym" },
	{ "generation", "generationQualifier" },
	{ "generationqualifier", "generationQualifier" },
	{ "unstructuredname", "unstructuredName" },
	{ "unstructuredaddress", "unstructuredAddress" },
};

/* Maps a distinguished name field onto the name OpenSSL knows.  Names which
 * are not known are passed through so that object identifiers work as well. */
static const char *
uc_crypto_dn_field(const char *name)
{
	char lower[64];
	size_t i, len = strlen(name);

	if (!len || len >= sizeof(lower))
		return NULL;

	for (i = 0; i < len; i++)
		lower[i] = (char)tolower((unsigned char)name[i]);

	lower[len] = '\0';

	for (i = 0; i < sizeof(uc_crypto_dn_fields) / sizeof(uc_crypto_dn_fields[0]); i++)
		if (!strcmp(lower, uc_crypto_dn_fields[i][0]))
			return uc_crypto_dn_fields[i][1];

	/* pass through anything which looks like a field name or an OID */
	for (i = 0; i < len; i++)
		if (!isalnum((unsigned char)lower[i]) && lower[i] != '.' && lower[i] != '-')
			return NULL;

	return name;
}

static bool
uc_crypto_dn_add(uc_vm_t *vm, X509_NAME *name, const char *field, const char *value)
{
	const char *mapped = uc_crypto_dn_field(field);

	if (!mapped) {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "Invalid distinguished name field '%s'", field);
		return false;
	}

	if (!X509_NAME_add_entry_by_txt(name, mapped, MBSTRING_UTF8,
	                                (const unsigned char *)value, -1, -1, 0)) {
		uc_crypto_raise_openssl(vm, "X509_NAME_add_entry_by_txt");
		return false;
	}

	return true;
}

/* The name of this host, used as subject when a certificate is created
 * without one. */
static const char *
uc_crypto_hostname(void)
{
	static char host[128];
	char *domain;

	if (host[0])
		return host;

	if (gethostname(host, sizeof(host)) <= 0)
		host[0] = '\0';

	host[sizeof(host) - 1] = '\0';

	/* a local server certifies the bare host name, not its domain */
	if ((domain = strchr(host, '.')) != NULL)
		*domain = '\0';

	if (!host[0])
		strcpy(host, "localhost");

	return host;
}

/* Builds a distinguished name from an object mapping fields to values. */
static X509_NAME *
uc_crypto_x509_name(uc_vm_t *vm, uc_value_t *fields)
{
	X509_NAME *name;

	if (ucv_type(fields) != UC_OBJECT) {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "Distinguished name fields must be an object");
		return NULL;
	}

	name = X509_NAME_new();

	if (!name) {
		uc_crypto_raise_openssl(vm, "X509_NAME_new");
		return NULL;
	}

	ucv_object_foreach(fields, field, value) {
		if (ucv_type(value) != UC_STRING) {
			uc_vm_raise_exception(vm, EXCEPTION_TYPE,
			                      "Distinguished name field '%s' must be a string", field);
			X509_NAME_free(name);
			return NULL;
		}

		if (!uc_crypto_dn_add(vm, name, field, ucv_string_get(value))) {
			X509_NAME_free(name);
			return NULL;
		}
	}

	return name;
}

/* The subject of a certificate or request, either a common name or an object
 * of distinguished name fields, defaulting to the name of this host. */
static X509_NAME *
uc_crypto_x509_subject(uc_vm_t *vm, uc_value_t *options)
{
	uc_value_t *spec = ucv_object_get(options, "subject", NULL);

	if (!spec || ucv_type(spec) == UC_NULL)
		spec = ucv_string_new(uc_crypto_hostname());

	if (ucv_type(spec) == UC_STRING) {
		X509_NAME *name = X509_NAME_new();

		if (!name) {
			uc_crypto_raise_openssl(vm, "X509_NAME_new");
			return NULL;
		}

		if (!uc_crypto_dn_add(vm, name, "CN", ucv_string_get(spec))) {
			X509_NAME_free(name);
			return NULL;
		}

		return name;
	}

	if (ucv_type(spec) == UC_OBJECT)
		return uc_crypto_x509_name(vm, spec);

	uc_vm_raise_exception(vm, EXCEPTION_TYPE,
	                      "Subject must be a common name or an object of name fields");

	return NULL;
}

/* The text of an extension, composed from a string or an array of strings. */
static uc_value_t *
uc_crypto_ext_text(uc_vm_t *vm, uc_value_t *val)
{
	uc_stringbuf_t *buf;
	size_t i;

	if (ucv_type(val) == UC_STRING)
		return ucv_get(val);

	if (ucv_type(val) != UC_ARRAY) {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE,
		                      "Extension values must be strings or arrays of strings");
		return NULL;
	}

	buf = ucv_stringbuf_new();

	for (i = 0; i < ucv_array_length(val); i++) {
		uc_value_t *item = ucv_array_get(val, i);

		if (ucv_type(item) != UC_STRING) {
			ucv_stringbuf_finish(buf);
			uc_vm_raise_exception(vm, EXCEPTION_TYPE,
			                      "Extension values must be strings or arrays of strings");
			return NULL;
		}

		if (i)
			ucv_stringbuf_append(buf, ", ");

		ucv_stringbuf_addstr(buf, ucv_string_get(item), ucv_string_length(item));
	}

	return ucv_stringbuf_finish(buf);
}

static bool
uc_crypto_ext_add(uc_vm_t *vm, X509V3_CTX *v3, STACK_OF(X509_EXTENSION) *exts,
                const char *name, const char *text)
{
	X509_EXTENSION *ext = X509V3_EXT_nconf(NULL, v3, name, text);

	if (!ext) {
		unsigned long err = ERR_get_error();
		char reason[128] = "";

		if (err)
			ERR_error_string_n(err, reason, sizeof(reason));

		ERR_clear_error();

		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
		                      "Invalid certificate extension '%s': %s", name, reason);

		return false;
	}

	sk_X509_EXTENSION_push(exts, ext);

	return true;
}

/* Checks whether an extension was added already, so that defaults and the
 * extensions of a request cannot repeat what was asked for explicitly. */
static bool
uc_crypto_ext_seen(STACK_OF(X509_EXTENSION) *exts, const ASN1_OBJECT *obj)
{
	int i;

	for (i = 0; i < sk_X509_EXTENSION_num(exts); i++)
		if (OBJ_cmp(X509_EXTENSION_get_object(sk_X509_EXTENSION_value(exts, i)), obj) == 0)
			return true;

	return false;
}

static bool
uc_crypto_ext_seen_name(STACK_OF(X509_EXTENSION) *exts, const char *name)
{
	ASN1_OBJECT *obj = OBJ_txt2obj(name, 0);
	bool seen;

	if (!obj)
		return false;

	seen = uc_crypto_ext_seen(exts, obj);
	ASN1_OBJECT_free(obj);

	return seen;
}

static bool
uc_crypto_ext_default(uc_vm_t *vm, X509V3_CTX *v3, STACK_OF(X509_EXTENSION) *exts,
                    const char *name, const char *text)
{
	if (uc_crypto_ext_seen_name(exts, name))
		return true;

	return uc_crypto_ext_add(vm, v3, exts, name, text);
}

/* An extension taken from an option, an extension name which is not present
 * adds nothing. */
static bool
uc_crypto_ext_option(uc_vm_t *vm, X509V3_CTX *v3, STACK_OF(X509_EXTENSION) *exts,
                   uc_value_t *options, const char *name)
{
	uc_value_t *val = ucv_object_get(options, name, NULL);
	uc_value_t *text;
	bool ok = true;

	if (!val || ucv_type(val) == UC_NULL)
		return true;

	text = uc_crypto_ext_text(vm, val);

	if (!text)
		return false;

	ok = uc_crypto_ext_add(vm, v3, exts, name, ucv_string_get(text));

	ucv_put(text);

	return ok;
}

/* One entry of a subjectAltName.  Names and addresses get the general name
 * prefix they need, an entry which already carries an alphabetic prefix is
 * taken as it is. */
static void
uc_crypto_alt_name(uc_stringbuf_t *buf, const char *name)
{
	const char *colon = strchr(name, ':');
	unsigned char raw[16];
	const char *p;

	if (colon != NULL && colon > name) {
		for (p = name; p < colon; p++)
			if (!isalpha((unsigned char)*p))
				break;

		if (p == colon) {
			ucv_stringbuf_addstr(buf, name, strlen(name));

			return;
		}
	}

	if (inet_pton(AF_INET, name, raw) == 1 || inet_pton(AF_INET6, name, raw) == 1)
		ucv_stringbuf_append(buf, "IP:");
	else if (strchr(name, '@') != NULL)
		ucv_stringbuf_append(buf, "email:");
	else
		ucv_stringbuf_append(buf, "DNS:");

	ucv_stringbuf_addstr(buf, name, strlen(name));
}

static bool
uc_crypto_ext_alt_names(uc_vm_t *vm, X509V3_CTX *v3, STACK_OF(X509_EXTENSION) *exts,
                      uc_value_t *options)
{
	uc_value_t *val = ucv_object_get(options, "altNames", NULL);
	uc_stringbuf_t *buf;
	uc_value_t *str;
	size_t i, count;
	bool ok = true;

	if (!val || ucv_type(val) == UC_NULL)
		val = ucv_object_get(options, "subjectAltName", NULL);

	if (!val || ucv_type(val) == UC_NULL)
		return true;

	if (ucv_type(val) != UC_ARRAY && ucv_type(val) != UC_STRING) {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE,
		                      "Alternative names must be a string or an array of strings");
		return false;
	}

	buf = ucv_stringbuf_new();

	if (ucv_type(val) == UC_STRING) {
		uc_crypto_alt_name(buf, ucv_string_get(val));
	}
	else {
		count = ucv_array_length(val);

		for (i = 0; i < count; i++) {
			uc_value_t *item = ucv_array_get(val, i);

			if (ucv_type(item) != UC_STRING) {
				ucv_stringbuf_finish(buf);
				uc_vm_raise_exception(vm, EXCEPTION_TYPE,
				                      "Alternative names must be strings");
				return false;
			}

			if (i)
				ucv_stringbuf_append(buf, ", ");

			uc_crypto_alt_name(buf, ucv_string_get(item));
		}
	}

	str = ucv_stringbuf_finish(buf);

	if (!str)
		return false;

	ok = uc_crypto_ext_add(vm, v3, exts, "subjectAltName", ucv_string_get(str));

	ucv_put(str);

	return ok;
}

/* Collects the extensions a certificate or request should carry.  Extensions
 * requested explicitly come first, inherited ones are added only when they do
 * not repeat a request and `isCA` replaces them with what an authority needs. */
static STACK_OF(X509_EXTENSION) *
uc_crypto_ext_list(uc_vm_t *vm, X509V3_CTX *v3, uc_value_t *options,
                   STACK_OF(X509_EXTENSION) *inherited, bool is_ca, bool signed_by_ca)
{
	uc_value_t *exts = ucv_object_get(options, "extensions", NULL);
	STACK_OF(X509_EXTENSION) *rv;
	bool failed = false;
	int i;

	rv = sk_X509_EXTENSION_new_null();

	if (!rv) {
		uc_crypto_raise_openssl(vm, "sk_X509_EXTENSION_new_null");
		return NULL;
	}

	if (exts && ucv_type(exts) != UC_OBJECT) {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "Extensions must be an object");
		sk_X509_EXTENSION_free(rv);
		return NULL;
	}

	if (exts) {
		ucv_object_foreach(exts, name, value) {
			uc_value_t *text = uc_crypto_ext_text(vm, value);

			if (!text) {
				failed = true;
				break;
			}

			failed = !uc_crypto_ext_add(vm, v3, rv, name, ucv_string_get(text));

			ucv_put(text);

			if (failed)
				break;
		}
	}

	if (!failed)
		failed = !uc_crypto_ext_alt_names(vm, v3, rv, options);

	if (!failed)
		failed = !uc_crypto_ext_option(vm, v3, rv, options, "keyUsage");

	if (!failed)
		failed = !uc_crypto_ext_option(vm, v3, rv, options, "extendedKeyUsage");

	if (!failed && is_ca) {
		failed = !uc_crypto_ext_default(vm, v3, rv, "basicConstraints", "critical, CA:TRUE") ||
		         !uc_crypto_ext_default(vm, v3, rv, "keyUsage", "critical, keyCertSign, cRLSign");
	}

	/* the issuer decides which of the requested extensions it grants, so the
	 * ones asked for in a request are copied last */
	if (!failed && inherited) {
		for (i = 0; i < sk_X509_EXTENSION_num(inherited); i++) {
			X509_EXTENSION *ext = sk_X509_EXTENSION_value(inherited, i);

			if (uc_crypto_ext_seen(rv, X509_EXTENSION_get_object(ext)))
				continue;

			ext = X509_EXTENSION_dup(ext);

			if (!ext) {
				uc_crypto_raise_openssl(vm, "X509_EXTENSION_dup");
				failed = true;
				break;
			}

			sk_X509_EXTENSION_push(rv, ext);
		}
	}

	if (!failed)
		failed = !uc_crypto_ext_default(vm, v3, rv, "subjectKeyIdentifier", "hash");

	if (!failed && signed_by_ca)
		failed = !uc_crypto_ext_default(vm, v3, rv, "authorityKeyIdentifier", "keyid:always");

	if (failed) {
		sk_X509_EXTENSION_pop_free(rv, X509_EXTENSION_free);
		return NULL;
	}

	return rv;
}

/* Whether a key carries private key material.
 *
 * OpenSSL names the private component after the algorithm, a key which was
 * loaded from its SubjectPublicKeyInfo has none of them. */
static bool
uc_crypto_pkey_is_private(EVP_PKEY *pkey)
{
	BIGNUM *bn = NULL;
	unsigned char oct[64];
	size_t len = 0;
	bool priv;

	priv = (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY, &bn) == 1 && bn != NULL) ||
	       (EVP_PKEY_get_bn_param(pkey, OSSL_PKEY_PARAM_RSA_D, &bn) == 1 && bn != NULL);

	if (bn) {
		BN_free(bn);
		bn = NULL;
	}

	if (!priv)
		priv = EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PRIV_KEY,
		                                       oct, sizeof(oct), &len) == 1 && len > 0;

	ERR_clear_error();

	return priv;
}

/* The validity of a certificate, `days` after `notBefore` unless `notAfter`
 * gives an end. */
static bool
uc_crypto_cert_lifetime(uc_vm_t *vm, X509 *cert, uc_value_t *options)
{
	uc_value_t *from = ucv_object_get(options, "notBefore", NULL);
	uc_value_t *until = ucv_object_get(options, "notAfter", NULL);
	uc_value_t *days = ucv_object_get(options, "days", NULL);
	time_t start = time(NULL), end;
	long span = 365;

	if (!from || ucv_type(from) == UC_NULL)
		;
	else if (ucv_type(from) == UC_INTEGER)
		start = (time_t)ucv_int64_get(from);
	else {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "notBefore must be a timestamp");
		return false;
	}

	if (!days || ucv_type(days) == UC_NULL)
		;
	else if (ucv_type(days) == UC_INTEGER)
		span = (long)ucv_int64_get(days);
	else {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "days must be a number");
		return false;
	}

	if (!until || ucv_type(until) == UC_NULL)
		end = start + span * 86400;
	else if (ucv_type(until) == UC_INTEGER)
		end = (time_t)ucv_int64_get(until);
	else {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "notAfter must be a timestamp");
		return false;
	}

	if (span < 0 || end <= start) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "The certificate validity is empty");
		return false;
	}

	if (!ASN1_TIME_adj(X509_getm_notBefore(cert), start, 0, 0) ||
	    !ASN1_TIME_adj(X509_getm_notAfter(cert), end, 0, 0)) {
		uc_crypto_raise_openssl(vm, "ASN1_TIME_adj");
		return false;
	}

	return true;
}

/* The serial number of a certificate, random unless one was requested. */
static bool
uc_crypto_cert_serial_number(uc_vm_t *vm, uc_value_t *options, ASN1_INTEGER *serial)
{
	uc_value_t *val = ucv_object_get(options, "serial", NULL);
	unsigned char buf[8];
	uint64_t num;

	if (!val || ucv_type(val) == UC_NULL) {
		if (RAND_bytes(buf, sizeof(buf)) != 1) {
			ASN1_INTEGER_set_uint64(serial, (uint64_t)time(NULL));

			return true;
		}

		memcpy(&num, buf, sizeof(num));

		/* a serial which is neither negative nor zero reads back cleanly */
		num &= 0x7fffffffffffffffull;

		ASN1_INTEGER_set_uint64(serial, num ? num : 1);

		return true;
	}

	if (ucv_type(val) != UC_INTEGER) {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "serial must be a number");

		return false;
	}

	num = (uint64_t)ucv_int64_get(val);

	if (num == 0 || num > 0x7fffffffffffffffull) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "serial must be between 1 and 2^63-1");

		return false;
	}

	ASN1_INTEGER_set_uint64(serial, num);

	return true;
}

/* The key a certificate or request is created for, generated unless one was
 * given.  Keys which cannot sign cannot certify anything. */
static EVP_PKEY *
uc_crypto_cert_subject_key(uc_vm_t *vm, uc_value_t *options, bool *owned)
{
	uc_value_t *key = ucv_object_get(options, "key", NULL);
	uc_value_t *type;
	EVP_PKEY *pkey = NULL;

	*owned = false;

	if (key && ucv_type(key) != UC_NULL) {
		if (!uc_crypto_get_pkey(vm, key, true, &pkey, owned))
			return NULL;
	}
	else {
		type = uc_crypto_get_string(options, "type");
		pkey = uc_crypto_generate_pkey(vm, type ? ucv_string_get(type) : "ec", options);

		if (!pkey)
			return NULL;

		*owned = true;
	}

	switch (EVP_PKEY_get_base_id(pkey)) {
	case EVP_PKEY_X25519:
	case EVP_PKEY_X448:
	case EVP_PKEY_DH:
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
			"Keys of type %s cannot sign, use rsa, ec, dsa or ed25519",
			uc_crypto_pkey_type_name(EVP_PKEY_get_base_id(pkey)));

		if (*owned)
			EVP_PKEY_free(pkey);

		return NULL;

	default:
		return pkey;
	}
}

/* The digest a certificate is signed with.  EdDSA keys carry their own digest
 * and reject an explicit one. */
static const EVP_MD *
uc_crypto_cert_digest(uc_vm_t *vm, EVP_PKEY *pkey, uc_value_t *options)
{
	uc_value_t *alg = uc_crypto_get_string(options, "digest");
	const EVP_MD *md;
	int id = EVP_PKEY_get_base_id(pkey);

	if (id == EVP_PKEY_ED25519 || id == EVP_PKEY_ED448) {
		if (alg) {
			uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
			                      "%s keys sign with their own digest",
			                      uc_crypto_pkey_type_name(id));

			return NULL;
		}

		return NULL;
	}

	if (!alg)
		return EVP_sha256();

	md = uc_crypto_digest(ucv_string_get(alg));

	if (!md) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
		                      "Unknown digest algorithm '%s'", ucv_string_get(alg));

		return NULL;
	}

	return md;
}

static X509_REQ *
uc_crypto_parse_request(uc_vm_t *vm, uc_value_t *val)
{
	uc_value_t *pemval = NULL;
	const char *pem;
	size_t len;
	BIO *bio;
	X509_REQ *req;

	if (ucv_type(val) == UC_STRING) {
		pem = ucv_string_get(val);
		len = ucv_string_length(val);
	}
	else if (ucv_type(val) == UC_OBJECT) {
		pemval = uc_crypto_object_pem(val, &len);

		if (!pemval) {
			uc_vm_raise_exception(vm, EXCEPTION_TYPE,
			                      "Request object requires a 'pem' or 'request' string");
			return NULL;
		}

		pem = ucv_string_get(pemval);
	}
	else {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "Request must be a PEM string");
		return NULL;
	}

	bio = BIO_new_mem_buf(pem, (int)len);

	if (!bio) {
		uc_crypto_raise_openssl(vm, "BIO_new_mem_buf");
		return NULL;
	}

	req = PEM_read_bio_X509_REQ(bio, NULL, NULL, NULL);
	BIO_free(bio);

	if (!req) {
		uc_crypto_raise_openssl(vm, "Unable to parse certificate request");
		return NULL;
	}

	return req;
}

static uc_value_t *
uc_crypto_pem_request(uc_vm_t *vm, X509_REQ *req)
{
	BIO *bio = BIO_new(BIO_s_mem());
	char *data;
	long len;
	uc_value_t *rv = NULL;

	if (!bio) {
		uc_crypto_raise_openssl(vm, "BIO_new");
		return NULL;
	}

	if (!PEM_write_bio_X509_REQ(bio, req)) {
		BIO_free(bio);
		uc_crypto_raise_openssl(vm, "PEM_write_bio_X509_REQ");
		return NULL;
	}

	len = BIO_get_mem_data(bio, &data);

	if (len > 0)
		rv = ucv_string_new_length(data, (size_t)len);

	BIO_free(bio);

	return rv;
}

/**
 * Creates an X.509 certificate.
 *
 * Without `issuer` the certificate is self signed, with an issuer certificate
 * and the `issuerKey` signing with it it is signed by them, which is enough
 * for a small private authority.  A `request` turns a certificate signing
 * request into a certificate, its subject, public key and extensions are taken
 * over unless the options ask for something else.  Since a request carries
 * public key material only, creating a certificate from one always needs an
 * `issuerKey` to sign it with.
 *
 * The certified key is either given as `key` or generated from `type` and the
 * key generation options, `ec` on the `prime256v1` curve by default.  The
 * `subject` is a common name or an object of distinguished name fields and
 * defaults to the name of this host.
 *
 * The validity spans `days` (365 by default) from `notBefore` unless `notAfter`
 * gives an end, the `serial` is random unless a number is given.
 *
 * Extensions are given as `extensions` mapping names to OpenSSL extension
 * values, `altNames` composes a subjectAltName from host names and addresses,
 * `isCA` makes the certificate a certificate authority and `keyUsage` as well
 * as `extendedKeyUsage` are shorthands for their extensions.  A
 * `subjectKeyIdentifier` is always added, an `authorityKeyIdentifier`
 * whenever a signing certificate was given.
 *
 * @function module:crypto#createCertificate
 *
 * @param {object} [options]
 * Certificate options.
 *
 * @returns {object}
 * An object with `certificate`, `privateKey` and `publicKey` members.  The
 * private key is null when the certificate was created from a request, since
 * the request only carries public key material.
 *
 * @example
 * let ca = crypto.createCertificate({ subject: 'test-ca', isCA: true, days: 3650 });
 *
 * let srv = crypto.createCertificate({
 * 	subject: { CN: 'api.example.com' },
 * 	altNames: ['api.example.com', '127.0.0.1'],
 * 	issuer: ca.certificate,
 * 	issuerKey: ca.privateKey,
 * 	days: 90,
 * });
 *
 * let ctx = crypto.createSecureContext({
 * 	cert: srv.certificate.toPEM(),
 * 	key: srv.privateKey.export(),
 * 	ca: ca.certificate.toPEM(),
 * });
 */
static uc_value_t *
uc_crypto_create_certificate(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *options = uc_fn_arg(0);
	uc_value_t *rv = NULL;
	uc_value_t *issuerval, *issuerkeyval, *requestval;
	EVP_PKEY *subjectkey = NULL, *signkey = NULL;
	EVP_PKEY *privcopy = NULL, *pubcopy = NULL;
	bool subjectkey_owned = false, signkey_owned = false;
	X509 *cert = NULL, *issuer = NULL;
	X509_REQ *req = NULL;
	X509_NAME *subject = NULL;
	STACK_OF(X509_EXTENSION) *exts = NULL, *reqexts = NULL;
	bool issuer_owned = false, is_ca = false, ok = true;

	if (options == NULL || ucv_type(options) == UC_NULL)
		options = ucv_object_new(vm);
	else if (ucv_type(options) != UC_OBJECT)
		crypto_type_raise(vm, "Certificate options must be an object");

	is_ca = uc_crypto_get_bool(options, "isCA", false) || uc_crypto_get_bool(options, "ca", false);

	issuerval = ucv_object_get(options, "issuer", NULL);
	issuerkeyval = ucv_object_get(options, "issuerKey", NULL);
	requestval = ucv_object_get(options, "request", NULL);

	if (!issuerval || ucv_type(issuerval) == UC_NULL)
		issuerval = NULL;

	if (!issuerkeyval || ucv_type(issuerkeyval) == UC_NULL)
		issuerkeyval = NULL;

	if (!requestval || ucv_type(requestval) == UC_NULL)
		requestval = NULL;

	if (issuerval && !issuerkeyval) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
			"An issuer certificate requires the issuerKey signing with it");

		return NULL;
	}

	if (requestval) {
		req = uc_crypto_parse_request(vm, requestval);

		if (!req)
			return NULL;

		if (!issuerkeyval) {
			uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
				"A certificate created from a request requires the key signing it");

			X509_REQ_free(req);
			return NULL;
		}

		subjectkey = X509_REQ_get0_pubkey(req);

		if (!subjectkey) {
			uc_crypto_raise_openssl(vm, "X509_REQ_get0_pubkey");
			X509_REQ_free(req);
			return NULL;
		}

		if (X509_REQ_verify(req, subjectkey) != 1) {
			uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
			                      "The signature of the request does not match its public key");

			X509_REQ_free(req);
			return NULL;
		}
	}
	else {
		subjectkey = uc_crypto_cert_subject_key(vm, options, &subjectkey_owned);

		if (!subjectkey)
			return NULL;
	}

	cert = X509_new();

	if (!cert) {
		uc_crypto_raise_openssl(vm, "X509_new");
		ok = false;
		goto out;
	}

	if (requestval)
		subject = X509_REQ_get_subject_name(req);
	else
		subject = uc_crypto_x509_subject(vm, options);

	if (!subject) {
		ok = false;
		goto out;
	}

	if (!uc_crypto_cert_serial_number(vm, options, X509_get_serialNumber(cert))) {
		ok = false;
		goto out;
	}

	if (!X509_set_version(cert, 2) ||
	    !uc_crypto_cert_lifetime(vm, cert, options) ||
	    !X509_set_subject_name(cert, subject) ||
	    !X509_set_pubkey(cert, subjectkey)) {
		ok = false;
		goto out;
	}

	if (issuerkeyval) {
		if (issuerval && ucv_type(issuerval) == UC_RESOURCE) {
			uc_cert_t *c = ucv_resource_data(issuerval, "crypto.Certificate");

			if (!c) {
				uc_vm_raise_exception(vm, EXCEPTION_TYPE,
				                      "The issuer must be a Certificate or a PEM string");

				ok = false;
				goto out;
			}

			issuer = c->cert;
		}
		else if (issuerval && ucv_type(issuerval) == UC_STRING) {
			BIO *bio = BIO_new_mem_buf(ucv_string_get(issuerval),
			                            (int)ucv_string_length(issuerval));

			if (!bio) {
				uc_crypto_raise_openssl(vm, "BIO_new_mem_buf");
				ok = false;
				goto out;
			}

			issuer = PEM_read_bio_X509(bio, NULL, NULL, NULL);
			BIO_free(bio);

			if (!issuer) {
				uc_crypto_raise_openssl(vm, "Unable to parse the issuer certificate");
				ok = false;
				goto out;
			}

			issuer_owned = true;
		}
		else if (issuerval) {
			uc_vm_raise_exception(vm, EXCEPTION_TYPE,
			                      "The issuer must be a Certificate or a PEM string");

			ok = false;
			goto out;
		}

		if (!uc_crypto_get_pkey(vm, issuerkeyval, true, &signkey, &signkey_owned)) {
			ok = false;
			goto out;
		}

		if (!uc_crypto_pkey_is_private(signkey)) {
			uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
			                      "The issuer key must contain private key material");

			ok = false;
			goto out;
		}
	}
	else {
		signkey = subjectkey;
	}

	if (!X509_set_issuer_name(cert, issuer ? X509_get_subject_name(issuer) : subject)) {
		ok = false;
		goto out;
	}

	if (req) {
		reqexts = X509_REQ_get_extensions(req);

		if (!reqexts)
			ERR_clear_error();
	}

	{
		X509V3_CTX v3;

		X509V3_set_ctx(&v3, issuer ? issuer : cert, cert, NULL, NULL, 0);

		exts = uc_crypto_ext_list(vm, &v3, options, reqexts, is_ca, issuer != NULL);

		if (!exts) {
			ok = false;
			goto out;
		}
	}

	for (int i = 0; i < sk_X509_EXTENSION_num(exts); i++) {
		if (!X509_add_ext(cert, sk_X509_EXTENSION_value(exts, i), -1)) {
			uc_crypto_raise_openssl(vm, "X509_add_ext");
			ok = false;
			goto out;
		}
	}

	if (!X509_sign(cert, signkey, uc_crypto_cert_digest(vm, signkey, options))) {
		uc_crypto_raise_openssl(vm, "X509_sign");
		ok = false;
		goto out;
	}

	if (uc_crypto_pkey_is_private(subjectkey))
		privcopy = EVP_PKEY_dup(subjectkey);

	pubcopy = uc_crypto_public_pkey(subjectkey);

	if (!pubcopy) {
		uc_crypto_raise_openssl(vm, "Unable to duplicate the certificate key");
		ok = false;
		goto out;
	}

	{
		uc_cert_t *c = xalloc(sizeof(*c));

		c->cert = cert;
		cert = NULL;

		rv = ucv_object_new(vm);

		ucv_object_add(rv, "certificate", ucv_resource_new(cert_type, c));
		ucv_object_add(rv, "privateKey", privcopy ? uc_crypto_key_wrap(vm, privcopy, true) : NULL);
		ucv_object_add(rv, "publicKey", uc_crypto_key_wrap(vm, pubcopy, false));

		privcopy = NULL;
		pubcopy = NULL;
	}

out:
	if (exts)
		sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);

	if (reqexts)
		sk_X509_EXTENSION_pop_free(reqexts, X509_EXTENSION_free);

	if (subject && !requestval)
		X509_NAME_free(subject);

	if (issuer_owned && issuer)
		X509_free(issuer);

	if (signkey_owned && signkey)
		EVP_PKEY_free(signkey);

	if (subjectkey_owned && subjectkey)
		EVP_PKEY_free(subjectkey);

	if (req)
		X509_REQ_free(req);

	if (cert)
		X509_free(cert);

	if (privcopy)
		EVP_PKEY_free(privcopy);

	if (pubcopy)
		EVP_PKEY_free(pubcopy);

	return ok ? rv : NULL;
}

/**
 * Creates a certificate signing request.
 *
 * A request carries a subject, a public key and the extensions asked for,
 * which lets another authority turn it into a certificate while the private
 * key stays with the requester.  It takes the same `key`, `type`, `subject`,
 * `altNames`, `keyUsage`, `extendedKeyUsage` and `extensions` options as
 * `createCertificate()`.
 *
 * @function module:crypto#createCertificateRequest
 *
 * @param {object} [options]
 * Request options.
 *
 * @returns {string}
 * The PEM encoded request.
 *
 * @example
 * let csr = crypto.createCertificateRequest({
 * 	subject: 'api.example.com',
 * 	altNames: ['api.example.com'],
 * });
 *
 * let cert = crypto.createCertificate({
 * 	request: csr,
 * 	issuer: ca.certificate,
 * 	issuerKey: ca.privateKey,
 * });
 *
 * printf('%s', cert.certificate.subject());
 */
static uc_value_t *
uc_crypto_create_certificate_request(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *options = uc_fn_arg(0);
	EVP_PKEY *subjectkey = NULL;
	bool subjectkey_owned = false;
	X509_REQ *req = NULL;
	X509_NAME *subject = NULL;
	STACK_OF(X509_EXTENSION) *exts = NULL;
	uc_value_t *rv = NULL;
	bool ok = true;

	if (options == NULL || ucv_type(options) == UC_NULL)
		options = ucv_object_new(vm);
	else if (ucv_type(options) != UC_OBJECT)
		crypto_type_raise(vm, "Request options must be an object");

	subjectkey = uc_crypto_cert_subject_key(vm, options, &subjectkey_owned);

	if (!subjectkey)
		return NULL;

	req = X509_REQ_new();

	if (!req) {
		uc_crypto_raise_openssl(vm, "X509_REQ_new");
		ok = false;
		goto out;
	}

	subject = uc_crypto_x509_subject(vm, options);

	if (!subject) {
		ok = false;
		goto out;
	}

	if (!X509_REQ_set_version(req, 0) ||
	    !X509_REQ_set_subject_name(req, subject) ||
	    !X509_REQ_set_pubkey(req, subjectkey)) {
		ok = false;
		goto out;
	}

	{
		X509V3_CTX v3;

		X509V3_set_ctx(&v3, NULL, NULL, req, NULL, 0);

		exts = uc_crypto_ext_list(vm, &v3, options, NULL,
		                          uc_crypto_get_bool(options, "isCA", false) ||
		                          uc_crypto_get_bool(options, "ca", false), false);

		if (!exts) {
			ok = false;
			goto out;
		}
	}

	if (sk_X509_EXTENSION_num(exts) > 0 && !X509_REQ_add_extensions(req, exts)) {
		uc_crypto_raise_openssl(vm, "X509_REQ_add_extensions");
		ok = false;
		goto out;
	}

	if (!X509_REQ_sign(req, subjectkey, uc_crypto_cert_digest(vm, subjectkey, options))) {
		uc_crypto_raise_openssl(vm, "X509_REQ_sign");
		ok = false;
		goto out;
	}

	rv = uc_crypto_pem_request(vm, req);

out:
	if (exts)
		sk_X509_EXTENSION_pop_free(exts, X509_EXTENSION_free);

	if (subject)
		X509_NAME_free(subject);

	if (req)
		X509_REQ_free(req);

	if (subjectkey_owned && subjectkey)
		EVP_PKEY_free(subjectkey);

	return ok ? rv : NULL;
}

/* === SECTION MARKER === */

/* -------------------------------------------------------------------------
 * Asymmetric encryption and key agreement (Node.js publicEncrypt, diffieHellman)
 * ---------------------------------------------------------------------- */

/* The padding OpenSSL applies when a key encrypts data. */
static int
uc_crypto_asym_padding(uc_vm_t *vm, uc_value_t *options, EVP_PKEY_CTX *ctx)
{
	uc_value_t *val = options ? uc_crypto_get_string(options, "padding") : NULL;
	int padding = RSA_PKCS1_OAEP_PADDING;

	if (!val) {
		if (EVP_PKEY_CTX_set_rsa_padding(ctx, padding) <= 0) {
			uc_crypto_raise_openssl(vm, "EVP_PKEY_CTX_set_rsa_padding");
			return -1;
		}

		return padding;
	}

	if (!strcasecmp(ucv_string_get(val), "oaep"))
		padding = RSA_PKCS1_OAEP_PADDING;
	else if (!strcasecmp(ucv_string_get(val), "pkcs1"))
		padding = RSA_PKCS1_PADDING;
	else if (!strcasecmp(ucv_string_get(val), "none"))
		padding = RSA_NO_PADDING;
	else {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "Unsupported padding '%s'",
		                      ucv_string_get(val));

		return -1;
	}

	if (EVP_PKEY_CTX_set_rsa_padding(ctx, padding) <= 0) {
		uc_crypto_raise_openssl(vm, "EVP_PKEY_CTX_set_rsa_padding");
		return -1;
	}

	return padding;
}

/* The digest of an OAEP wrapped key.  Both the hash of the label and the mask
 * generating function use it, which is what the option is named after. */
static bool
uc_crypto_asym_oaep_hash(uc_vm_t *vm, uc_value_t *options, EVP_PKEY_CTX *ctx, int padding)
{
	uc_value_t *val = uc_crypto_get_string(options, "oaepHash");
	const EVP_MD *md;

	if (padding != RSA_PKCS1_OAEP_PADDING)
		return true;

	md = uc_crypto_digest(val ? ucv_string_get(val) : "sha256");

	if (!md) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
		                      "Unknown digest algorithm '%s'",
		                      val ? ucv_string_get(val) : "sha256");

		return false;
	}

	if (EVP_PKEY_CTX_set_rsa_oaep_md(ctx, md) <= 0 ||
	    EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, md) <= 0) {
		uc_crypto_raise_openssl(vm, "OAEP digest setup");
		return false;
	}

	return true;
}

static uc_value_t *
uc_crypto_asym_crypt(uc_vm_t *vm, bool encrypt, size_t nargs)
{
	uc_value_t *keyval = uc_fn_arg(0);
	uc_value_t *data = uc_fn_arg(1);
	uc_value_t *inenc = uc_fn_arg(2);
	uc_value_t *outenc = encrypt ? uc_fn_arg(3) : uc_fn_arg(3);
	uc_value_t *options = (ucv_type(keyval) == UC_OBJECT) ? keyval : NULL;
	EVP_PKEY *pkey = NULL;
	EVP_PKEY_CTX *ctx = NULL;
	const unsigned char *in = NULL;
	unsigned char *in_free = NULL, *out = NULL;
	size_t inlen = 0, outlen = 0;
	uc_value_t *rv = NULL;
	bool owned = false;
	int padding;

	if (!uc_crypto_get_pkey(vm, keyval, encrypt ? false : true, &pkey, &owned))
		return NULL;

	if (!uc_crypto_decode(vm, data, inenc, encrypt ? "binary" : "hex", &in, &inlen, &in_free)) {
		if (owned)
			EVP_PKEY_free(pkey);

		return NULL;
	}

	ctx = EVP_PKEY_CTX_new(pkey, NULL);

	if (!ctx) {
		uc_crypto_raise_openssl(vm, "EVP_PKEY_CTX_new");
		goto out;
	}

	if (encrypt ? (EVP_PKEY_encrypt_init(ctx) <= 0)
	            : (EVP_PKEY_decrypt_init(ctx) <= 0)) {
		uc_crypto_raise_openssl(vm, encrypt ? "EVP_PKEY_encrypt_init"
		                                    : "EVP_PKEY_decrypt_init");
		goto out;
	}

	padding = uc_crypto_asym_padding(vm, options, ctx);

	if (padding < 0 || !uc_crypto_asym_oaep_hash(vm, options, ctx, padding))
		goto out;

	if (encrypt ? (EVP_PKEY_encrypt(ctx, NULL, &outlen, in, inlen) <= 0)
	            : (EVP_PKEY_decrypt(ctx, NULL, &outlen, in, inlen) <= 0)) {
		uc_crypto_raise_openssl(vm, encrypt ? "The data is too long to encrypt"
		                                    : "EVP_PKEY_decrypt");
		goto out;
	}

	out = xalloc(outlen + 1);

	if (encrypt ? (EVP_PKEY_encrypt(ctx, out, &outlen, in, inlen) <= 0)
	            : (EVP_PKEY_decrypt(ctx, out, &outlen, in, inlen) <= 0)) {
		uc_crypto_raise_openssl(vm, encrypt ? "EVP_PKEY_encrypt" : "EVP_PKEY_decrypt");

		free(out);
		out = NULL;

		goto out;
	}

	rv = uc_crypto_encode(vm, out, outlen, outenc, encrypt ? "hex" : "binary");

	free(out);
	out = NULL;

out:
	if (ctx)
		EVP_PKEY_CTX_free(ctx);

	if (owned)
		EVP_PKEY_free(pkey);

	free(in_free);

	return rv;
}

/**
 * Encrypts data with the public key of a key pair.
 *
 * The key may be given as a Key resource, as a PEM string or as an options
 * object; the options object also carries the `padding` (`oaep` by default,
 * `pkcs1` or `none`) and the `oaepHash` (`sha256` by default) the data is
 * wrapped with.
 *
 * Because only RSA keys encrypt data, the sizes are those of the key: an
 * OAEP wrapped 2048 bit key takes at most 190 bytes per call.  Encrypt longer
 * data by sealing a random symmetric key, as a hybrid scheme does.
 *
 * @function module:crypto#publicEncrypt
 *
 * @param {module:crypto.Key|string|object} key
 * The public key, or an object holding it together with the padding options.
 *
 * @param {string} data
 * The data to encrypt.
 *
 * @param {string} [data_encoding]
 * The encoding of `data` (`binary` by default).
 *
 * @param {string} [encoding]
 * The encoding of the ciphertext (`hex` by default).
 *
 * @returns {string}
 * The ciphertext.
 *
 * @example
 * let pair = crypto.generateKeyPair('rsa');
 * let seal = crypto.publicEncrypt(pair.publicKey, 'a secret');
 *
 * printf('%s\n', crypto.privateDecrypt(pair.privateKey, seal));
 */
static uc_value_t *
uc_crypto_public_encrypt(uc_vm_t *vm, size_t nargs)
{
	return uc_crypto_asym_crypt(vm, true, nargs);
}

/**
 * Decrypts data with the private key of a key pair.
 *
 * The padding and digest options are the ones the data was encrypted with.
 *
 * @function module:crypto#privateDecrypt
 *
 * @param {module:crypto.Key|string|object} key
 * The private key, or an object holding it together with the padding options.
 *
 * @param {string} data
 * The ciphertext.
 *
 * @param {string} [data_encoding]
 * The encoding of `data` (`hex` by default).
 *
 * @param {string} [encoding]
 * The encoding of the decrypted data (`binary` by default).
 *
 * @returns {string}
 * The decrypted data.
 */
static uc_value_t *
uc_crypto_private_decrypt(uc_vm_t *vm, size_t nargs)
{
	return uc_crypto_asym_crypt(vm, false, nargs);
}

/**
 * Signs data in one call.
 *
 * A convenience wrapper around `createSign()` for data which is already
 * complete.  The algorithm is null for the EdDSA keys, which carry their own
 * digest.
 *
 * @function module:crypto#sign
 *
 * @param {?string} algorithm
 * The signature digest algorithm.
 *
 * @param {string} data
 * The data to sign.
 *
 * @param {module:crypto.Key|string|object} key
 * The private key.
 *
 * @param {string} [data_encoding]
 * The encoding of `data` (`binary` by default).
 *
 * @param {string} [encoding]
 * The encoding of the signature (`hex` by default).
 *
 * @returns {string}
 * The signature.
 *
 * @example
 * let pair = crypto.generateKeyPair('ed25519');
 * let signature = crypto.sign(null, 'a message', pair.privateKey);
 *
 * print(crypto.verify(null, 'a message', pair.publicKey, signature), '\n');
 */
static uc_value_t *
uc_crypto_sign_oneshot(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *alg = uc_fn_arg(0);
	uc_value_t *data = uc_fn_arg(1);
	uc_value_t *keyval = uc_fn_arg(2);
	uc_value_t *dataenc = uc_fn_arg(3);
	uc_value_t *enc = uc_fn_arg(4);
	EVP_PKEY *pkey = NULL;
	EVP_MD_CTX *ctx = NULL;
	const EVP_MD *md = NULL;
	const unsigned char *in = NULL;
	unsigned char *in_free = NULL, *sig = NULL;
	size_t inlen = 0, siglen = 0;
	uc_value_t *rv = NULL;
	bool owned = false;

	if (alg != NULL && ucv_type(alg) != UC_NULL) {
		if (ucv_type(alg) != UC_STRING)
			crypto_type_raise(vm, "Digest algorithm must be a string");

		md = uc_crypto_sign_digest(ucv_string_get(alg));

		if (!md)
			crypto_raise(vm, "Unknown digest algorithm '%s'", ucv_string_get(alg));
	}

	if (!uc_crypto_get_pkey(vm, keyval, true, &pkey, &owned))
		return NULL;

	if (!uc_crypto_check_sign_digest(vm, pkey, md)) {
		if (owned)
			EVP_PKEY_free(pkey);

		return NULL;
	}

	if (!uc_crypto_decode(vm, data, dataenc, "binary", &in, &inlen, &in_free)) {
		if (owned)
			EVP_PKEY_free(pkey);

		return NULL;
	}

	ctx = EVP_MD_CTX_new();

	if (!ctx) {
		uc_crypto_raise_openssl(vm, "EVP_MD_CTX_new");
		goto out;
	}

	if (!EVP_DigestSignInit(ctx, NULL, md, NULL, pkey)) {
		uc_crypto_raise_openssl(vm, "EVP_DigestSignInit");
		goto out;
	}

	if (!EVP_DigestSign(ctx, NULL, &siglen, in, inlen)) {
		uc_crypto_raise_openssl(vm, "EVP_DigestSign");
		goto out;
	}

	sig = xalloc(siglen + 1);

	if (!EVP_DigestSign(ctx, sig, &siglen, in, inlen)) {
		uc_crypto_raise_openssl(vm, "EVP_DigestSign");

		free(sig);
		sig = NULL;

		goto out;
	}

	rv = uc_crypto_encode(vm, sig, siglen, enc, "hex");

	free(sig);
	sig = NULL;

out:
	if (ctx)
		EVP_MD_CTX_free(ctx);

	if (owned)
		EVP_PKEY_free(pkey);

	free(in_free);

	return rv;
}

/**
 * Checks a signature in one call.
 *
 * A convenience wrapper around `createVerify()` for data which is already
 * complete.
 *
 * @function module:crypto#verify
 *
 * @param {?string} algorithm
 * The signature digest algorithm.
 *
 * @param {string} data
 * The signed data.
 *
 * @param {module:crypto.Key|string|object} key
 * The public key.
 *
 * @param {string} signature
 * The signature to check.
 *
 * @param {string} [data_encoding]
 * The encoding of `data` (`binary` by default).
 *
 * @param {string} [encoding]
 * The encoding of `signature` (`hex` by default).
 *
 * @returns {boolean}
 * Whether the signature is valid.
 */
static uc_value_t *
uc_crypto_verify_oneshot(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *alg = uc_fn_arg(0);
	uc_value_t *data = uc_fn_arg(1);
	uc_value_t *keyval = uc_fn_arg(2);
	uc_value_t *sigval = uc_fn_arg(3);
	uc_value_t *dataenc = uc_fn_arg(4);
	uc_value_t *enc = uc_fn_arg(5);
	EVP_PKEY *pkey = NULL;
	EVP_MD_CTX *ctx = NULL;
	const EVP_MD *md = NULL;
	const unsigned char *in = NULL, *sig = NULL;
	unsigned char *in_free = NULL, *sig_free = NULL;
	size_t inlen = 0, siglen = 0;
	uc_value_t *rv = NULL;
	bool owned = false;

	if (alg != NULL && ucv_type(alg) != UC_NULL) {
		if (ucv_type(alg) != UC_STRING)
			crypto_type_raise(vm, "Digest algorithm must be a string");

		md = uc_crypto_sign_digest(ucv_string_get(alg));

		if (!md)
			crypto_raise(vm, "Unknown digest algorithm '%s'", ucv_string_get(alg));
	}

	if (!uc_crypto_get_pkey(vm, keyval, false, &pkey, &owned))
		return NULL;

	if (!uc_crypto_check_sign_digest(vm, pkey, md)) {
		if (owned)
			EVP_PKEY_free(pkey);

		return NULL;
	}

	if (!uc_crypto_decode(vm, data, dataenc, "binary", &in, &inlen, &in_free)) {
		if (owned)
			EVP_PKEY_free(pkey);

		return NULL;
	}

	if (!uc_crypto_decode(vm, sigval, enc, "hex", &sig, &siglen, &sig_free)) {
		if (owned)
			EVP_PKEY_free(pkey);

		free(in_free);

		return NULL;
	}

	ctx = EVP_MD_CTX_new();

	if (!ctx) {
		uc_crypto_raise_openssl(vm, "EVP_MD_CTX_new");
		goto out;
	}

	if (!EVP_DigestVerifyInit(ctx, NULL, md, NULL, pkey)) {
		uc_crypto_raise_openssl(vm, "EVP_DigestVerifyInit");
		goto out;
	}

	/* the one shot call is the only way to verify an EdDSA signature */
	rv = ucv_boolean_new(EVP_DigestVerify(ctx, sig, siglen, in, inlen) == 1);

out:
	if (ctx)
		EVP_MD_CTX_free(ctx);

	if (owned)
		EVP_PKEY_free(pkey);

	free(in_free);
	free(sig_free);

	return rv;
}

/**
 * Agrees on a shared secret with another key.
 *
 * The object form generates a key pair for `namedGroup` (`ffdhe2048` by
 * default), `curve` or the given `type` and the key generation options of
 * `generateKeyPair()`.  With `privateKey` the agreement uses that key, with
 * `publicKey` it already knows the key of the other side.
 *
 * Finite field, elliptic curve and the X25519 and X448 key types all agree on
 * a secret the same way, so one object covers classical Diffie-Hellman as
 * well as elliptic curve key agreement.
 *
 * @class module:crypto.DiffieHellman
 * @hideconstructor
 */
typedef struct {
	EVP_PKEY *pkey;
	EVP_PKEY *peer;
	char type[16];
	char group[64];
	int bits;
	bool generatable;
} uc_dh_t;

static void
uc_crypto_dh_destroy(void *ud)
{
	uc_dh_t *dh = ud;

	if (dh) {
		EVP_PKEY_free(dh->pkey);
		EVP_PKEY_free(dh->peer);
		free(dh);
	}
}

/* Remembers how a generated key was made, so that generateKeys() can make
 * another one with the same parameters. */
static void
uc_crypto_dh_capture(uc_dh_t *dh, EVP_PKEY *pkey, const char *type)
{
	char group[64] = "";

	memset(dh->type, 0, sizeof(dh->type));
	memset(dh->group, 0, sizeof(dh->group));

	if (type)
		snprintf(dh->type, sizeof(dh->type), "%s", type);

	if (EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME,
	                                   group, sizeof(group), NULL))
		snprintf(dh->group, sizeof(dh->group), "%s", group);

	dh->bits = EVP_PKEY_bits(pkey);
	dh->generatable = true;
}

/**
 * Returns the public key of the agreement.
 *
 * @function module:crypto.DiffieHellman#publicKey
 *
 * @returns {module:crypto.Key}
 * The public key to hand to the other side.
 */
static uc_value_t *
uc_crypto_dh_public_key(uc_vm_t *vm, size_t nargs)
{
	uc_dh_t *dh = uc_fn_thisval("crypto.DiffieHellman");
	EVP_PKEY *pub;

	if (!dh || !dh->pkey)
		crypto_raise(vm, "Invalid key agreement object");

	pub = uc_crypto_public_pkey(dh->pkey);

	if (!pub) {
		uc_crypto_raise_openssl(vm, "Unable to extract public key");
		return NULL;
	}

	return uc_crypto_key_wrap(vm, pub, false);
}

/**
 * Returns the private key of the agreement.
 *
 * @function module:crypto.DiffieHellman#privateKey
 *
 * @returns {module:crypto.Key}
 * The private key, which is never shared.
 */
static uc_value_t *
uc_crypto_dh_private_key(uc_vm_t *vm, size_t nargs)
{
	uc_dh_t *dh = uc_fn_thisval("crypto.DiffieHellman");
	EVP_PKEY *priv;

	if (!dh || !dh->pkey)
		crypto_raise(vm, "Invalid key agreement object");

	priv = EVP_PKEY_dup(dh->pkey);

	if (!priv) {
		uc_crypto_raise_openssl(vm, "EVP_PKEY_dup");
		return NULL;
	}

	return uc_crypto_key_wrap(vm, priv, true);
}

/**
 * Sets the public key of the other side.
 *
 * @function module:crypto.DiffieHellman#setPublicKey
 *
 * @param {module:crypto.Key|string|object} key
 * The public key of the peer.
 *
 * @returns {module:crypto.DiffieHellman}
 * The agreement object itself.
 */
static uc_value_t *
uc_crypto_dh_set_public_key(uc_vm_t *vm, size_t nargs)
{
	uc_dh_t *dh = uc_fn_thisval("crypto.DiffieHellman");
	EVP_PKEY *peer = NULL;
	EVP_PKEY *dup;
	bool owned = false;

	if (!dh)
		crypto_raise(vm, "Invalid key agreement object");

	if (!uc_crypto_get_pkey(vm, uc_fn_arg(0), false, &peer, &owned))
		return NULL;

	if (!owned) {
		dup = EVP_PKEY_dup(peer);

		if (!dup) {
			uc_crypto_raise_openssl(vm, "EVP_PKEY_dup");
			return NULL;
		}

		peer = dup;
	}

	EVP_PKEY_free(dh->peer);
	dh->peer = peer;

	return ucv_get(_uc_fn_this_res(vm));
}

/**
 * Generates a new key pair for the parameters of the agreement.
 *
 * The previously generated private key is discarded.  An agreement created
 * with an explicit `privateKey` keeps that key.
 *
 * @function module:crypto.DiffieHellman#generateKeys
 *
 * @returns {module:crypto.DiffieHellman}
 * The agreement object itself.
 */
static uc_value_t *
uc_crypto_dh_generate_keys(uc_vm_t *vm, size_t nargs)
{
	uc_dh_t *dh = uc_fn_thisval("crypto.DiffieHellman");
	uc_value_t *options;
	EVP_PKEY *pkey;

	if (!dh)
		crypto_raise(vm, "Invalid key agreement object");

	if (!dh->generatable)
		crypto_raise(vm, "This agreement uses a key which was given to it");

	options = ucv_object_new(vm);

	if (dh->group[0]) {
		if (!strcasecmp(dh->type, "EC"))
			ucv_object_add(options, "namedCurve", ucv_string_new(dh->group));
		else
			ucv_object_add(options, "namedGroup", ucv_string_new(dh->group));
	}

	pkey = uc_crypto_generate_pkey(vm, dh->type, options);

	ucv_put(options);

	if (!pkey)
		return NULL;

	EVP_PKEY_free(dh->pkey);
	dh->pkey = pkey;
	dh->bits = EVP_PKEY_bits(pkey);

	return ucv_get(_uc_fn_this_res(vm));
}

/**
 * Returns the parameters of the agreement.
 *
 * @function module:crypto.DiffieHellman#details
 *
 * @returns {object}
 * An object with the key `type`, the `bits` of the key and, for finite field
 * and elliptic curve keys, the name of the `group` or `curve` in use.
 */
static uc_value_t *
uc_crypto_dh_details(uc_vm_t *vm, size_t nargs)
{
	uc_dh_t *dh = uc_fn_thisval("crypto.DiffieHellman");
	char group[64] = "";
	uc_value_t *rv;
	int id;

	if (!dh || !dh->pkey)
		crypto_raise(vm, "Invalid key agreement object");

	rv = ucv_object_new(vm);
	id = EVP_PKEY_get_base_id(dh->pkey);

	ucv_object_add(rv, "type", ucv_string_new(uc_crypto_pkey_type_name(id)));
	ucv_object_add(rv, "bits", ucv_int64_new(EVP_PKEY_bits(dh->pkey)));

	if (EVP_PKEY_get_utf8_string_param(dh->pkey, OSSL_PKEY_PARAM_GROUP_NAME,
	                                   group, sizeof(group), NULL))
		ucv_object_add(rv, (id == EVP_PKEY_EC) ? "curve" : "group",
		               ucv_string_new(group));

	return rv;
}

/**
 * Computes the shared secret.
 *
 * Without an argument the secret is computed with the public key set by
 * `setPublicKey()`.
 *
 * @function module:crypto.DiffieHellman#computeSecret
 *
 * @param {module:crypto.Key|string|object} [key]
 * The public key of the peer.
 *
 * @param {string} [encoding]
 * The encoding of the secret (`hex` by default).
 *
 * @returns {string}
 * The shared secret.
 *
 * @example
 * let alice = crypto.diffieHellman({ curve: 'x25519' });
 * let bob = crypto.diffieHellman({ curve: 'x25519' });
 *
 * alice.setPublicKey(bob.publicKey());
 * bob.setPublicKey(alice.publicKey());
 *
 * print(alice.computeSecret() == bob.computeSecret(), '\n');
 */
static uc_value_t *
uc_crypto_dh_compute_secret(uc_vm_t *vm, size_t nargs)
{
	uc_dh_t *dh = uc_fn_thisval("crypto.DiffieHellman");
	uc_value_t *peerval = uc_fn_arg(0);
	uc_value_t *enc = uc_fn_arg(1);
	EVP_PKEY_CTX *ctx = NULL;
	EVP_PKEY *peer = NULL;
	unsigned char *secret = NULL;
	uc_value_t *rv = NULL;
	size_t len = 0;
	bool owned = false;

	if (!dh || !dh->pkey)
		crypto_raise(vm, "Invalid key agreement object");

	if (peerval != NULL && ucv_type(peerval) != UC_NULL) {
		if (!uc_crypto_get_pkey(vm, peerval, false, &peer, &owned))
			return NULL;
	}
	else {
		peer = dh->peer;
	}

	if (!peer)
		crypto_raise(vm, "No public key of the peer is known, use setPublicKey()");

	ctx = EVP_PKEY_CTX_new(dh->pkey, NULL);

	if (!ctx) {
		if (owned)
			EVP_PKEY_free(peer);

		uc_crypto_raise_openssl(vm, "EVP_PKEY_CTX_new");
		return NULL;
	}

	if (EVP_PKEY_derive_init(ctx) <= 0 ||
	    EVP_PKEY_derive_set_peer(ctx, peer) <= 0 ||
	    EVP_PKEY_derive(ctx, NULL, &len) <= 0) {
		EVP_PKEY_CTX_free(ctx);

		if (owned)
			EVP_PKEY_free(peer);

		uc_crypto_raise_openssl(vm, "The keys cannot agree on a secret");
		return NULL;
	}

	secret = xalloc(len + 1);

	if (EVP_PKEY_derive(ctx, secret, &len) <= 0) {
		EVP_PKEY_CTX_free(ctx);
		free(secret);

		if (owned)
			EVP_PKEY_free(peer);

		uc_crypto_raise_openssl(vm, "EVP_PKEY_derive");
		return NULL;
	}

	rv = uc_crypto_encode(vm, secret, len, enc, "hex");

	free(secret);
	EVP_PKEY_CTX_free(ctx);

	if (owned)
		EVP_PKEY_free(peer);

	return rv;
}

static const uc_function_list_t dh_fns[] = {
	{ "computeSecret",	uc_crypto_dh_compute_secret },
	{ "generateKeys",	uc_crypto_dh_generate_keys },
	{ "setPublicKey",	uc_crypto_dh_set_public_key },
	{ "publicKey",		uc_crypto_dh_public_key },
	{ "privateKey",		uc_crypto_dh_private_key },
	{ "details",		uc_crypto_dh_details },
};

/**
 * Creates a key agreement object.
 *
 * @function module:crypto#diffieHellman
 *
 * @param {object} [options]
 * The key to generate, or the key to use.
 *
 * @returns {module:crypto.DiffieHellman}
 * The key agreement object.
 *
 * @example
 * let alice = crypto.diffieHellman({ namedGroup: 'ffdhe2048' });
 * let bob = crypto.diffieHellman({ namedGroup: 'ffdhe2048' });
 *
 * let secret = alice.computeSecret(bob.publicKey());
 *
 * printf('bits: %d\n', alice.details().bits);
 */
static uc_value_t *
uc_crypto_diffie_hellman(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *options = uc_fn_arg(0);
	uc_value_t *keyval, *typeval, *curveval;
	EVP_PKEY *pkey = NULL;
	const char *type = NULL;
	uc_dh_t *dh;
	bool owned = false;

	if (options == NULL || ucv_type(options) == UC_NULL)
		options = ucv_object_new(vm);
	else if (ucv_type(options) != UC_OBJECT)
		crypto_type_raise(vm, "Key agreement options must be an object");

	keyval = ucv_object_get(options, "privateKey", NULL);

	if (!keyval || ucv_type(keyval) == UC_NULL)
		keyval = ucv_object_get(options, "key", NULL);

	if (keyval && ucv_type(keyval) != UC_NULL) {
		if (!uc_crypto_get_pkey(vm, keyval, true, &pkey, &owned))
			return NULL;

		if (!uc_crypto_pkey_is_private(pkey)) {
			if (owned)
				EVP_PKEY_free(pkey);

			uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
				"Keys used for agreeing on a secret must be private keys");

			return NULL;
		}

		switch (EVP_PKEY_get_base_id(pkey)) {
		case EVP_PKEY_RSA:
		case EVP_PKEY_RSA_PSS:
		case EVP_PKEY_ED25519:
		case EVP_PKEY_ED448:
		case EVP_PKEY_DSA:
			if (owned)
				EVP_PKEY_free(pkey);

			uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
				"Keys of type %s cannot agree on a secret, use dh, ec, x25519 or x448",
				uc_crypto_pkey_type_name(EVP_PKEY_get_base_id(pkey)));

			return NULL;

		default:
			break;
		}
	}
	else {
		curveval = uc_crypto_get_string(options, "curve");

		if (!curveval)
			curveval = uc_crypto_get_string(options, "namedCurve");

		typeval = uc_crypto_get_string(options, "type");

		if (curveval) {
			type = "EC";
		}
		else if (typeval) {
			type = uc_crypto_key_type_name(ucv_string_get(typeval));

			if (!type) {
				uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "Unsupported key type '%s'",
				                      ucv_string_get(typeval));

				return NULL;
			}
		}
		else {
			type = "DH";
		}

		pkey = uc_crypto_generate_pkey(vm, type, options);

		if (!pkey)
			return NULL;

		owned = true;
	}

	dh = xalloc(sizeof(*dh));

	if (!owned) {
		pkey = EVP_PKEY_dup(pkey);

		if (!pkey) {
			free(dh);

			uc_crypto_raise_openssl(vm, "EVP_PKEY_dup");
			return NULL;
		}
	}

	dh->pkey = pkey;

	if (owned)
		uc_crypto_dh_capture(dh, pkey, type);

	keyval = ucv_object_get(options, "publicKey", NULL);

	if (keyval && ucv_type(keyval) != UC_NULL) {
		EVP_PKEY *peer = NULL;
		bool peer_owned = false;

		if (!uc_crypto_get_pkey(vm, keyval, false, &peer, &peer_owned)) {
			uc_crypto_dh_destroy(dh);
			return NULL;
		}

		if (!peer_owned) {
			EVP_PKEY *dup = EVP_PKEY_dup(peer);

			if (!dup) {
				uc_crypto_dh_destroy(dh);

				uc_crypto_raise_openssl(vm, "EVP_PKEY_dup");
				return NULL;
			}

			peer = dup;
		}

		dh->peer = peer;
	}

	return ucv_resource_new(dh_type, dh);
}

/* === SECTION MARKER === */

/* -------------------------------------------------------------------------
 * Available algorithms (Node.js getHashes, getCiphers, getCurves)
 * ---------------------------------------------------------------------- */

static int
uc_crypto_curve_cmp(const void *k1, const void *k2)
{
	uc_value_t * const *v1 = k1;
	uc_value_t * const *v2 = k2;
	uc_value_t *n1 = ucv_object_get(*v1, "name", NULL);
	uc_value_t *n2 = ucv_object_get(*v2, "name", NULL);

	return strcmp(ucv_string_get(n1), ucv_string_get(n2));
}

static int
uc_crypto_name_cmp(const void *k1, const void *k2)
{
	uc_value_t * const *v1 = k1;
	uc_value_t * const *v2 = k2;

	return strcmp(ucv_string_get(*v1), ucv_string_get(*v2));
}

static bool
uc_crypto_name_known(uc_value_t *names, const char *name)
{
	size_t i;

	for (i = 0; i < ucv_array_length(names); i++) {
		uc_value_t *known = ucv_array_get(names, i);

		if (!strcmp(ucv_string_get(known), name))
			return true;
	}

	return false;
}

/* Providers list the algorithms they implement, which is not the same as the
 * names OpenSSL knows: the name tables also list the algorithms of providers
 * which are not loaded.  Only the algorithms which both a provider implements
 * and the module can look up are worth reporting. */
static void
uc_crypto_md_iter(EVP_MD *md, void *arg)
{
	uc_value_t *names = arg;
	const char *name;

	if (!md)
		return;

	name = EVP_MD_get0_name(md);

	/* The extendable functions have no digest of their own, they need a
	 * requested length, which the hash objects of this module do not take. */
	if (!name || EVP_MD_get_size(md) <= 0 || !uc_crypto_digest(name) ||
	    uc_crypto_name_known(names, name))
		return;

	ucv_array_push(names, ucv_string_new(name));
}

/**
 * Lists the digest algorithms which are available.
 *
 * The names are the ones the module accepts for `createHash()`, `hash()`,
 * `hmac()` and the digest options of the other functions.  Each algorithm is
 * listed once, under the name its provider reports, which is not necessarily
 * the shortest name it goes by; `SHA2-256` is also accepted as `sha256` for
 * example.  The list depends on the version of OpenSSL in use and on the
 * providers it loaded.
 *
 * @function module:crypto#getHashes
 *
 * @returns {string[]}
 * The names of the available digest algorithms.
 *
 * @example
 * let hashes = crypto.getHashes();
 *
 * print(index(hashes, 'SHA2-256') >= 0, '\n');
 */
static uc_value_t *
uc_crypto_get_hashes(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *names = ucv_array_new(vm);

	EVP_MD_do_all_provided(NULL, uc_crypto_md_iter, names);
	ucv_array_sort(names, uc_crypto_name_cmp);

	return names;
}

static void
uc_crypto_cipher_iter(EVP_CIPHER *cipher, void *arg)
{
	uc_value_t *names = arg;
	const char *name;
	int mode;

	if (!cipher)
		return;

	name = EVP_CIPHER_get0_name(cipher);

	if (!name || !uc_crypto_cipher(name) || uc_crypto_name_known(names, name))
		return;

	mode = EVP_CIPHER_get_mode(cipher);

	/* The CCM variants take an initialisation vector which carries their own
	 * parameters and the ones which authenticate in CBC mode work per record,
	 * which is more setup than update() and final() can express, so they are
	 * not offered. */
	if (mode == EVP_CIPH_CCM_MODE ||
	    (mode == EVP_CIPH_CBC_MODE && (EVP_CIPHER_get_flags(cipher) & EVP_CIPH_FLAG_AEAD_CIPHER)))
		return;

	ucv_array_push(names, ucv_string_new(name));
}

/**
 * Lists the cipher algorithms which are available.
 *
 * The names are the ones the module accepts for `createCipheriv()`,
 * `createDecipheriv()` and `getCipherInfo()`.  Each algorithm is listed under
 * the name its provider reports, the aliases of the algorithms are accepted
 * too, `aes-256-gcm` for `AES-256-GCM` for example.
 *
 * The algorithms which need more setup than the cipher objects of this module
 * provide are left out, which are the CCM variants and the ones which
 * authenticate in CBC mode.
 *
 * @function module:crypto#getCiphers
 *
 * @returns {string[]}
 * The names of the available cipher algorithms.
 *
 * @example
 * let ciphers = crypto.getCiphers();
 *
 * print(index(ciphers, 'AES-256-GCM') >= 0, '\n');
 */
static uc_value_t *
uc_crypto_get_ciphers(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *names = ucv_array_new(vm);

	EVP_CIPHER_do_all_provided(NULL, uc_crypto_cipher_iter, names);
	ucv_array_sort(names, uc_crypto_name_cmp);

	return names;
}

/**
 * Reports the sizes a cipher algorithm works with.
 *
 * The lengths are in bytes.  `aead` tells whether the algorithm appends an
 * authentication tag, for which `authTagLength` of `createCipheriv()` sets the
 * size.
 *
 * The algorithms of the default provider are known by many aliases, `name` is
 * the algorithm name as given, `standardName` the one the implementing
 * provider reports for it.
 *
 * @function module:crypto#getCipherInfo
 *
 * @param {string} algorithm
 * The name of a cipher algorithm.
 *
 * @returns {?object}
 * The properties `name`, `standardName`, `keyLength`, `ivLength`,
 * `blockLength` and `aead`, or null when no loaded provider implements the
 * algorithm.
 *
 * @example
 * let info = crypto.getCipherInfo('aes-256-gcm');
 *
 * printf('%s key %d iv %d\n', info.name, info.keyLength, info.ivLength);
 */
static uc_value_t *
uc_crypto_cipher_info(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *alg = uc_fn_arg(0);
	const EVP_CIPHER *cipher;
	uc_value_t *rv;

	if (ucv_type(alg) != UC_STRING)
		crypto_type_raise(vm, "Cipher algorithm must be a string");

	cipher = uc_crypto_cipher(ucv_string_get(alg));

	if (!cipher)
		return NULL;

	rv = ucv_object_new(vm);

	ucv_object_add(rv, "name", ucv_string_new(ucv_string_get(alg)));
	ucv_object_add(rv, "standardName", ucv_string_new(EVP_CIPHER_get0_name(cipher)));
	ucv_object_add(rv, "keyLength", ucv_int64_new(EVP_CIPHER_get_key_length(cipher)));
	ucv_object_add(rv, "ivLength", ucv_int64_new(EVP_CIPHER_get_iv_length(cipher)));
	ucv_object_add(rv, "blockLength", ucv_int64_new(EVP_CIPHER_get_block_size(cipher)));
	ucv_object_add(rv, "aead", ucv_boolean_new(uc_crypto_is_aead(cipher)));

	return rv;
}

/**
 * Lists the elliptic curves which are available.
 *
 * The names are the ones accepted for `curve` and `namedCurve` of
 * `generateKeyPair()` and `diffieHellman()`.  The `alias` is the name the
 * curves are known by outside of OpenSSL, which is null for the curves without
 * one.  The curves of the key types `x25519` and `x448` are selected through
 * the key type instead.
 *
 * @function module:crypto#getCurves
 *
 * @returns {object[]}
 * The properties `name`, `alias` and `bits` of each available curve.
 *
 * @example
 * for (let curve in crypto.getCurves())
 * 	printf('%s %d\n', curve.name, curve.bits);
 */
static uc_value_t *
uc_crypto_get_curves(uc_vm_t *vm, size_t nargs)
{
	EC_builtin_curve *curves = NULL;
	uc_value_t *rv, *entry;
	EC_GROUP *group;
	const char *alias;
	size_t n, i;

	rv = ucv_array_new(vm);

	/* asking without a buffer gives the number of curves available */
	n = EC_get_builtin_curves(NULL, 0);

	if (n > 0)
		curves = xalloc(n * sizeof(*curves));

	if (!curves || EC_get_builtin_curves(curves, n) <= 0) {
		free(curves);
		return rv;
	}

	for (i = 0; i < n; i++) {
		group = EC_GROUP_new_by_curve_name(curves[i].nid);

		if (!group)
			continue;

		entry = ucv_object_new(vm);
		alias = EC_curve_nid2nist(curves[i].nid);

		ucv_object_add(entry, "name", ucv_string_new(OBJ_nid2sn(curves[i].nid)));
		ucv_object_add(entry, "alias", alias ? ucv_string_new(alias) : NULL);
		ucv_object_add(entry, "bits", ucv_int64_new(EC_GROUP_get_degree(group)));

		EC_GROUP_free(group);

		ucv_array_push(rv, entry);
	}

	free(curves);

	ucv_array_sort(rv, uc_crypto_curve_cmp);

	return rv;
}

/* === SECTION MARKER === */

/* -------------------------------------------------------------------------
 * TLS (Node.js tls.createSecureContext / tls.connect, Python ssl)
 * ---------------------------------------------------------------------- */

/**
 * Represents a TLS context.
 *
 * @class module:crypto.TLSContext
 * @hideconstructor
 */
typedef struct {
	SSL_CTX *ctx;
	bool reject_unauthorized;
	bool request_cert;

	/* The ALPN protocols in wire format.  A context uses them to announce
	 * protocols when connecting and to select one when accepting. */
	unsigned char *alpn;
	size_t alpn_len;
} uc_tlsctx_t;

/**
 * Represents a TLS socket.
 *
 * @class module:crypto.TLSSocket
 * @hideconstructor
 */
typedef struct {
	SSL *ssl;
	int fd;
	bool own_fd;
	bool connected;
	bool closed;
	bool server;

	/* I/O direction an unfinished operation waits for, one of UC_TLS_WANT_* */
	unsigned int want;

	/* Plaintext of a write which the transport could not take yet.  OpenSSL
	 * requires resuming an unfinished SSL_write() with the very same data,
	 * so the socket retains ownership of the buffer until it is drained. */
	unsigned char *wbuf;
	size_t wlen;

	/* Plaintext the peer sent after the handshake which was read to take in
	 * the session tickets of a TLS 1.3 connection, kept until read() hands it
	 * over. */
	unsigned char *rbuf;
	size_t rlen, rcap;
} uc_tlssock_t;

#define UC_TLS_WANT_NONE	0
#define UC_TLS_WANT_READ	(1u << 0)
#define UC_TLS_WANT_WRITE	(1u << 1)

/* Maximum time in milliseconds to wait for the peer's close_notify */
#define UC_CRYPTO_TLS_SHUTDOWN_TIMEOUT_MS 1000

static void
uc_crypto_tlsctx_destroy(void *ud)
{
	uc_tlsctx_t *c = ud;

	if (c) {
		/* a context released by TLSSocket close has no SSL_CTX anymore */
		SSL_CTX_free(c->ctx);
		free(c->alpn);
		free(c);
	}
}

/* The protocols of the context are preferred over the ones of the peer. */
static int
uc_crypto_tls_alpn_select(SSL *ssl, const unsigned char **out, unsigned char *outlen,
                          const unsigned char *in, unsigned int inlen, void *arg)
{
	uc_tlsctx_t *c = arg;

	if (!c->alpn || !c->alpn_len)
		return SSL_TLSEXT_ERR_NOACK;

	if (SSL_select_next_proto((unsigned char **)out, outlen, c->alpn,
	                          (unsigned int)c->alpn_len, in, inlen) != OPENSSL_NPN_NEGOTIATED)
		return SSL_TLSEXT_ERR_NOACK;

	return SSL_TLSEXT_ERR_OK;
}

/* Encodes a list of protocol names in the length prefixed wire format ALPN
 * uses and stores it in the context. */
static bool
uc_crypto_tls_set_alpn(uc_vm_t *vm, uc_tlsctx_t *c, uc_value_t *protocols)
{
	unsigned char *wire;
	size_t len = 0, pos = 0;

	if (ucv_type(protocols) != UC_ARRAY) {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE,
		                      "ALPN protocols must be an array of strings");
		return false;
	}

	for (size_t i = 0; i < ucv_array_length(protocols); i++)
		if (ucv_type(ucv_array_get(protocols, i)) == UC_STRING)
			len += ucv_string_length(ucv_array_get(protocols, i)) + 1;

	if (!len)
		return true;

	wire = xalloc(len);

	for (size_t i = 0; i < ucv_array_length(protocols); i++) {
		uc_value_t *p = ucv_array_get(protocols, i);
		size_t plen;

		if (ucv_type(p) != UC_STRING)
			continue;

		plen = ucv_string_length(p);

		if (plen > 255 || plen + pos > len) {
			free(wire);
			uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
			                      "Invalid ALPN protocol name");
			return false;
		}

		wire[pos++] = (unsigned char)plen;
		memcpy(wire + pos, ucv_string_get(p), plen);
		pos += plen;
	}

	free(c->alpn);

	c->alpn = wire;
	c->alpn_len = pos;

	SSL_CTX_set_alpn_select_cb(c->ctx, uc_crypto_tls_alpn_select, c);

	return true;
}

static void
uc_crypto_tlssock_destroy(void *ud)
{
	uc_tlssock_t *s = ud;

	if (!s)
		return;

	if (s->ssl)
		SSL_free(s->ssl);

	free(s->wbuf);
	free(s->rbuf);

	if (s->own_fd && s->fd >= 0)
		close(s->fd);
}

static int
uc_crypto_tls_version(const char *version)
{
	if (!strcasecmp(version, "TLSv1") || !strcasecmp(version, "TLSv1.0"))
		return TLS1_VERSION;

	if (!strcasecmp(version, "TLSv1.1"))
		return TLS1_1_VERSION;

	if (!strcasecmp(version, "TLSv1.2"))
		return TLS1_2_VERSION;

	if (!strcasecmp(version, "TLSv1.3"))
		return TLS1_3_VERSION;

	return 0;
}

static bool
uc_crypto_is_pem(const char *str)
{
	return str && !strncmp(str, "-----BEGIN", 10);
}

static bool
uc_crypto_is_ip_address(const char *str)
{
	unsigned char buf[16];

	return inet_pton(AF_INET, str, buf) == 1 ||
	       inet_pton(AF_INET6, str, buf) == 1;
}

static bool
uc_crypto_tls_add_ca(uc_vm_t *vm, SSL_CTX *ctx, uc_value_t *ca)
{
	if (ucv_type(ca) == UC_ARRAY) {
		for (size_t i = 0; i < ucv_array_length(ca); i++)
			if (!uc_crypto_tls_add_ca(vm, ctx, ucv_array_get(ca, i)))
				return false;

		return true;
	}

	if (ucv_type(ca) != UC_STRING) {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE,
		                      "CA must be a PEM string, path or array");
		return false;
	}

	const char *str = ucv_string_get(ca);

	if (uc_crypto_is_pem(str)) {
		BIO *bio = BIO_new_mem_buf(str, (int)ucv_string_length(ca));
		X509_STORE *store = SSL_CTX_get_cert_store(ctx);
		X509 *cert;

		if (!bio) {
			uc_crypto_raise_openssl(vm, "BIO_new_mem_buf");
			return false;
		}

		while ((cert = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
			if (!X509_STORE_add_cert(store, cert))
				ERR_clear_error(); /* duplicate certificates are fine */

			X509_free(cert);
		}

		ERR_clear_error();
		BIO_free(bio);

		return true;
	}

	if (!SSL_CTX_load_verify_locations(ctx, str, NULL)) {
		uc_crypto_raise_openssl(vm, "SSL_CTX_load_verify_locations");
		return false;
	}

	return true;
}

static bool
uc_crypto_tls_load_cert(uc_vm_t *vm, SSL_CTX *ctx, uc_value_t *certval)
{
	if (ucv_type(certval) != UC_STRING) {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE,
		                      "Certificate must be a PEM string or path");
		return false;
	}

	const char *str = ucv_string_get(certval);

	if (!uc_crypto_is_pem(str)) {
		if (!SSL_CTX_use_certificate_chain_file(ctx, str)) {
			uc_crypto_raise_openssl(vm, "SSL_CTX_use_certificate_chain_file");
			return false;
		}

		return true;
	}

	BIO *bio = BIO_new_mem_buf(str, (int)ucv_string_length(certval));
	X509 *cert;
	bool first = true;

	if (!bio) {
		uc_crypto_raise_openssl(vm, "BIO_new_mem_buf");
		return false;
	}

	while ((cert = PEM_read_bio_X509(bio, NULL, NULL, NULL)) != NULL) {
		if (first) {
			if (!SSL_CTX_use_certificate(ctx, cert)) {
				X509_free(cert);
				BIO_free(bio);
				uc_crypto_raise_openssl(vm, "SSL_CTX_use_certificate");
				return false;
			}

			X509_free(cert);
			first = false;
		}
		else if (!SSL_CTX_add_extra_chain_cert(ctx, cert)) {
			X509_free(cert);
			BIO_free(bio);
			uc_crypto_raise_openssl(vm, "SSL_CTX_add_extra_chain_cert");
			return false;
		}
	}

	ERR_clear_error();
	BIO_free(bio);

	if (first) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "No certificate found in PEM data");
		return false;
	}

	return true;
}

static bool
uc_crypto_tls_load_key(uc_vm_t *vm, SSL_CTX *ctx, uc_value_t *keyval,
                       const char *passphrase)
{
	if (ucv_type(keyval) != UC_STRING) {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE,
		                      "Private key must be a PEM string or path");
		return false;
	}

	const char *str = ucv_string_get(keyval);

	if (!uc_crypto_is_pem(str)) {
		if (!SSL_CTX_use_PrivateKey_file(ctx, str, SSL_FILETYPE_PEM)) {
			uc_crypto_raise_openssl(vm, "SSL_CTX_use_PrivateKey_file");
			return false;
		}

		return true;
	}

	BIO *bio = BIO_new_mem_buf(str, (int)ucv_string_length(keyval));
	EVP_PKEY *pkey;

	if (!bio) {
		uc_crypto_raise_openssl(vm, "BIO_new_mem_buf");
		return false;
	}

	pkey = PEM_read_bio_PrivateKey(bio, NULL, uc_crypto_pem_pass_cb,
	                               (void *)passphrase);
	BIO_free(bio);

	if (!pkey) {
		uc_crypto_raise_openssl(vm, "Unable to parse private key");
		return false;
	}

	if (!SSL_CTX_use_PrivateKey(ctx, pkey)) {
		EVP_PKEY_free(pkey);
		uc_crypto_raise_openssl(vm, "SSL_CTX_use_PrivateKey");
		return false;
	}

	EVP_PKEY_free(pkey);

	return true;
}

/**
 * Creates a TLS context.
 *
 * The options object accepts:
 *
 *   - `ca`: a CA bundle PEM string, path or array thereof
 *   - `cert` / `key`: PEM strings or file paths
 *   - `passphrase`: passphrase for an encrypted private key
 *   - `rejectUnauthorized`: verify the peer (default `true`)
 *   - `requestCert`: request a client certificate in server mode
 *   - `minVersion` / `maxVersion`: `TLSv1`, `TLSv1.1`, `TLSv1.2`, `TLSv1.3`
 *   - `ciphers` / `ciphersuites`: OpenSSL cipher selection strings
 *   - `alpnProtocols`: preferred application protocols, e.g. `['h2', 'http/1.1']`
 *   - `verifyDepth`: maximum depth of the peer certificate chain
 *   - `sessionTimeout`: seconds a session of this context may be resumed for,
 *     `7200` by default
 *
 * A context hands out sessions its peer can resume later, which
 * `TLSSocket#getSession()` returns and `TLSContext#connect()` accepts again.
 * Resuming needs the context which issued the session, the tickets a server
 * sends are tied to it.
 *
 * @function module:crypto#createSecureContext
 *
 * @param {object} [options]
 * TLS context options.
 *
 * @returns {module:crypto.TLSContext}
 * A new TLS context.
 *
 * @example
 * let ctx = crypto.createSecureContext({ ca: caPem });
 * let sock = ctx.connect({ host: 'example.com', port: 443 });
 * sock.write('GET / HTTP/1.0\r\n\r\n');
 * printf('%s', sock.read());
 * sock.close();
 */
static uc_value_t *
uc_crypto_create_secure_context(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *options = uc_fn_arg(0);
	uc_tlsctx_t *c;
	SSL_CTX *ctx;
	uc_value_t *ca, *cert, *key, *v;

	ctx = SSL_CTX_new(TLS_method());

	if (!ctx) {
		uc_crypto_raise_openssl(vm, "SSL_CTX_new");
		return NULL;
	}

	SSL_CTX_set_options(ctx, SSL_OP_NO_COMPRESSION);
	SSL_CTX_set_verify(ctx, SSL_VERIFY_NONE, NULL);

	/* A server hands out sessions a peer can resume only when it has a session
	 * id context, which the tickets a TLS 1.3 server sends need as well. */
	SSL_CTX_set_session_id_context(ctx, (const unsigned char *)"ucode",
	                               sizeof("ucode") - 1);

	c = xalloc(sizeof(*c));
	c->ctx = ctx;
	c->reject_unauthorized = true;
	c->request_cert = false;

	/* the selection callback refers to the context itself, so it can be
	 * installed once the context structure exists */
	SSL_CTX_set_alpn_select_cb(ctx, uc_crypto_tls_alpn_select, c);

	if (ucv_type(options) == UC_OBJECT) {
		c->reject_unauthorized = uc_crypto_get_bool(options,
			"rejectUnauthorized", true);
		c->request_cert = uc_crypto_get_bool(options, "requestCert", false);

		ca = ucv_object_get(options, "ca", NULL);

		if (ca && ucv_type(ca) != UC_NULL) {
			if (!uc_crypto_tls_add_ca(vm, ctx, ca)) {
				uc_crypto_tlsctx_destroy(c);
				return NULL;
			}
		}
		else if (c->reject_unauthorized) {
			SSL_CTX_set_default_verify_paths(ctx);
		}

		cert = ucv_object_get(options, "cert", NULL);
		key = ucv_object_get(options, "key", NULL);

		if (cert && ucv_type(cert) != UC_NULL &&
		    !uc_crypto_tls_load_cert(vm, ctx, cert)) {
			uc_crypto_tlsctx_destroy(c);
			return NULL;
		}

		if (key && ucv_type(key) != UC_NULL) {
			uc_value_t *passval = uc_crypto_get_string(options, "passphrase");
			const char *pass = passval ? ucv_string_get(passval) : NULL;

			if (!uc_crypto_tls_load_key(vm, ctx, key, pass)) {
				uc_crypto_tlsctx_destroy(c);
				return NULL;
			}
		}

		if (cert && key && !SSL_CTX_check_private_key(ctx)) {
			uc_crypto_raise_openssl(vm, "SSL_CTX_check_private_key");
			uc_crypto_tlsctx_destroy(c);
			return NULL;
		}

		v = ucv_object_get(options, "minVersion", NULL);

		if (ucv_type(v) == UC_STRING &&
		    !SSL_CTX_set_min_proto_version(ctx, uc_crypto_tls_version(ucv_string_get(v)))) {
			uc_crypto_raise_openssl(vm, "SSL_CTX_set_min_proto_version");
			uc_crypto_tlsctx_destroy(c);
			return NULL;
		}

		v = ucv_object_get(options, "maxVersion", NULL);

		if (ucv_type(v) == UC_STRING &&
		    !SSL_CTX_set_max_proto_version(ctx, uc_crypto_tls_version(ucv_string_get(v)))) {
			uc_crypto_raise_openssl(vm, "SSL_CTX_set_max_proto_version");
			uc_crypto_tlsctx_destroy(c);
			return NULL;
		}

		v = ucv_object_get(options, "ciphers", NULL);

		if (ucv_type(v) == UC_STRING &&
		    !SSL_CTX_set_cipher_list(ctx, ucv_string_get(v))) {
			uc_crypto_raise_openssl(vm, "SSL_CTX_set_cipher_list");
			uc_crypto_tlsctx_destroy(c);
			return NULL;
		}

#ifndef OPENSSL_NO_TLS1_3
		v = ucv_object_get(options, "ciphersuites", NULL);

		if (ucv_type(v) == UC_STRING &&
		    !SSL_CTX_set_ciphersuites(ctx, ucv_string_get(v))) {
			uc_crypto_raise_openssl(vm, "SSL_CTX_set_ciphersuites");
			uc_crypto_tlsctx_destroy(c);
			return NULL;
		}
#endif

		v = ucv_object_get(options, "verifyDepth", NULL);

		if (ucv_type(v) == UC_INTEGER)
			SSL_CTX_set_verify_depth(ctx, (int)ucv_int64_get(v));

		/* how long a session of this context stays resumable */
		v = ucv_object_get(options, "sessionTimeout", NULL);

		if (ucv_type(v) == UC_INTEGER && ucv_int64_get(v) >= 0)
			SSL_CTX_set_timeout(ctx, (long)ucv_int64_get(v));

		v = ucv_object_get(options, "alpnProtocols", NULL);

		if (v && ucv_type(v) != UC_NULL) {
			if (!uc_crypto_tls_set_alpn(vm, c, v)) {
				uc_crypto_tlsctx_destroy(c);
				return NULL;
			}

			/* the same list is announced by this context when it connects */
			if (c->alpn_len &&
			    SSL_CTX_set_alpn_protos(ctx, c->alpn, (unsigned int)c->alpn_len) != 0) {
				uc_crypto_tlsctx_destroy(c);
				return NULL;
			}
		}
	}

	return ucv_resource_new(tlsctx_type, c);
}

static int
uc_crypto_tcp_connect(const char *host, const char *port)
{
	struct addrinfo hints, *res, *rp;
	int fd = -1;

	memset(&hints, 0, sizeof(hints));
	hints.ai_family = AF_UNSPEC;
	hints.ai_socktype = SOCK_STREAM;
#ifdef AI_ADDRCONFIG
	hints.ai_flags = AI_ADDRCONFIG;
#endif

	if (getaddrinfo(host, port, &hints, &res) != 0)
		return -1;

	for (rp = res; rp != NULL; rp = rp->ai_next) {
		fd = socket(rp->ai_family, rp->ai_socktype, rp->ai_protocol);

		if (fd < 0)
			continue;

		fcntl(fd, F_SETFD, FD_CLOEXEC);

		if (connect(fd, rp->ai_addr, rp->ai_addrlen) == 0)
			break;

		close(fd);
		fd = -1;
	}

	freeaddrinfo(res);

	return fd;
}

/* -------------------------------------------------------------------------
 * Socket BIO
 *
 * OpenSSL's built-in socket BIO sends with plain send(), which raises
 * SIGPIPE and thereby kills the interpreter when a peer has already
 * closed the connection.  The socket module avoids this by using
 * MSG_NOSIGNAL, so TLS uses a custom BIO method doing the same.
 * ---------------------------------------------------------------------- */

#ifndef MSG_NOSIGNAL
# define MSG_NOSIGNAL 0
#endif

typedef struct {
	int fd;
} uc_bio_fd_t;

static BIO_METHOD *tls_bio_method = NULL;

static int
uc_crypto_bio_create(BIO *bio)
{
	uc_bio_fd_t *d = calloc(1, sizeof(*d));

	if (!d)
		return 0;

	d->fd = -1;

	BIO_set_init(bio, 1);
	BIO_set_data(bio, d);
	BIO_set_shutdown(bio, 0);

	return 1;
}

static int
uc_crypto_bio_destroy(BIO *bio)
{
	uc_bio_fd_t *d;

	if (!bio)
		return 0;

	d = BIO_get_data(bio);

	/* the descriptor is owned by ucode, it is never closed from here */
	free(d);
	BIO_set_data(bio, NULL);

	return 1;
}

static int
uc_crypto_bio_read(BIO *bio, char *buf, int len)
{
	uc_bio_fd_t *d = BIO_get_data(bio);
	ssize_t r;

	if (!d || !buf || len <= 0)
		return 0;

	r = recv(d->fd, buf, (size_t)len, 0);

	if (r < 0) {
		if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
			BIO_set_flags(bio, BIO_FLAGS_READ | BIO_FLAGS_SHOULD_RETRY);

		return -1;
	}

	return (int)r;
}

static int
uc_crypto_bio_write(BIO *bio, const char *buf, int len)
{
	uc_bio_fd_t *d = BIO_get_data(bio);
	ssize_t r;

	if (!d || d->fd < 0 || !buf || len <= 0)
		return 0;

	r = send(d->fd, buf, (size_t)len, MSG_NOSIGNAL);

	if (r < 0) {
		if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)
			BIO_set_flags(bio, BIO_FLAGS_WRITE | BIO_FLAGS_SHOULD_RETRY);

		return -1;
	}

	return (int)r;
}

static int
uc_crypto_bio_puts(BIO *bio, const char *str)
{
	if (!str)
		return -1;

	return uc_crypto_bio_write(bio, str, (int)strlen(str));
}

static long
uc_crypto_bio_ctrl(BIO *bio, int cmd, long arg1, void *arg2)
{
	uc_bio_fd_t *d = BIO_get_data(bio);

	if (!d)
		return -1;

	switch (cmd) {
	case BIO_C_SET_FD:
		/* BIO_set_fd() passes the close flag in arg1 and the descriptor in arg2 */
		if (arg2)
			d->fd = *(int *)arg2;
		else
			d->fd = (int)arg1;

		BIO_set_init(bio, 1);

		return 1;

	case BIO_C_GET_FD:
		if (arg2)
			*(int *)arg2 = d->fd;

		return d->fd;

	case BIO_CTRL_GET_CLOSE:
		return BIO_get_shutdown(bio);

	case BIO_CTRL_SET_CLOSE:
		BIO_set_shutdown(bio, (int)arg1);

		return 1;

	case BIO_CTRL_PENDING:
	case BIO_CTRL_WPENDING:
	case BIO_CTRL_EOF:
		return 0;

	case BIO_CTRL_FLUSH:
	case BIO_CTRL_PUSH:
	case BIO_CTRL_POP:
		return 1;

	default:
		return 0;
	}
}

static const BIO_METHOD *
uc_crypto_bio_method(void)
{
	BIO_METHOD *m;

	if (tls_bio_method)
		return tls_bio_method;

	m = BIO_meth_new(BIO_TYPE_DESCRIPTOR, "ucode_tls");

	if (!m)
		return NULL;

	BIO_meth_set_create(m, uc_crypto_bio_create);
	BIO_meth_set_destroy(m, uc_crypto_bio_destroy);
	BIO_meth_set_read(m, uc_crypto_bio_read);
	BIO_meth_set_write(m, uc_crypto_bio_write);
	BIO_meth_set_puts(m, uc_crypto_bio_puts);
	BIO_meth_set_gets(m, NULL);
	BIO_meth_set_ctrl(m, uc_crypto_bio_ctrl);

	tls_bio_method = m;

	return tls_bio_method;
}

/**
 * Attaches the file descriptor to the SSL session.
 *
 * Unlike SSL_set_fd() this uses the SIGPIPE suppressing BIO method above.
 * On platforms without MSG_NOSIGNAL SIGPIPE is disabled on the socket
 * itself instead.  The descriptor stays owned by ucode in either case.
 */
static bool
uc_crypto_tls_set_fd(uc_vm_t *vm, SSL *ssl, int fd)
{
	const BIO_METHOD *method = uc_crypto_bio_method();
	BIO *bio;

	if (!method) {
		uc_crypto_raise_openssl(vm, "BIO_meth_new");
		return false;
	}

#if defined(SO_NOSIGPIPE)
	int on = 1;

	setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &on, sizeof(on));
#endif

	bio = BIO_new(method);

	if (!bio) {
		uc_crypto_raise_openssl(vm, "BIO_new");
		return false;
	}

	BIO_set_fd(bio, fd, BIO_NOCLOSE);

	/* SSL_set_bio() takes ownership of bio, even on failure */
	SSL_set_bio(ssl, bio, bio);

	return true;
}

/**
 * Resolves a file descriptor number from the given value.
 *
 * Accepts plain descriptor numbers as well as any value implementing a
 * `fileno()` method - which includes `socket` module resources - following the
 * convention shared by the socket, serial and uloop modules.  A `fileno()`
 * method not returning an integer (such as the `null` reported by closed
 * sockets) is rejected.
 *
 * When `quiet` is true, no exception is raised on invalid inputs.  Exceptions
 * raised by a user supplied `fileno()` method are propagated in any case.
 */
static bool
uc_crypto_get_fd(uc_vm_t *vm, uc_value_t *val, int *fd, bool quiet)
{
	uc_value_t *fn, *rv;
	int64_t n;

	fn = ucv_property_get(val, "fileno");
	errno = 0;

	if (ucv_is_callable(fn)) {
		uc_vm_stack_push(vm, ucv_get(val));
		uc_vm_stack_push(vm, ucv_get(fn));

		if (uc_vm_call(vm, true, 0) != EXCEPTION_NONE)
			return false;

		rv = uc_vm_stack_pop(vm);
		n = ucv_int64_get(rv);

		if (ucv_type(rv) != UC_INTEGER)
			n = -1;

		ucv_put(rv);
	}
	else {
		ucv_get(val);
		n = ucv_int64_get(val);
		ucv_put(val);
	}

	if (errno != 0 || n < 0 || n > (int64_t)INT_MAX) {
		if (!quiet)
			uc_vm_raise_exception(vm, EXCEPTION_TYPE, "Invalid file descriptor number");

		return false;
	}

	*fd = (int)n;

	return true;
}

/**
 * Checks that the descriptor backing a TLS socket is still valid.
 *
 * TLS sockets which do not own their descriptor derive it from the value they
 * have been created from - a socket resource or an object carrying a
 * `fileno()` method.  Since the BIO of the SSL object refers to a bare
 * descriptor number, a descriptor closed through that value would make
 * subsequent TLS operations act on a possibly recycled descriptor, so such
 * sockets are refused unless the value still reports the very same descriptor
 * and that descriptor is open.
 *
 * When `quiet` is true, no exception is raised for a stale descriptor.
 */
static bool
uc_crypto_tlssock_fd_open(uc_vm_t *vm, uc_value_t *self, uc_tlssock_t *s, bool quiet)
{
	int fd;

	if (s->own_fd)
		return true;

	if (!uc_crypto_get_fd(vm, ucv_resource_value_get(self, 0), &fd, quiet))
		return false;

	if (fd != s->fd || fcntl(fd, F_GETFD) == -1) {
		if (!quiet)
			uc_vm_raise_exception(vm, EXCEPTION_TYPE, "The wrapped socket has been closed");

		return false;
	}

	return true;
}

/**
 * Checks whether the given descriptor refers to a listening socket.
 */
static bool
uc_crypto_tls_fd_listening(int fd)
{
	int listening = 0;
	socklen_t len = sizeof(listening);

	if (getsockopt(fd, SOL_SOCKET, SO_ACCEPTCONN, &listening, &len) < 0)
		return false;

	return listening;
}

/**
 * Waits at most the given number of milliseconds until the given descriptor
 * becomes readable, or writable when `for_write` is set.
 */
static bool
uc_crypto_tls_fd_wait(int fd, int timeout_ms, bool for_write)
{
	struct pollfd pfd = {
		.fd = fd,
		.events = for_write ? POLLOUT : POLLIN
	};

	int rc;

	do {
		rc = poll(&pfd, 1, timeout_ms);
	} while (rc < 0 && errno == EINTR);

	return rc > 0;
}

/**
 * Returns the number of milliseconds elapsed since an arbitrary monotonic
 * reference point.
 */
static uint64_t
uc_crypto_monotonic_ms(void)
{
	struct timespec ts;

	if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0)
		return 0;

	return (uint64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

/**
 * Performs the TLS shutdown handshake, giving up once the given timeout expires.
 *
 * OpenSSL blocks in SSL_shutdown() while waiting for the close_notify alert of
 * the peer. To keep closing a TLS socket bounded, the descriptor is temporarily
 * put into non-blocking mode and the shutdown is retried as long as the peer
 * keeps responding within the remaining time.
 */
static int
uc_crypto_tls_shutdown(uc_tlssock_t *s, int timeout_ms)
{
	uint64_t deadline = uc_crypto_monotonic_ms() + timeout_ms;
	int orig_flags;
	int rc;

	orig_flags = fcntl(s->fd, F_GETFL);

	if (orig_flags == -1 || (orig_flags & O_NONBLOCK))
		return SSL_shutdown(s->ssl);

	if (fcntl(s->fd, F_SETFL, orig_flags | O_NONBLOCK) < 0)
		return SSL_shutdown(s->ssl);

	while ((rc = SSL_shutdown(s->ssl)) < 0) {
		int err = SSL_get_error(s->ssl, rc);
		uint64_t now;

		if (err != SSL_ERROR_WANT_READ && err != SSL_ERROR_WANT_WRITE)
			break;

		now = uc_crypto_monotonic_ms();

		if (now >= deadline)
			break;

		if (!uc_crypto_tls_fd_wait(s->fd, (int)(deadline - now), err == SSL_ERROR_WANT_WRITE))
			break;
	}

	fcntl(s->fd, F_SETFL, orig_flags);

	return rc;
}

/**
 * Advances the TLS handshake by a single step.
 *
 * Returns UC_TLS_HS_DONE once the handshake completed, UC_TLS_HS_PENDING when
 * the descriptor needs more I/O first - which can only happen on a non-blocking
 * descriptor - and UC_TLS_HS_ERROR on failure.
 */
enum {
	UC_TLS_HS_DONE,
	UC_TLS_HS_PENDING,
	UC_TLS_HS_ERROR,
};

static int
uc_crypto_tls_handshake_step(uc_tlssock_t *s)
{
	int rc, err;

	rc = s->server ? SSL_accept(s->ssl) : SSL_connect(s->ssl);

	if (rc == 1) {
		s->connected = true;
		s->want = UC_TLS_WANT_NONE;

		return UC_TLS_HS_DONE;
	}

	err = SSL_get_error(s->ssl, rc);

	if (err == SSL_ERROR_WANT_READ)
		s->want = UC_TLS_WANT_READ;
	else if (err == SSL_ERROR_WANT_WRITE)
		s->want = UC_TLS_WANT_WRITE;
	else
		return UC_TLS_HS_ERROR;

	return UC_TLS_HS_PENDING;
}

/**
 * Hands OpenSSL the pending plaintext of a non-blocking write.
 *
 * Returns true when everything has been handed over, false while the transport
 * is not ready yet and raises an exception on failure.
 */
static bool
uc_crypto_tls_write_drain(uc_vm_t *vm, uc_tlssock_t *s)
{
	int rc, err;

	if (!s->wlen)
		return true;

	rc = SSL_write(s->ssl, s->wbuf, (int)s->wlen);

	if (rc == (int)s->wlen) {
		free(s->wbuf);
		s->wbuf = NULL;
		s->wlen = 0;
		s->want = UC_TLS_WANT_NONE;

		return true;
	}

	err = SSL_get_error(s->ssl, rc);

	if (err == SSL_ERROR_WANT_READ)
		s->want = UC_TLS_WANT_READ;
	else if (err == SSL_ERROR_WANT_WRITE)
		s->want = UC_TLS_WANT_WRITE;
	else
		goto err;

	return false;

err:
	free(s->wbuf);
	s->wbuf = NULL;
	s->wlen = 0;
	s->want = UC_TLS_WANT_NONE;

	uc_crypto_raise_openssl(vm, "SSL_write");

	return false;
}

/**
 * Completes the TLS handshake.
 *
 * On a non-blocking descriptor a pending handshake is reported as success with
 * the required I/O direction recorded, so that callers do not mistake it for a
 * connection failure.
 */
static bool
uc_crypto_tls_handshake(uc_vm_t *vm, uc_tlssock_t *s, bool server)
{
	s->server = server;

	switch (uc_crypto_tls_handshake_step(s)) {
	case UC_TLS_HS_DONE:
	case UC_TLS_HS_PENDING:
		return true;

	default:
		uc_crypto_raise_openssl(vm, "TLS handshake");
		return false;
	}
}

/**
 * Performs the TLS handshake unless it has been completed already.
 *
 * Sockets created with the `handshake` option disabled remain unconnected
 * until this helper is invoked either explicitly through TLSSocket#handshake()
 * or implicitly by the first read or write.
 */
static bool
uc_crypto_tls_ensure_handshake(uc_vm_t *vm, uc_tlssock_t *s)
{
	if (s->connected)
		return true;

	switch (uc_crypto_tls_handshake_step(s)) {
	case UC_TLS_HS_DONE:
		return true;

	case UC_TLS_HS_PENDING:
		/* the handshake needs more I/O, no data can be exchanged yet */
		return false;

	default:
		uc_crypto_raise_openssl(vm, "TLS handshake");
		return false;
	}
}

/* A TLS 1.3 peer sends the tickets which make a session resumable after the
 * handshake completed, so a session taken right after connecting is not
 * resumable until the records carrying them were read.  Read whatever is
 * already waiting for us without blocking, up to a limit; plaintext which the
 * peer sent as application data is kept until read() hands it over. */
#define UC_TLS_TICKET_DRAIN_LIMIT	(64 * 1024)

static void
uc_crypto_tls_take_tickets(uc_tlssock_t *s)
{
	struct pollfd pfd = { .fd = s->fd, .events = POLLIN };
	unsigned char buf[4096];
	int orig_flags, n;

	if (!s->connected || s->server || !s->ssl || s->fd < 0)
		return;

	/* a TLS 1.2 peer sends its ticket as part of the handshake */
	if (SSL_version(s->ssl) < TLS1_3_VERSION)
		return;

	orig_flags = fcntl(s->fd, F_GETFL);

	if (orig_flags < 0)
		return;

	if (!(orig_flags & O_NONBLOCK) &&
	    fcntl(s->fd, F_SETFL, orig_flags | O_NONBLOCK) < 0)
		return;

	while (s->rlen < UC_TLS_TICKET_DRAIN_LIMIT &&
	       (SSL_pending(s->ssl) > 0 || poll(&pfd, 1, 0) == 1)) {
		n = SSL_read(s->ssl, buf, sizeof(buf));

		if (n <= 0)
			break;

		if (s->rlen + (size_t)n > s->rcap) {
			s->rcap = s->rlen + (size_t)n;
			s->rbuf = xrealloc(s->rbuf, s->rcap);
		}

		memcpy(s->rbuf + s->rlen, buf, (size_t)n);
		s->rlen += (size_t)n;
	}

	if (!(orig_flags & O_NONBLOCK))
		fcntl(s->fd, F_SETFL, orig_flags);

	s->want = UC_TLS_WANT_NONE;

	/* a record which could not be completed yet is one this helper retries
	 * with the next read of the socket */
	ERR_clear_error();
}

/* Hands over the plaintext read ahead by uc_crypto_tls_take_tickets(). */
static uc_value_t *
uc_crypto_tls_read_buffered(uc_tlssock_t *s, size_t len)
{
	uc_value_t *rv;
	size_t take;

	if (!s->rlen)
		return NULL;

	take = s->rlen < len ? s->rlen : len;
	rv = ucv_string_new_length((char *)s->rbuf, take);

	s->rlen -= take;

	if (!s->rlen) {
		free(s->rbuf);
		s->rbuf = NULL;
		s->rcap = 0;
	}
	else {
		memmove(s->rbuf, s->rbuf + take, s->rlen);
	}

	return rv;
}

/**
 * Creates a TLS socket resource.
 *
 * When the descriptor is not owned by the new resource, `owner` is stored in
 * the first value slot of the resource which both keeps the descriptor source
 * alive for as long as the TLS socket exists and allows checking that the
 * descriptor is still open.
 */
static uc_value_t *
uc_crypto_tls_socket_new(uc_vm_t *vm, SSL *ssl, int fd, bool own_fd,
                         uc_value_t *owner)
{
	uc_tlssock_t *s = NULL;
	uc_value_t *rv;

	rv = ucv_resource_create_ex(vm, "crypto.TLSSocket", (void **)&s, 1, sizeof(*s));

	if (!rv)
		return NULL;

	s->ssl = ssl;
	s->fd = fd;
	s->own_fd = own_fd;
	s->connected = false;
	s->closed = false;
	s->want = UC_TLS_WANT_NONE;

	if (!own_fd)
		ucv_resource_value_set(rv, 0, ucv_get(owner));

	return rv;
}

/**
 * Connects to a TLS peer.
 *
 * The options object accepts either an existing descriptor source - a
 * `socket` module resource, a descriptor number or an object with a
 * `fileno()` method - or a `host`/`port` pair, plus `servername`,
 * `rejectUnauthorized`, `ca`, `cert`, `key` and `session`.
 *
 * A `session` is one a previous connection handed out through
 * `TLSSocket#getSession()`; giving one asks the peer to resume that session
 * instead of negotiating a new one.
 *
 * Setting `handshake` to `false` creates the TLS socket without performing the
 * handshake, leaving the connection in plain text until `handshake()` is called
 * or until data is read or written, which then triggers the handshake.
 *
 * @function module:crypto.TLSContext#connect
 *
 * @param {object} options
 * Connection options.
 *
 * @returns {module:crypto.TLSSocket}
 * A connected TLS socket.
 *
 * @example
 * let first = ctx.connect({ host: 'example.com', port: 443 });
 * let session = first.getSession();
 *
 * first.close();
 *
 * let second = ctx.connect({ host: 'example.com', port: 443, session: session });
 *
 * print(second.resumed(), '\n');
 */
static uc_value_t *
uc_crypto_tls_connect(uc_vm_t *vm, size_t nargs)
{
	uc_tlsctx_t *c = uc_fn_thisval("crypto.TLSContext");
	uc_value_t *options = uc_fn_arg(0);
	uc_value_t *sock, *host, *port, *servername, *reject, *opt, *session;
	const char *hoststr = NULL, *portstr = NULL, *sniname = NULL;
	bool reject_unauth, own_fd = false, eager = true;
	SSL_SESSION *sess = NULL;
	const unsigned char *p;
	int fd = -1;
	SSL *ssl;
	uc_value_t *rv;
	char portbuf[16];

	if (!c)
		crypto_raise(vm, "Invalid TLS context");

	if (!c->ctx)
		crypto_raise(vm, "The TLS context is closed");

	if (ucv_type(options) != UC_OBJECT)
		crypto_type_raise(vm, "Connection options must be an object");

	sock = ucv_object_get(options, "socket", NULL);
	host = ucv_object_get(options, "host", NULL);
	port = ucv_object_get(options, "port", NULL);
	servername = ucv_object_get(options, "servername", NULL);
	reject = ucv_object_get(options, "rejectUnauthorized", NULL);
	reject_unauth = (ucv_type(reject) == UC_BOOLEAN)
		? ucv_boolean_get(reject) : c->reject_unauthorized;

	opt = ucv_object_get(options, "handshake", NULL);

	if (ucv_type(opt) == UC_BOOLEAN)
		eager = ucv_boolean_get(opt);

	/* decode a session before a connection is opened, a value which is not a
	 * session should not leave an unused connection behind */
	session = ucv_object_get(options, "session", NULL);

	if (session && ucv_type(session) != UC_NULL) {
		if (ucv_type(session) != UC_STRING) {
			crypto_type_raise(vm, "TLS session must be a string");

			return NULL;
		}

		p = (const unsigned char *)ucv_string_get(session);
		sess = d2i_SSL_SESSION(NULL, &p, (long)ucv_string_length(session));

		if (!sess) {
			uc_crypto_raise_openssl(vm, "Invalid TLS session");

			return NULL;
		}
	}

	if (sock && ucv_type(sock) != UC_NULL) {
		if (!uc_crypto_get_fd(vm, sock, &fd, false))
			return NULL;
	}
	else {
		if (ucv_type(host) != UC_STRING)
			crypto_type_raise(vm, "Connection requires a socket or host");

		hoststr = ucv_string_get(host);

		if (ucv_type(port) == UC_INTEGER) {
			snprintf(portbuf, sizeof(portbuf), "%lld",
			         (long long)ucv_int64_get(port));
			portstr = portbuf;
		}
		else if (ucv_type(port) == UC_STRING) {
			portstr = ucv_string_get(port);
		}
		else {
			crypto_type_raise(vm, "Connection requires a port");
		}

		fd = uc_crypto_tcp_connect(hoststr, portstr);

		if (fd < 0) {
			uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
			                      "Unable to connect to %s:%s", hoststr, portstr);
			return NULL;
		}

		own_fd = true;
	}

	ssl = SSL_new(c->ctx);

	if (!ssl) {
		if (own_fd)
			close(fd);

		uc_crypto_raise_openssl(vm, "SSL_new");
		return NULL;
	}

	SSL_set_connect_state(ssl);

	if (sess) {
		/* the session takes a reference of its own, so it can be released */
		if (SSL_set_session(ssl, sess) != 1) {
			SSL_SESSION_free(sess);
			SSL_free(ssl);

			if (own_fd)
				close(fd);

			uc_crypto_raise_openssl(vm, "SSL_set_session");

			return NULL;
		}

		SSL_SESSION_free(sess);
	}

	if (!uc_crypto_tls_set_fd(vm, ssl, fd)) {
		SSL_free(ssl);
		if (own_fd)
			close(fd);

		return NULL;
	}

	if (ucv_type(servername) == UC_STRING)
		sniname = ucv_string_get(servername);
	else if (hoststr)
		sniname = hoststr;

	if (sniname) {
		SSL_set_tlsext_host_name(ssl, sniname);

		if (reject_unauth) {
			if (uc_crypto_is_ip_address(sniname))
				X509_VERIFY_PARAM_set1_ip_asc(SSL_get0_param(ssl), sniname);
			else
				SSL_set1_host(ssl, sniname);
		}
	}

	SSL_set_verify(ssl, reject_unauth ? SSL_VERIFY_PEER : SSL_VERIFY_NONE, NULL);

	rv = uc_crypto_tls_socket_new(vm, ssl, fd, own_fd, sock);

	uc_tlssock_t *ts = ucv_resource_data(rv, "crypto.TLSSocket");

	if (!ts) {
		ucv_put(rv);

		if (own_fd)
			close(fd);

		SSL_free(ssl);

		return NULL;
	}

	ts->server = false;

	if (eager && !uc_crypto_tls_handshake(vm, ts, false)) {
		ucv_put(rv);
		return NULL;
	}

	return rv;
}

/**
 * Accepts a TLS connection on an already connected socket.
 *
 * Setting the `handshake` option of the optional second argument to `false`
 * creates the TLS socket without performing the handshake, leaving the
 * connection in plain text until `handshake()` is called or until data is read
 * or written.
 *
 * @function module:crypto.TLSContext#accept
 *
 * @param {module:socket.socket|number|object} socket
 * The connected socket returned by `socket.socket#accept`, a descriptor
 * number or any object implementing a `fileno()` method.
 *
 * @param {object} [options]
 * Optional connection options.
 *
 * @returns {module:crypto.TLSSocket}
 * A TLS socket in server mode.
 */
static uc_value_t *
uc_crypto_tls_accept(uc_vm_t *vm, size_t nargs)
{
	uc_tlsctx_t *c = uc_fn_thisval("crypto.TLSContext");
	uc_value_t *sock = uc_fn_arg(0);
	uc_value_t *options = uc_fn_arg(1);
	uc_value_t *opt;
	bool eager = true;
	int fd = -1;
	SSL *ssl;
	uc_value_t *rv;
	uc_tlssock_t *ts;

	if (!c)
		crypto_raise(vm, "Invalid TLS context");

	if (!c->ctx)
		crypto_raise(vm, "The TLS context is closed");

	if (nargs > 1 && ucv_type(options) != UC_OBJECT)
		crypto_type_raise(vm, "Connection options must be an object");

	if (nargs > 1) {
		opt = ucv_object_get(options, "handshake", NULL);

		if (ucv_type(opt) == UC_BOOLEAN)
			eager = ucv_boolean_get(opt);
	}

	if (!uc_crypto_get_fd(vm, sock, &fd, false))
		return NULL;

	/* Wrapping a listening socket in accept state would make the handshake
	 * block forever since no peer stream is attached to it yet. */
	if (uc_crypto_tls_fd_listening(fd))
		crypto_raise(vm, "The socket is in listening state, pass the peer socket "
			"returned by socket.socket#accept()");

	ssl = SSL_new(c->ctx);

	if (!ssl) {
		uc_crypto_raise_openssl(vm, "SSL_new");
		return NULL;
	}

	SSL_set_accept_state(ssl);

	if (!uc_crypto_tls_set_fd(vm, ssl, fd)) {
		SSL_free(ssl);
		return NULL;
	}

	if (c->request_cert) {
		int mode = SSL_VERIFY_PEER;

		if (c->reject_unauthorized)
			mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT;

		SSL_set_verify(ssl, mode, NULL);
	}

	rv = uc_crypto_tls_socket_new(vm, ssl, fd, false, sock);

	ts = ucv_resource_data(rv, "crypto.TLSSocket");

	if (!ts) {
		ucv_put(rv);
		SSL_free(ssl);
		return NULL;
	}

	ts->server = true;

	if (eager && !uc_crypto_tls_handshake(vm, ts, true)) {
		ucv_put(rv);
		return NULL;
	}

	return rv;
}

/**
 * Returns the certificate the context presents, if it has one configured.
 *
 * @function module:crypto.TLSContext#certificate
 *
 * @returns {?module:crypto.Certificate}
 * The certificate of the context, or `null` when none was configured.
 */
static uc_value_t *
uc_crypto_tlsctx_certificate(uc_vm_t *vm, size_t nargs)
{
	uc_tlsctx_t *c = uc_fn_thisval("crypto.TLSContext");
	X509 *cert;
	uc_cert_t *cc;

	if (!c)
		crypto_raise(vm, "Invalid TLS context");

	if (!c->ctx)
		crypto_raise(vm, "The TLS context is closed");

	cert = SSL_CTX_get0_certificate(c->ctx);

	if (!cert)
		return NULL;

	/* the certificate belongs to the context which might be released while
	 * the returned certificate is still referenced */
	if (!X509_up_ref(cert)) {
		uc_crypto_raise_openssl(vm, "X509_up_ref");
		return NULL;
	}

	cc = xalloc(sizeof(*cc));
	cc->cert = cert;

	return ucv_resource_new(cert_type, cc);
}

/**
 * Releases the TLS context.
 *
 * The context becomes unusable for `connect()` and `accept()`.  Connections
 * established through it are unaffected, they own their TLS state and keep
 * the underlying context alive themselves.
 *
 * @function module:crypto.TLSContext#close
 *
 * @returns {boolean}
 * Whether the context was still open.
 *
 * @example
 * let ctx = crypto.createSecureContext({ ca: caPem });
 * let sock = ctx.connect({ host: 'example.com', port: 443 });
 * ctx.close();
 * sock.write('GET / HTTP/1.0\r\n\r\n');
 */
static uc_value_t *
uc_crypto_tlsctx_close(uc_vm_t *vm, size_t nargs)
{
	uc_tlsctx_t *c = uc_fn_thisval("crypto.TLSContext");

	if (!c)
		crypto_raise(vm, "Invalid TLS context");

	if (!c->ctx)
		return ucv_boolean_new(false);

	SSL_CTX_free(c->ctx);
	c->ctx = NULL;

	return ucv_boolean_new(true);
}

static const uc_function_list_t tlsctx_fns[] = {
	{ "connect",	uc_crypto_tls_connect },
	{ "accept",		uc_crypto_tls_accept },
	{ "certificate",	uc_crypto_tlsctx_certificate },
	{ "close",			uc_crypto_tlsctx_close },
};

/**
 * Reads decrypted data from the TLS socket.
 *
 * Returns `null` on a clean connection close, as well as when the socket is
 * non-blocking and no decrypted data is available yet; `wanted()` tells the two
 * cases apart, since it reports the I/O direction the socket waits for.
 *
 * @function module:crypto.TLSSocket#read
 *
 * @param {number} [length]
 * Maximum number of bytes to read (default `16384`).
 *
 * @returns {?string}
 * The received plaintext.
 */
static uc_value_t *
uc_crypto_tlssock_read(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");
	uc_value_t *lenarg = uc_fn_arg(0);
	size_t len = 16384;
	unsigned char *buf;
	uc_value_t *rv;
	int n;

	if (!s || !s->ssl || s->closed)
		crypto_raise(vm, "Invalid or closed TLS socket");

	if (!uc_crypto_tlssock_fd_open(vm, _uc_fn_this_res(vm), s, false))
		return NULL;

	if (!uc_crypto_tls_ensure_handshake(vm, s))
		return NULL;

	if (ucv_type(lenarg) == UC_INTEGER)
		len = (size_t)ucv_int64_get(lenarg);

	if (len == 0 || len > (1 << 20))
		crypto_raise(vm, "Invalid read length");

	rv = uc_crypto_tls_read_buffered(s, len);

	if (rv != NULL)
		return rv;

	buf = xalloc(len + 1);
	n = SSL_read(s->ssl, buf, (int)len);

	if (n > 0) {
		rv = ucv_string_new_length((char *)buf, (size_t)n);

		free(buf);
		s->want = UC_TLS_WANT_NONE;

		return rv;
	}

	free(buf);

	switch (SSL_get_error(s->ssl, n)) {
	case SSL_ERROR_ZERO_RETURN:
		/* the peer closed the connection cleanly */
		s->want = UC_TLS_WANT_NONE;

		return NULL;

	case SSL_ERROR_WANT_READ:
		s->want = UC_TLS_WANT_READ;

		return NULL;

	case SSL_ERROR_WANT_WRITE:
		s->want = UC_TLS_WANT_WRITE;

		return NULL;

	default:
		s->want = UC_TLS_WANT_NONE;
		uc_crypto_raise_openssl(vm, "SSL_read");

		return NULL;
	}
}

/**
 * Writes plaintext to the TLS socket.
 *
 * The data is taken over by the socket, the return value is the number of bytes
 * accepted for transmission.  When the socket is non-blocking and the transport
 * could not take the data yet, it is retained by the socket, `wanted()` reports
 * `write` and the data is handed over by `flush()`; writing again before the
 * socket drained fails.
 *
 * @function module:crypto.TLSSocket#write
 *
 * @param {string} data
 * The plaintext to send.
 *
 * @param {string} [encoding]
 * The encoding of `data` (`binary` by default).
 *
 * @returns {number}
 * The number of bytes accepted.
 */
static uc_value_t *
uc_crypto_tlssock_write(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");
	const unsigned char *buf;
	unsigned char *tofree;
	size_t len;

	if (!s || !s->ssl || s->closed)
		crypto_raise(vm, "Invalid or closed TLS socket");

	if (!uc_crypto_tlssock_fd_open(vm, _uc_fn_this_res(vm), s, false))
		return NULL;

	if (!uc_crypto_tls_ensure_handshake(vm, s))
		return NULL;

	if (!uc_crypto_decode(vm, uc_fn_arg(0), uc_fn_arg(1), "binary",
	                      &buf, &len, &tofree))
		return NULL;

	if (s->wlen) {
		free(tofree);
		crypto_raise(vm, "The TLS socket still has unsent data, flush it first");

		return NULL;
	}

	if (len == 0) {
		free(tofree);

		return ucv_int64_new(0);
	}

	/* OpenSSL insists on the original buffer for an unfinished write */
	s->wbuf = xalloc(len);
	memcpy(s->wbuf, buf, len);
	s->wlen = len;

	free(tofree);

	if (!uc_crypto_tls_write_drain(vm, s))
		return ucv_int64_new(0);

	return ucv_int64_new((int64_t)len);
}

/**
 * Performs the TLS handshake if it has not happened yet.
 *
 * Connections created with the `handshake` option of `connect()` or `accept()`
 * set to `false` are returned in unconnected state and are handshaken either
 * by this method or implicitly by the first read or write, which allows
 * upgrading an existing plain text connection to TLS.
 *
 * On a non-blocking descriptor the handshake may need more I/O before it
 * completes; `null` is returned in that case and `wanted()` reports the
 * direction to wait for.  Calling this method again resumes the handshake.
 *
 * On a socket which is connected already this is a no-op returning `true`, so
 * a callback run repeatedly by an event loop can call it for every event, or
 * test `protocol()` first, which reports `null` for exactly this state.
 *
 * @function module:crypto.TLSSocket#handshake
 *
 * @returns {?boolean}
 * `true` once the handshake completed, `null` while it is still in progress.
 */
static uc_value_t *
uc_crypto_tlssock_handshake(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");

	if (!s || !s->ssl || s->closed)
		crypto_raise(vm, "Invalid or closed TLS socket");

	if (!uc_crypto_tlssock_fd_open(vm, _uc_fn_this_res(vm), s, false))
		return NULL;

	if (s->connected)
		return ucv_boolean_new(true);

	switch (uc_crypto_tls_handshake_step(s)) {
	case UC_TLS_HS_DONE:
		return ucv_boolean_new(true);

	case UC_TLS_HS_PENDING:
		return NULL;

	default:
		uc_crypto_raise_openssl(vm, "TLS handshake");

		return NULL;
	}
}

/**
 * Reports the I/O direction an unfinished operation waits for.
 *
 * The return value is `read` when the socket needs to receive, `write` when it
 * has data left to send, and `null` when the socket made progress or has no
 * pending operation.  It is what an event loop has to watch the descriptor for.
 *
 * @function module:crypto.TLSSocket#wanted
 *
 * @returns {?string}
 * Either `read`, `write` or `null`.
 */
static uc_value_t *
uc_crypto_tlssock_wanted(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");

	if (!s || !s->ssl)
		crypto_raise(vm, "Invalid or closed TLS socket");

	if (s->want == UC_TLS_WANT_READ)
		return ucv_string_new("read");

	if (s->want == UC_TLS_WANT_WRITE)
		return ucv_string_new("write");

	return NULL;
}

/**
 * Returns the amount of decrypted data already buffered by the socket.
 *
 * Data reported here was read from the descriptor during an earlier operation
 * and can be obtained with read() without the descriptor becoming readable
 * again.
 *
 * @function module:crypto.TLSSocket#pending
 *
 * @returns {number}
 * The number of buffered plaintext bytes.
 */
static uc_value_t *
uc_crypto_tlssock_pending(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");

	if (!s || !s->ssl)
		crypto_raise(vm, "Invalid or closed TLS socket");

	return ucv_int64_new(SSL_pending(s->ssl) + (int)s->rlen);
}

/**
 * Hands the data retained by an unfinished write to the transport.
 *
 * @function module:crypto.TLSSocket#flush
 *
 * @returns {boolean}
 * Whether the socket has no data left to send.
 */
static uc_value_t *
uc_crypto_tlssock_flush(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");

	if (!s || !s->ssl || s->closed)
		crypto_raise(vm, "Invalid or closed TLS socket");

	if (!uc_crypto_tlssock_fd_open(vm, _uc_fn_this_res(vm), s, false))
		return NULL;

	if (!uc_crypto_tls_ensure_handshake(vm, s))
		return ucv_boolean_new(s->connected && s->wlen == 0);

	return ucv_boolean_new(uc_crypto_tls_write_drain(vm, s));
}

/**
 * Shuts down and closes the TLS connection.
 *
 * If the TLS socket owns its file descriptor, the descriptor is closed.
 * When wrapping an existing `socket` resource the descriptor remains owned
 * by that resource.
 *
 * The close_notify alert of the peer is awaited for at most one second, after
 * which the connection is closed regardless; this prevents `close()` from
 * blocking forever against a peer which keeps the connection open.  Sockets
 * which never completed a handshake are closed without a shutdown exchange.
 *
 * @function module:crypto.TLSSocket#close
 *
 * @returns {boolean}
 * Whether the shutdown completed without errors.
 */
static uc_value_t *
uc_crypto_tlssock_close(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");
	int rc = 0;

	if (!s)
		crypto_raise(vm, "Invalid TLS socket");

	if (s->closed)
		return ucv_boolean_new(true);

	if (s->ssl) {
		/* A connection which never completed a handshake has no session to
		 * terminate, OpenSSL would fail SSL_shutdown() on it */
		if (s->connected && uc_crypto_tlssock_fd_open(vm, _uc_fn_this_res(vm), s, true))
			rc = uc_crypto_tls_shutdown(s, UC_CRYPTO_TLS_SHUTDOWN_TIMEOUT_MS);

		SSL_free(s->ssl);
		s->ssl = NULL;
	}

	if (s->own_fd && s->fd >= 0) {
		close(s->fd);
		s->fd = -1;
	}

	free(s->wbuf);
	s->wbuf = NULL;
	s->wlen = 0;
	free(s->rbuf);
	s->rbuf = NULL;
	s->rlen = 0;
	s->rcap = 0;
	s->want = UC_TLS_WANT_NONE;

	s->closed = true;

	return ucv_boolean_new(rc >= 0);
}

/**
 * Returns the underlying file descriptor.
 *
 * @function module:crypto.TLSSocket#fileno
 *
 * @returns {number}
 * The file descriptor, or `-1` after close.
 */
static uc_value_t *
uc_crypto_tlssock_fileno(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");

	if (!s)
		crypto_raise(vm, "Invalid TLS socket");

	return ucv_int64_new(s->fd);
}

/**
 * Returns the negotiated TLS protocol version.
 *
 * @function module:crypto.TLSSocket#protocol
 *
 * @returns {?string}
 * For example `TLSv1.3`, or `null` when the handshake has not completed yet.
 */
static uc_value_t *
uc_crypto_tlssock_protocol(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");

	if (!s || !s->ssl)
		crypto_raise(vm, "Invalid or closed TLS socket");

	if (!s->connected)
		return NULL;

	return ucv_string_new(SSL_get_version(s->ssl));
}

/**
 * Returns the application protocol negotiated with ALPN.
 *
 * @function module:crypto.TLSSocket#alpnProtocol
 *
 * @returns {?string}
 * The selected protocol, or `null` when none was negotiated.
 */
static uc_value_t *
uc_crypto_tlssock_alpn(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");
	const unsigned char *data;
	unsigned int len = 0;

	if (!s || !s->ssl)
		crypto_raise(vm, "Invalid or closed TLS socket");

	if (!s->connected)
		return NULL;

	SSL_get0_alpn_selected(s->ssl, &data, &len);

	if (!len)
		return NULL;

	return ucv_string_new_length((const char *)data, len);
}

/**
 * Returns information about the negotiated cipher.
 *
 * @function module:crypto.TLSSocket#cipher
 *
 * @returns {object}
 * An object with `name`, `version` and `bits`.
 */
static uc_value_t *
uc_crypto_tlssock_cipher(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");
	const SSL_CIPHER *cipher;
	uc_value_t *rv;

	if (!s || !s->ssl)
		crypto_raise(vm, "Invalid or closed TLS socket");

	cipher = SSL_get_current_cipher(s->ssl);

	if (!cipher)
		return NULL;

	rv = ucv_object_new(vm);

	ucv_object_add(rv, "name", ucv_string_new(SSL_CIPHER_get_name(cipher)));
	ucv_object_add(rv, "version", ucv_string_new(SSL_CIPHER_get_version(cipher)));
	ucv_object_add(rv, "bits", ucv_int64_new(SSL_CIPHER_get_bits(cipher, NULL)));

	return rv;
}

/**
 * Returns the peer certificate.
 *
 * @function module:crypto.TLSSocket#peerCertificate
 *
 * @returns {?module:crypto.Certificate}
 * The peer certificate, or `null` if none was presented.
 */
static uc_value_t *
uc_crypto_tlssock_peer_cert(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");
	X509 *cert;
	uc_cert_t *c;

	if (!s || !s->ssl)
		crypto_raise(vm, "Invalid or closed TLS socket");

	cert = SSL_get1_peer_certificate(s->ssl);

	if (!cert)
		return NULL;

	c = xalloc(sizeof(*c));
	c->cert = cert;

	return ucv_resource_new(cert_type, c);
}

/**
 * Checks the peer certificate verification result.
 *
 * @function module:crypto.TLSSocket#verify
 *
 * @param {string} [servername]
 * An additional host name to check against the peer certificate.
 *
 * @returns {boolean}
 * Whether the certificate is valid for the peer.
 */
static uc_value_t *
uc_crypto_tlssock_verify(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");
	uc_value_t *namearg = uc_fn_arg(0);
	X509 *cert;
	int rc;

	if (!s || !s->ssl)
		crypto_raise(vm, "Invalid or closed TLS socket");

	if (SSL_get_verify_result(s->ssl) != X509_V_OK)
		return ucv_boolean_new(false);

	if (ucv_type(namearg) == UC_STRING) {
		cert = SSL_get1_peer_certificate(s->ssl);

		if (!cert)
			return ucv_boolean_new(false);

		const char *name = ucv_string_get(namearg);

		if (uc_crypto_is_ip_address(name))
			rc = X509_check_ip_asc(cert, name, 0);
		else
			rc = X509_check_host(cert, name, strlen(name), 0, NULL);

		X509_free(cert);

		if (rc < 0) {
			uc_crypto_raise_openssl(vm, "X509_check");
			return NULL;
		}

		return ucv_boolean_new(rc == 1);
	}

	return ucv_boolean_new(true);
}

/**
 * Returns whether the peer certificate passed verification.
 *
 * @function module:crypto.TLSSocket#authorized
 *
 * @returns {boolean}
 * Whether the peer is authorized.
 */
static uc_value_t *
uc_crypto_tlssock_authorized(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");
	X509 *cert;

	if (!s || !s->ssl)
		crypto_raise(vm, "Invalid or closed TLS socket");

	cert = SSL_get1_peer_certificate(s->ssl);

	if (!cert)
		return ucv_boolean_new(false);

	X509_free(cert);

	return ucv_boolean_new(SSL_get_verify_result(s->ssl) == X509_V_OK);
}

/**
 * Returns the peer certificate verification error, if any.
 *
 * @function module:crypto.TLSSocket#verifyResult
 *
 * @returns {?string}
 * The OpenSSL verification error string, or `null` on success.
 */
static uc_value_t *
uc_crypto_tlssock_verify_result(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");
	long rc;

	if (!s || !s->ssl)
		crypto_raise(vm, "Invalid or closed TLS socket");

	rc = SSL_get_verify_result(s->ssl);

	if (rc == X509_V_OK)
		return NULL;

	return ucv_string_new(X509_verify_cert_error_string(rc));
}

/**
 * Returns the session of the connection in the form which allows resuming it.
 *
 * Pass the value to the `session` option of `TLSContext#connect()` to resume
 * the connection instead of negotiating a new one.  A session belongs to the
 * peer which issued it and to the version of OpenSSL which encoded it, so it
 * is worth keeping for as long as the same peer is connected to.
 *
 * A TLS 1.3 peer sends the tickets a resumable session needs after the
 * handshake completed, which this method waits for before returning.
 *
 * @function module:crypto.TLSSocket#getSession
 *
 * @returns {?string}
 * The encoded session, or `null` when the connection has no session which can
 * be resumed.
 *
 * @example
 * let ctx = crypto.createSecureContext({ ca: caPem });
 * let first = ctx.connect({ host: 'example.com', port: 443 });
 * let session = first.getSession();
 *
 * first.close();
 *
 * let second = ctx.connect({ host: 'example.com', port: 443, session: session });
 *
 * print(second.resumed(), '\n');
 */
static uc_value_t *
uc_crypto_tlssock_get_session(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");
	SSL_SESSION *session;
	uc_value_t *rv;
	unsigned char *der;
	const unsigned char *p;
	int len;

	if (!s || !s->ssl)
		crypto_raise(vm, "Invalid or closed TLS socket");

	if (!s->connected)
		return NULL;

	uc_crypto_tls_take_tickets(s);

	/* the reference taken here keeps the session alive for as long as it is
	 * used, independent of the socket it was taken from */
	session = SSL_get1_session(s->ssl);

	if (!session)
		return NULL;

	der = NULL;
	len = i2d_SSL_SESSION(session, &der);
	SSL_SESSION_free(session);

	if (len <= 0 || !der) {
		uc_crypto_raise_openssl(vm, "i2d_SSL_SESSION");
		return NULL;
	}

	p = der;
	rv = ucv_string_new_length((char *)p, (size_t)len);

	OPENSSL_free(der);

	return rv;
}

/**
 * Returns whether the peer resumed a session instead of negotiating a new one.
 *
 * @function module:crypto.TLSSocket#resumed
 *
 * @returns {boolean}
 * Whether the connection runs on a resumed session.
 */
static uc_value_t *
uc_crypto_tlssock_resumed(uc_vm_t *vm, size_t nargs)
{
	uc_tlssock_t *s = uc_fn_thisval("crypto.TLSSocket");

	if (!s || !s->ssl)
		crypto_raise(vm, "Invalid or closed TLS socket");

	return ucv_boolean_new(s->connected && SSL_session_reused(s->ssl) == 1);
}

static const uc_function_list_t tlssock_fns[] = {
	{ "read",			uc_crypto_tlssock_read },
	{ "write",			uc_crypto_tlssock_write },
	{ "handshake",		uc_crypto_tlssock_handshake },
	{ "wanted",			uc_crypto_tlssock_wanted },
	{ "pending",			uc_crypto_tlssock_pending },
	{ "flush",			uc_crypto_tlssock_flush },
	{ "close",			uc_crypto_tlssock_close },
	{ "fileno",			uc_crypto_tlssock_fileno },
	{ "protocol",		uc_crypto_tlssock_protocol },
	{ "alpnProtocol",	uc_crypto_tlssock_alpn },
	{ "cipher",			uc_crypto_tlssock_cipher },
	{ "peerCertificate",uc_crypto_tlssock_peer_cert },
	{ "verify",			uc_crypto_tlssock_verify },
	{ "authorized",		uc_crypto_tlssock_authorized },
	{ "verifyResult",	uc_crypto_tlssock_verify_result },
	{ "getSession",		uc_crypto_tlssock_get_session },
	{ "resumed",			uc_crypto_tlssock_resumed },
};

/* === SECTION MARKER === */

/* -------------------------------------------------------------------------
 * One-shot helpers and module registration
 * ---------------------------------------------------------------------- */

/**
 * Returns cryptographically secure random bytes.
 *
 * @function module:crypto#random
 *
 * @param {number} size
 * The number of bytes.
 *
 * @returns {string}
 * A binary string containing `size` random bytes.
 *
 * @example
 * let key = crypto.random(32);
 */
static uc_value_t *
uc_crypto_random(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *sizeval = uc_fn_arg(0);
	size_t size;
	unsigned char *buf;
	uc_value_t *rv;

	if (ucv_type(sizeval) != UC_INTEGER)
		crypto_type_raise(vm, "Size must be an integer");

	int64_t size64 = ucv_int64_get(sizeval);

	if (size64 <= 0 || size64 > (1 << 24))
		crypto_raise(vm, "Invalid random byte count");

	size = (size_t)size64;
	buf = xalloc(size);

	if (!RAND_bytes(buf, (int)size)) {
		free(buf);
		uc_crypto_raise_openssl(vm, "RAND_bytes");
		return NULL;
	}

	rv = ucv_string_new_length((char *)buf, size);
	free(buf);

	return rv;
}

/**
 * Returns a cryptographically secure random integer.
 *
 * With one argument the range is `[0, max)`.  With two arguments it is
 * `[min, max)`.
 *
 * @function module:crypto#randomInt
 *
 * @param {number} min
 * The inclusive lower bound, or the exclusive upper bound when `max` is
 * omitted.
 *
 * @param {number} [max]
 * The exclusive upper bound.
 *
 * @returns {number}
 * A random integer in the requested range.
 */
static uc_value_t *
uc_crypto_random_int(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *arg0 = uc_fn_arg(0);
	uc_value_t *arg1 = uc_fn_arg(1);
	int64_t min = 0, max;
	uint64_t span, limit, v;

	if (ucv_type(arg0) != UC_INTEGER)
		crypto_type_raise(vm, "Bounds must be integers");

	if (ucv_type(arg1) == UC_INTEGER) {
		min = ucv_int64_get(arg0);
		max = ucv_int64_get(arg1);
	}
	else {
		max = ucv_int64_get(arg0);
	}

	if (max <= min)
		crypto_raise(vm, "Invalid random integer range");

	span = (uint64_t)max - (uint64_t)min;

	if (span == 0) {
		crypto_raise(vm, "Invalid random integer range");
	}

	limit = UINT64_MAX - (UINT64_MAX % span);

	do {
		if (!RAND_bytes((unsigned char *)&v, sizeof(v))) {
			uc_crypto_raise_openssl(vm, "RAND_bytes");
			return NULL;
		}
	} while (v >= limit);

	return ucv_int64_new(min + (int64_t)(v % span));
}

/**
 * Derives a key with PBKDF2.
 *
 * @function module:crypto#pbkdf2
 *
 * @param {string} password
 * The password.
 *
 * @param {string} salt
 * The salt.
 *
 * @param {number} iterations
 * The iteration count.
 *
 * @param {number} keylen
 * The derived key length in bytes.
 *
 * @param {string} [digest]
 * The digest algorithm, `sha256` by default.
 *
 * @returns {string}
 * The raw derived key.
 *
 * @example
 * let key = crypto.pbkdf2('password', crypto.random(16), 100000, 32);
 */
static uc_value_t *
uc_crypto_pbkdf2(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *password = uc_fn_arg(0);
	uc_value_t *salt = uc_fn_arg(1);
	uc_value_t *iterations = uc_fn_arg(2);
	uc_value_t *keylen = uc_fn_arg(3);
	uc_value_t *digest = uc_fn_arg(4);
	const EVP_MD *md = EVP_sha256();
	unsigned char *out;
	int64_t iter, len;
	uc_value_t *rv;

	if (ucv_type(password) != UC_STRING || ucv_type(salt) != UC_STRING)
		crypto_type_raise(vm, "Password and salt must be strings");

	if (ucv_type(iterations) != UC_INTEGER || ucv_type(keylen) != UC_INTEGER)
		crypto_type_raise(vm, "Iterations and key length must be integers");

	if (ucv_type(digest) == UC_STRING) {
		md = uc_crypto_digest(ucv_string_get(digest));

		if (!md)
			crypto_raise(vm, "Unknown digest algorithm '%s'", ucv_string_get(digest));
	}

	iter = ucv_int64_get(iterations);
	len = ucv_int64_get(keylen);

	if (iter <= 0 || len <= 0 || len > (1 << 20))
		crypto_raise(vm, "Invalid PBKDF2 parameters");

	out = xalloc((size_t)len);

	if (!PKCS5_PBKDF2_HMAC(ucv_string_get(password),
	                       (int)ucv_string_length(password),
	                       (const unsigned char *)ucv_string_get(salt),
	                       (int)ucv_string_length(salt),
	                       (int)iter, md, (int)len, out)) {
		free(out);
		uc_crypto_raise_openssl(vm, "PKCS5_PBKDF2_HMAC");
		return NULL;
	}

	rv = ucv_string_new_length((char *)out, (size_t)len);
	free(out);

	return rv;
}

/**
 * Derives a key with HKDF.
 *
 * @function module:crypto#hkdf
 *
 * @param {string} digest
 * The digest algorithm.
 *
 * @param {string} key
 * The input keying material.
 *
 * @param {string} salt
 * The salt (may be empty).
 *
 * @param {string} info
 * Context/application specific information (may be empty).
 *
 * @param {number} keylen
 * The derived key length in bytes.
 *
 * @returns {string}
 * The raw derived key.
 */
static uc_value_t *
uc_crypto_hkdf(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *digest = uc_fn_arg(0);
	uc_value_t *key = uc_fn_arg(1);
	uc_value_t *salt = uc_fn_arg(2);
	uc_value_t *info = uc_fn_arg(3);
	uc_value_t *keylen = uc_fn_arg(4);
	const EVP_MD *md;
	EVP_PKEY_CTX *pctx;
	unsigned char *out;
	size_t outlen;
	int64_t len;

	if (ucv_type(digest) != UC_STRING || ucv_type(key) != UC_STRING ||
	    ucv_type(salt) != UC_STRING || ucv_type(info) != UC_STRING ||
	    ucv_type(keylen) != UC_INTEGER)
		crypto_type_raise(vm, "Invalid HKDF arguments");

	md = uc_crypto_digest(ucv_string_get(digest));

	if (!md)
		crypto_raise(vm, "Unknown digest algorithm '%s'", ucv_string_get(digest));

	len = ucv_int64_get(keylen);

	if (len <= 0 || len > (1 << 20))
		crypto_raise(vm, "Invalid HKDF key length");

	pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);

	if (!pctx || EVP_PKEY_derive_init(pctx) <= 0 ||
	    EVP_PKEY_CTX_set_hkdf_md(pctx, md) <= 0 ||
	    EVP_PKEY_CTX_set1_hkdf_salt(pctx,
	        (const unsigned char *)ucv_string_get(salt),
	        (int)ucv_string_length(salt)) <= 0 ||
	    EVP_PKEY_CTX_set1_hkdf_key(pctx,
	        (const unsigned char *)ucv_string_get(key),
	        (int)ucv_string_length(key)) <= 0 ||
	    EVP_PKEY_CTX_add1_hkdf_info(pctx,
	        (const unsigned char *)ucv_string_get(info),
	        (int)ucv_string_length(info)) <= 0) {
		EVP_PKEY_CTX_free(pctx);
		uc_crypto_raise_openssl(vm, "HKDF setup");
		return NULL;
	}

	out = xalloc((size_t)len);
	outlen = (size_t)len;

	if (EVP_PKEY_derive(pctx, out, &outlen) <= 0) {
		free(out);
		EVP_PKEY_CTX_free(pctx);
		uc_crypto_raise_openssl(vm, "EVP_PKEY_derive");
		return NULL;
	}

	EVP_PKEY_CTX_free(pctx);

	uc_value_t *rv = ucv_string_new_length((char *)out, outlen);
	free(out);

	return rv;
}

/**
 * Derives a key with scrypt.
 *
 * The options object accepts `N` (default `16384`), `r` (default `8`),
 * `p` (default `1`) and `maxmem` (default 32 MiB).
 *
 * @function module:crypto#scrypt
 *
 * @param {string} password
 * The password.
 *
 * @param {string} salt
 * The salt.
 *
 * @param {number} keylen
 * The derived key length in bytes.
 *
 * @param {object} [options]
 * scrypt parameters.
 *
 * @returns {string}
 * The raw derived key.
 */
static uc_value_t *
uc_crypto_scrypt(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *password = uc_fn_arg(0);
	uc_value_t *salt = uc_fn_arg(1);
	uc_value_t *keylen = uc_fn_arg(2);
	uc_value_t *options = uc_fn_arg(3);
	uint64_t N = 16384, r = 8, p = 1, maxmem = 32 * 1024 * 1024;
	unsigned char *out;
	int64_t len;
	uc_value_t *v;

	if (ucv_type(password) != UC_STRING || ucv_type(salt) != UC_STRING ||
	    ucv_type(keylen) != UC_INTEGER)
		crypto_type_raise(vm, "Invalid scrypt arguments");

	len = ucv_int64_get(keylen);

	if (len <= 0 || len > (1 << 20))
		crypto_raise(vm, "Invalid scrypt key length");

	if (ucv_type(options) == UC_OBJECT) {
		v = ucv_object_get(options, "N", NULL);
		if (ucv_type(v) == UC_INTEGER) N = ucv_uint64_get(v);

		v = ucv_object_get(options, "r", NULL);
		if (ucv_type(v) == UC_INTEGER) r = ucv_uint64_get(v);

		v = ucv_object_get(options, "p", NULL);
		if (ucv_type(v) == UC_INTEGER) p = ucv_uint64_get(v);

		v = ucv_object_get(options, "maxmem", NULL);
		if (ucv_type(v) == UC_INTEGER) maxmem = ucv_uint64_get(v);
	}

	out = xalloc((size_t)len);

	if (!EVP_PBE_scrypt(ucv_string_get(password),
	                    (size_t)ucv_string_length(password),
	                    (const unsigned char *)ucv_string_get(salt),
	                    (size_t)ucv_string_length(salt),
	                    N, r, p, maxmem, out, (size_t)len)) {
		free(out);
		uc_crypto_raise_openssl(vm, "EVP_PBE_scrypt");
		return NULL;
	}

	uc_value_t *rv = ucv_string_new_length((char *)out, (size_t)len);
	free(out);

	return rv;
}

/**
 * Compares two strings in constant time.
 *
 * @function module:crypto#timingSafeEqual
 *
 * @param {string} a
 * The first string.
 *
 * @param {string} b
 * The second string.
 *
 * @returns {boolean}
 * Whether the strings are equal.
 */
static uc_value_t *
uc_crypto_timing_safe_equal(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *a = uc_fn_arg(0);
	uc_value_t *b = uc_fn_arg(1);

	if (ucv_type(a) != UC_STRING || ucv_type(b) != UC_STRING)
		crypto_type_raise(vm, "Arguments must be strings");

	if (ucv_string_length(a) != ucv_string_length(b))
		return ucv_boolean_new(false);

	return ucv_boolean_new(
		CRYPTO_memcmp(ucv_string_get(a), ucv_string_get(b),
		              ucv_string_length(a)) == 0);
}

/**
 * Hashes data in one call.
 *
 * @function module:crypto#hash
 *
 * @param {string} algorithm
 * The digest algorithm.
 *
 * @param {string} data
 * The data to hash.
 *
 * @param {string} [encoding]
 * The output encoding (`hex` by default).
 *
 * @returns {string}
 * The digest.
 */
static uc_value_t *
uc_crypto_hash_oneshot(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *alg = uc_fn_arg(0);
	uc_value_t *data = uc_fn_arg(1);
	uc_value_t *enc = uc_fn_arg(2);
	const EVP_MD *md;
	unsigned char out[EVP_MAX_MD_SIZE];
	unsigned int outlen = 0;

	if (ucv_type(alg) != UC_STRING || ucv_type(data) != UC_STRING)
		crypto_type_raise(vm, "Algorithm and data must be strings");

	md = uc_crypto_digest(ucv_string_get(alg));

	if (!md)
		crypto_raise(vm, "Unknown digest algorithm '%s'", ucv_string_get(alg));

	if (!EVP_Digest(ucv_string_get(data), ucv_string_length(data),
	                out, &outlen, md, NULL)) {
		uc_crypto_raise_openssl(vm, "EVP_Digest");
		return NULL;
	}

	return uc_crypto_encode(vm, out, outlen, enc, "hex");
}

/**
 * Computes an HMAC in one call.
 *
 * @function module:crypto#hmac
 *
 * @param {string} algorithm
 * The digest algorithm.
 *
 * @param {string} key
 * The secret key.
 *
 * @param {string} data
 * The data to authenticate.
 *
 * @param {string} [encoding]
 * The output encoding (`hex` by default).
 *
 * @returns {string}
 * The HMAC value.
 */
static uc_value_t *
uc_crypto_hmac_oneshot(uc_vm_t *vm, size_t nargs)
{
	uc_value_t *alg = uc_fn_arg(0);
	uc_value_t *key = uc_fn_arg(1);
	uc_value_t *data = uc_fn_arg(2);
	uc_value_t *enc = uc_fn_arg(3);
	const EVP_MD *md;
	EVP_MAC *mac;
	EVP_MAC_CTX *ctx;
	unsigned char out[EVP_MAX_MD_SIZE];
	size_t outlen = sizeof(out);
	OSSL_PARAM params[2];

	if (ucv_type(alg) != UC_STRING || ucv_type(key) != UC_STRING ||
	    ucv_type(data) != UC_STRING)
		crypto_type_raise(vm, "Algorithm, key and data must be strings");

	md = uc_crypto_digest(ucv_string_get(alg));

	if (!md)
		crypto_raise(vm, "Unknown digest algorithm '%s'", ucv_string_get(alg));

	mac = EVP_MAC_fetch(NULL, "HMAC", NULL);
	ctx = mac ? EVP_MAC_CTX_new(mac) : NULL;

	if (!ctx) {
		EVP_MAC_free(mac);
		uc_crypto_raise_openssl(vm, "EVP_MAC_CTX_new");
		return NULL;
	}

	params[0] = OSSL_PARAM_construct_utf8_string(
		OSSL_MAC_PARAM_DIGEST, (char *)EVP_MD_get0_name(md), 0);
	params[1] = OSSL_PARAM_construct_end();

	if (!EVP_MAC_init(ctx, (const unsigned char *)ucv_string_get(key),
	                  ucv_string_length(key), params) ||
	    !EVP_MAC_update(ctx, (const unsigned char *)ucv_string_get(data),
	                    ucv_string_length(data)) ||
	    !EVP_MAC_final(ctx, out, &outlen, sizeof(out))) {
		EVP_MAC_CTX_free(ctx);
		EVP_MAC_free(mac);
		uc_crypto_raise_openssl(vm, "HMAC");
		return NULL;
	}

	EVP_MAC_CTX_free(ctx);
	EVP_MAC_free(mac);

	return uc_crypto_encode(vm, out, outlen, enc, "hex");
}

/**
 * Returns the OpenSSL version string.
 *
 * @function module:crypto#version
 *
 * @returns {string}
 * The OpenSSL version text.
 */
static uc_value_t *
uc_crypto_version(uc_vm_t *vm, size_t nargs)
{
	return ucv_string_new(OpenSSL_version(OPENSSL_VERSION));
}

static const uc_function_list_t global_fns[] = {
	{ "random",			uc_crypto_random },
	{ "randomBytes",	uc_crypto_random },
	{ "randomInt",		uc_crypto_random_int },
	{ "createHash",		uc_crypto_create_hash },
	{ "createHmac",		uc_crypto_create_hmac },
	{ "createCipheriv",	uc_crypto_create_cipher },
	{ "createDecipheriv",uc_crypto_create_decipher },
	{ "createSign",		uc_crypto_create_sign },
	{ "createVerify",	uc_crypto_create_verify },
	{ "generateKeyPair",uc_crypto_generate_key_pair },
	{ "generateKey",	uc_crypto_generate_key },
	{ "createPrivateKey",uc_crypto_create_private_key },
	{ "createPublicKey",uc_crypto_create_public_key },
	{ "parseCertificate",uc_crypto_parse_certificate },
	{ "publicEncrypt",	uc_crypto_public_encrypt },
	{ "privateDecrypt",	uc_crypto_private_decrypt },
	{ "sign",			uc_crypto_sign_oneshot },
	{ "verify",			uc_crypto_verify_oneshot },
	{ "diffieHellman",	uc_crypto_diffie_hellman },
	{ "createCertificate",uc_crypto_create_certificate },
	{ "createCertificateRequest",uc_crypto_create_certificate_request },
	{ "createSecureContext",uc_crypto_create_secure_context },
	{ "pbkdf2",			uc_crypto_pbkdf2 },
	{ "hkdf",			uc_crypto_hkdf },
	{ "scrypt",			uc_crypto_scrypt },
	{ "timingSafeEqual",uc_crypto_timing_safe_equal },
	{ "getHashes",		uc_crypto_get_hashes },
	{ "getCiphers",		uc_crypto_get_ciphers },
	{ "getCipherInfo",	uc_crypto_cipher_info },
	{ "getCurves",		uc_crypto_get_curves },
	{ "hash",			uc_crypto_hash_oneshot },
	{ "hmac",			uc_crypto_hmac_oneshot },
	{ "version",		uc_crypto_version },
};

void
uc_module_init(uc_vm_t *vm, uc_value_t *scope)
{
	OPENSSL_init_ssl(OPENSSL_INIT_LOAD_SSL_STRINGS |
	                 OPENSSL_INIT_LOAD_CRYPTO_STRINGS, NULL);

	hash_type = uc_type_declare(vm, "crypto.Hash", hash_fns,
	                            uc_crypto_hash_destroy);
	hmac_type = uc_type_declare(vm, "crypto.Hmac", hmac_fns,
	                            uc_crypto_hmac_destroy);
	cipher_type = uc_type_declare(vm, "crypto.Cipher", cipher_fns,
	                              uc_crypto_cipher_destroy);
	decipher_type = uc_type_declare(vm, "crypto.Decipher", decipher_fns,
	                                uc_crypto_cipher_destroy);
	sign_type = uc_type_declare(vm, "crypto.Sign", sign_fns,
	                            uc_crypto_sign_destroy);
	verify_type = uc_type_declare(vm, "crypto.Verify", verify_fns,
	                              uc_crypto_verify_destroy);
	key_type = uc_type_declare(vm, "crypto.Key", key_fns,
	                           uc_crypto_key_destroy);
	cert_type = uc_type_declare(vm, "crypto.Certificate", cert_fns,
	                            uc_crypto_cert_destroy);
	dh_type = uc_type_declare(vm, "crypto.DiffieHellman", dh_fns,
	                          uc_crypto_dh_destroy);
	tlsctx_type = uc_type_declare(vm, "crypto.TLSContext", tlsctx_fns,
	                              uc_crypto_tlsctx_destroy);
	tlssock_type = uc_type_declare(vm, "crypto.TLSSocket", tlssock_fns,
	                               uc_crypto_tlssock_destroy);

	uc_function_list_register(scope, global_fns);
}
