/*
 * Copyright (C) 2024 Sebastian Ertz <sebastian.ertz@gmx.de>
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
 * # Digest Functions
 *
 * The `digest` module bundles various digest functions.
 *
 * @module digest
 */

#include <md5.h>
#include <sha1.h>
#include <sha2.h>

#ifdef HAVE_DIGEST_EXTENDED
#include <md2.h>
#include <md4.h>
#endif

#include "ucode/module.h"


static uc_value_t *
uc_digest_calc_data(uc_value_t *str, char *(*fn)(const uint8_t *,size_t,char *))
{
	char buf[SHA512_DIGEST_STRING_LENGTH];

	if( ucv_type(str) != UC_STRING )
		return NULL;

	if( fn((const uint8_t *)ucv_string_get(str), ucv_string_length(str), buf) )
		return ucv_string_new(buf);

	return NULL;
}

static uc_value_t *
uc_digest_calc_file(uc_value_t *path, char *(fn)(const char *,char *))
{
	char buf[SHA512_DIGEST_STRING_LENGTH];

	if( ucv_type(path) != UC_STRING )
		return NULL;

	if( fn(ucv_string_get(path), buf) )
		return ucv_string_new(buf);

	return NULL;
}

static char *
uc_digest_fnv1a64_data_hash(const uint8_t *data, size_t len, char *out)
{
	static const char hex[] = "0123456789abcdef";
	uint64_t hash = 0xCBF29CE484222325;

	for (size_t i = 0; i < len; i++) {
		hash ^= data[i];
		hash *= 0x00000100000001B3;
	}

	for (int i = 0; i < 8; i++) {
		uint8_t byte = (hash >> ((7 - i) * 8)) & 0xFF;
		out[i * 2]     = hex[byte >> 4];
		out[i * 2 + 1] = hex[byte & 0xF];
	}

	out[16] = '\0';
	return out;
}

static char *
uc_digest_fnv1a64_file_hash(const char *path, char *out)
{
	FILE *f = fopen(path, "rb");
	if (!f)
		return NULL;

	static const char hex[] = "0123456789abcdef";
	uint64_t hash = 0xCBF29CE484222325;
	unsigned char buf[4096];
	size_t n;

	while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
		for (size_t i = 0; i < n; i++) {
			hash ^= buf[i];
			hash *= 0x00000100000001B3;
		}
	}

	if (ferror(f)) {
		fclose(f);
		return NULL;
	}

	fclose(f);

	for (int i = 0; i < 8; i++) {
		uint8_t byte = (hash >> ((7 - i) * 8)) & 0xFF;
		out[i * 2]     = hex[byte >> 4];
		out[i * 2 + 1] = hex[byte & 0xF];
	}

	out[16] = '\0';
	return out;
}

/**
 * Calculates the MD5 hash of string and returns that hash.
 *
 * Returns `null` if a non-string argument is given.
 *
 * @function module:digest#md5
 *
 * @param {string} str
 * The string to hash.
 *
 * @returns {?string}
 *
 * @example
 * md5("This is a test");  // Returns "ce114e4501d2f4e2dcea3e17b546f339"
 * md5(123);               // Returns null
 */
static uc_value_t *
uc_digest_md5(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_data(uc_fn_arg(0), MD5Data);
}

/**
 * Calculates the SHA1 hash of string and returns that hash.
 *
 * Returns `null` if a non-string argument is given.
 *
 * @function module:digest#sha1
 *
 * @param {string} str
 * The string to hash.
 *
 * @returns {?string}
 *
 * @example
 * sha1("This is a test");  // Returns "a54d88e06612d820bc3be72877c74f257b561b19"
 * sha1(123);               // Returns null
 */
static uc_value_t *
uc_digest_sha1(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_data(uc_fn_arg(0), SHA1Data);
}

/**
 * Calculates the SHA256 hash of string and returns that hash.
 *
 * Returns `null` if a non-string argument is given.
 *
 * @function module:digest#sha256
 *
 * @param {string} str
 * The string to hash.
 *
 * @returns {?string}
 *
 * @example
 * sha256("This is a test");  // Returns "c7be1ed902fb8dd4d48997c6452f5d7e509fbcdbe2808b16bcf4edce4c07d14e"
 * sha256(123);               // Returns null
 */
static uc_value_t *
uc_digest_sha256(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_data(uc_fn_arg(0), SHA256Data);
}

/**
 * Calculates the 64-bit FNV-1a non-cryptographic hash of string and returns
 * that hash.
 *
 * Returns `null` if a non-string argument is given.
 *
 * @function module:digest#fnv1a64
 *
 * @param {string} str
 * The string to hash.
 *
 * @returns {?string}
 *
 * @example
 * fnv1a64("This is a test");  // Returns "25f0b040ca8b4ce0"
 * fnv1a64(123);               // Returns null
 */
static uc_value_t *
uc_digest_fnv1a64(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_data(uc_fn_arg(0), uc_digest_fnv1a64_data_hash);
}

/**
 * Calculates the 64-bit FNV-1a non-cryptographic hash of a given file and
 * returns that hash.
 *
 * Returns `null` if an error occurred.
 *
 * @function module:digest#fnv1a64_file
 *
 * @param {string} path
 * The path to the file.
 *
 * @returns {?string}
 */
static uc_value_t *
uc_digest_fnv1a64_file(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_file(uc_fn_arg(0), uc_digest_fnv1a64_file_hash);
}

#ifdef HAVE_DIGEST_EXTENDED
/**
 * Calculates the MD2 hash of string and returns that hash.
 *
 * Returns `null` if a non-string argument is given.
 *
 * @function module:digest#md2
 *
 * @param {string} str
 * The string to hash.
 *
 * @returns {?string}
 *
 * @example
 * md2("This is a test");  // Returns "dc378580fd0722e56b82666a6994c718"
 * md2(123);               // Returns null
 */
static uc_value_t *
uc_digest_md2(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_data(uc_fn_arg(0), MD2Data);
}

/**
 * Calculates the MD4 hash of string and returns that hash.
 *
 * Returns `null` if a non-string argument is given.
 *
 * @function module:digest#md4
 *
 * @param {string} str
 * The string to hash.
 *
 * @returns {?string}
 *
 * @example
 * md4("This is a test");  // Returns "3b487cf6856af7e330bc4b1b7d977ef8"
 * md4(123);               // Returns null
 */
static uc_value_t *
uc_digest_md4(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_data(uc_fn_arg(0), MD4Data);
}

/**
 * Calculates the SHA384 hash of string and returns that hash.
 *
 * Returns `null` if a non-string argument is given.
 *
 * @function module:digest#sha384
 *
 * @param {string} str
 * The string to hash.
 *
 * @returns {?string}
 *
 * @example
 * sha384("This is a test");  // Returns "a27c7667e58200d4c0688ea136968404a0da366b1a9fc19bb38a0c7a609a1eef2bcc82837f4f4d92031a66051494b38c"
 * sha384(123);               // Returns null
 */
static uc_value_t *
uc_digest_sha384(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_data(uc_fn_arg(0), SHA384Data);
}

/**
 * Calculates the SHA512 hash of string and returns that hash.
 *
 * Returns `null` if a non-string argument is given.
 *
 * @function module:digest#sha512
 *
 * @param {string} str
 * The string to hash.
 *
 * @returns {?string}
 *
 * @example
 * sha512("This is a test");  // Returns "a028d4f74b602ba45eb0a93c9a4677240dcf281a1a9322f183bd32f0bed82ec72de9c3957b2f4c9a1ccf7ed14f85d73498df38017e703d47ebb9f0b3bf116f69"
 * sha512(123);               // Returns null
 */
static uc_value_t *
uc_digest_sha512(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_data(uc_fn_arg(0), SHA512Data);
}
#endif

/**
 * Calculates the MD5 hash of a given file and returns that hash.
 *
 * Returns `null` if an error occurred.
 *
 * @function module:digest#md5_file
 *
 * @param {string} path
 * The path to the file.
 *
 * @returns {?string}
 */
static uc_value_t *
uc_digest_md5_file(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_file(uc_fn_arg(0), MD5File);
}

/**
 * Calculates the SHA1 hash of a given file and returns that hash.
 *
 * Returns `null` if an error occurred.
 *
 * @function module:digest#sha1_file
 *
 * @param {string} path
 * The path to the file.
 *
 * @returns {?string}
 */
static uc_value_t *
uc_digest_sha1_file(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_file(uc_fn_arg(0), SHA1File);
}

/**
 * Calculates the SHA256 hash of a given file and returns that hash.
 *
 * Returns `null` if an error occurred.
 *
 * @function module:digest#sha256_file
 *
 * @param {string} path
 * The path to the file.
 *
 * @returns {?string}
 */
static uc_value_t *
uc_digest_sha256_file(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_file(uc_fn_arg(0), SHA256File);
}

#ifdef HAVE_DIGEST_EXTENDED
/**
 * Calculates the MD2 hash of a given file and returns that hash.
 *
 * Returns `null` if an error occurred.
 *
 * @function module:digest#md2_file
 *
 * @param {string} path
 * The path to the file.
 *
 * @returns {?string}
 */
static uc_value_t *
uc_digest_md2_file(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_file(uc_fn_arg(0), MD2File);
}

/**
 * Calculates the MD4 hash of a given file and returns that hash.
 *
 * Returns `null` if an error occurred.
 *
 * @function module:digest#md4_file
 *
 * @param {string} path
 * The path to the file.
 *
 * @returns {?string}
 */
static uc_value_t *
uc_digest_md4_file(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_file(uc_fn_arg(0), MD4File);
}

/**
 * Calculates the SHA384 hash of a given file and returns that hash.
 *
 * Returns `null` if an error occurred.
 *
 * @function module:digest#sha384_file
 *
 * @param {string} path
 * The path to the file.
 *
 * @returns {?string}
 */
static uc_value_t *
uc_digest_sha384_file(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_file(uc_fn_arg(0), SHA384File);
}

/**
 * Calculates the SHA512 hash of a given file and returns that hash.
 *
 * Returns `null` if an error occurred.
 *
 * @function module:digest#sha512_file
 *
 * @param {string} path
 * The path to the file.
 *
 * @returns {?string}
 */
static uc_value_t *
uc_digest_sha512_file(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_calc_file(uc_fn_arg(0), SHA512File);
}
#endif

static void
uc_digest_secure_zero(void *ptr, size_t len)
{
	volatile uint8_t *p = ptr;

	if (!ptr)
		return;

	while (len--)
		*p++ = 0;
}

static void
uc_digest_secure_free(void **ptr, size_t len)
{
	if (!ptr || !*ptr)
		return;

	uc_digest_secure_zero(*ptr, len);
	free(*ptr);
	*ptr = NULL;
}

static void
uc_digest_sha1_init(void *ctx) { SHA1Init(ctx); }

static void
uc_digest_sha1_update(void *ctx, const uint8_t *data, size_t len)
{
	SHA1Update(ctx, data, len);
}

static void
uc_digest_sha1_final(uint8_t *digest, void *ctx)
{
	SHA1Final(digest, ctx);
}

static void
uc_digest_sha256_init(void *ctx) { SHA256Init(ctx); }

static void
uc_digest_sha256_update(void *ctx, const uint8_t *data, size_t len)
{
	SHA256Update(ctx, data, len);
}

static void
uc_digest_sha256_final(uint8_t *digest, void *ctx)
{
	SHA256Final(digest, ctx);
}

#ifdef HAVE_DIGEST_EXTENDED
static void
uc_digest_sha384_init(void *ctx) { SHA384Init(ctx); }

static void
uc_digest_sha384_update(void *ctx, const uint8_t *data, size_t len)
{
	SHA384Update(ctx, data, len);
}

static void
uc_digest_sha384_final(uint8_t *digest, void *ctx)
{
	SHA384Final(digest, ctx);
}

static void
uc_digest_sha512_init(void *ctx) { SHA512Init(ctx); }

static void
uc_digest_sha512_update(void *ctx, const uint8_t *data, size_t len)
{
	SHA512Update(ctx, data, len);
}

static void
uc_digest_sha512_final(uint8_t *digest, void *ctx)
{
	SHA512Final(digest, ctx);
}
#endif

static uc_value_t *
uc_digest_hmac_data(uc_value_t *str, uc_value_t *key,
				size_t block_len, size_t digest_len, size_t ctx_len,
				void (*init)(void *),
				void (*update)(void *, const uint8_t *, size_t),
				void (*final)(uint8_t *, void *), int is_file)
{
	static const char hex[] = "0123456789abcdef";
	uc_value_t *result = NULL;
	uint8_t *key_buf = NULL;
	uint8_t *ipad = NULL;
	uint8_t *opad = NULL;
	uint8_t *inner_ctx = NULL;
	uint8_t *outer_ctx = NULL;
	uint8_t digest[SHA512_DIGEST_LENGTH];
	uint8_t file_buf[4096];
	char out[SHA512_DIGEST_STRING_LENGTH];
	const uint8_t *data;
	const uint8_t *key_data;
	const char *path = NULL;
	FILE *file = NULL;
	size_t data_len, key_len, n;

	if (ucv_type(str) != UC_STRING || ucv_type(key) != UC_STRING)
		return NULL;

	key_data = (const uint8_t *)ucv_string_get(key);
	key_len = ucv_string_length(key);
	data = NULL;
	data_len = 0;

	if (!is_file) {
		data = (const uint8_t *)ucv_string_get(str);
		data_len = ucv_string_length(str);
	}
	else {
		path = ucv_string_get(str);
	}

	key_buf = calloc(1, block_len);
	ipad = calloc(1, block_len);
	opad = calloc(1, block_len);
	inner_ctx = calloc(1, ctx_len);
	outer_ctx = calloc(1, ctx_len);

	if (!key_buf || !ipad || !opad || !inner_ctx || !outer_ctx)
		goto cleanup;

	if (digest_len == 0 ||
		digest_len > sizeof(digest) ||
		digest_len * 2 >= sizeof(out))
		goto cleanup;

	if (key_len > block_len) {
		init(inner_ctx);
		update(inner_ctx, key_data, key_len);
		final(digest, inner_ctx);
		memcpy(key_buf, digest, digest_len);
		uc_digest_secure_zero(digest, sizeof(digest));
	}
	else if (key_len) {
		memcpy(key_buf, key_data, key_len);
	}

	// empty key => empty key_buf => zero initialised.

	for (size_t i = 0; i < block_len; i++) {
		ipad[i] = key_buf[i] ^ 0x36;
		opad[i] = key_buf[i] ^ 0x5c;
	}

	init(inner_ctx);
	update(inner_ctx, ipad, block_len);

	if (is_file) {
		file = fopen(path, "rb");
		if (!file)
			goto cleanup;

		while ((n = fread(file_buf, 1, sizeof(file_buf), file)) > 0)
			update(inner_ctx, file_buf, n);

		if (ferror(file)) {
			fclose(file);
			file = NULL;
			goto cleanup;
		}

		fclose(file);
		file = NULL;
	}
	else {
		update(inner_ctx, data, data_len);
	}

	final(digest, inner_ctx);

	init(outer_ctx);
	update(outer_ctx, opad, block_len);
	update(outer_ctx, digest, digest_len);
	final(digest, outer_ctx);

	for (size_t i = 0; i < digest_len; i++) {
		out[i * 2] = hex[digest[i] >> 4];
		out[i * 2 + 1] = hex[digest[i] & 0x0f];
	}
	out[digest_len * 2] = '\0';
	result = ucv_string_new(out);
	goto cleanup;

cleanup:
	if (file)
		fclose(file);
	uc_digest_secure_zero(file_buf, sizeof(file_buf));
	uc_digest_secure_zero(digest, sizeof(digest));
	uc_digest_secure_free((void **)&inner_ctx, ctx_len);
	uc_digest_secure_free((void **)&outer_ctx, ctx_len);
	uc_digest_secure_free((void **)&key_buf, block_len);
	uc_digest_secure_free((void **)&ipad, block_len);
	uc_digest_secure_free((void **)&opad, block_len);

	return result;
}

/**
 * Calculates the HMAC-SHA1 of a string using the given secret key and returns
 * the hexadecimal digest.
 *
 * Returns `null` if a non-string argument is given.
 *
 * @function module:digest#sha1_hmac
 *
 * @param {string} str
 * The string to authenticate.
 *
 * @param {string} key
 * The secret key.
 *
 * @returns {?string}
 *
 * @example
 * sha1_hmac("The quick brown fox jumps over the lazy dog", "key"); // Returns "de7c9b85b8b78aa6bc8a7a36f70a90701c9db4d9"
 * sha1_hmac(123, "key");  // Returns null
 */
static uc_value_t *
uc_digest_sha1_hmac(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_hmac_data(uc_fn_arg(0), uc_fn_arg(1),
				SHA1_BLOCK_LENGTH, SHA1_DIGEST_LENGTH, sizeof(SHA1_CTX),
				uc_digest_sha1_init, uc_digest_sha1_update,
				uc_digest_sha1_final, 0);
}

/**
 * Calculates the HMAC-SHA1 of a given file using the given secret key and
 * returns the hexadecimal digest.
 *
 * Returns `null` if an error occurred or a non-string argument is given.
 *
 * @function module:digest#sha1_hmac_file
 *
 * @param {string} path
 * The path to the file.
 *
 * @param {string} key
 * The secret key.
 *
 * @returns {?string}
 */
static uc_value_t *
uc_digest_sha1_hmac_file(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_hmac_data(uc_fn_arg(0), uc_fn_arg(1),
				SHA1_BLOCK_LENGTH, SHA1_DIGEST_LENGTH, sizeof(SHA1_CTX),
				uc_digest_sha1_init, uc_digest_sha1_update,
				uc_digest_sha1_final, 1);
}

/**
 * Calculates the HMAC-SHA256 of a string using the given secret key and
 * returns the hexadecimal digest.
 *
 * Returns `null` if a non-string argument is given.
 *
 * @function module:digest#sha256_hmac
 *
 * @param {string} str
 * The string to authenticate.
 *
 * @param {string} key
 * The secret key.
 *
 * @returns {?string}
 *
 * @example
 * sha256_hmac("The quick brown fox jumps over the lazy dog", "key");
 * // Returns "f7bc83f430538424b13298e6aa6fb143ef4d59a14946175997479dbc2d1a3cd8"
 */
static uc_value_t *
uc_digest_sha256_hmac(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_hmac_data(uc_fn_arg(0), uc_fn_arg(1),
				SHA256_BLOCK_LENGTH, SHA256_DIGEST_LENGTH, sizeof(SHA2_CTX),
				uc_digest_sha256_init, uc_digest_sha256_update,
				uc_digest_sha256_final, 0);
}

/**
 * Calculates the HMAC-SHA256 of a given file using the given secret key and
 * returns the hexadecimal digest.
 *
 * Returns `null` if an error occurred or a non-string argument is given.
 *
 * @function module:digest#sha256_hmac_file
 *
 * @param {string} path
 * The path to the file.
 *
 * @param {string} key
 * The secret key.
 *
 * @returns {?string}
 */
static uc_value_t *
uc_digest_sha256_hmac_file(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_hmac_data(uc_fn_arg(0), uc_fn_arg(1),
				SHA256_BLOCK_LENGTH, SHA256_DIGEST_LENGTH, sizeof(SHA2_CTX),
				uc_digest_sha256_init, uc_digest_sha256_update,
				uc_digest_sha256_final, 1);
}

#ifdef HAVE_DIGEST_EXTENDED
/**
 * Calculates the HMAC-SHA384 of a string using the given secret key and
 * returns the hexadecimal digest.
 *
 * Returns `null` if a non-string argument is given.
 *
 * @function module:digest#sha384_hmac
 *
 * @param {string} str
 * The string to authenticate.
 *
 * @param {string} key
 * The secret key.
 *
 * @returns {?string}
 *
 * @example
 * sha384_hmac("The quick brown fox jumps over the lazy dog", "key");
 * // Returns "d7f4727e2c0b39ae0f1e40cc96f60242d5b7801841cea6fc592c5d3e1ae50700582a96cf35e1e554995fe4e03381c237"
 */
static uc_value_t *
uc_digest_sha384_hmac(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_hmac_data(uc_fn_arg(0), uc_fn_arg(1),
				SHA384_BLOCK_LENGTH, SHA384_DIGEST_LENGTH, sizeof(SHA2_CTX),
				uc_digest_sha384_init, uc_digest_sha384_update,
				uc_digest_sha384_final, 0);
}

/**
 * Calculates the HMAC-SHA384 of a given file using the given secret key and
 * returns the hexadecimal digest.
 *
 * Returns `null` if an error occurred or a non-string argument is given.
 *
 * @function module:digest#sha384_hmac_file
 *
 * @param {string} path
 * The path to the file.
 *
 * @param {string} key
 * The secret key.
 *
 * @returns {?string}
 */
static uc_value_t *
uc_digest_sha384_hmac_file(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_hmac_data(uc_fn_arg(0), uc_fn_arg(1),
				SHA384_BLOCK_LENGTH, SHA384_DIGEST_LENGTH, sizeof(SHA2_CTX),
				uc_digest_sha384_init, uc_digest_sha384_update,
				uc_digest_sha384_final, 1);
}

/**
 * Calculates the HMAC-SHA512 of a string using the given secret key and
 * returns the hexadecimal digest.
 *
 * Returns `null` if a non-string argument is given.
 *
 * @function module:digest#sha512_hmac
 *
 * @param {string} str
 * The string to authenticate.
 *
 * @param {string} key
 * The secret key.
 *
 * @returns {?string}
 *
 * @example
 * sha512_hmac("The quick brown fox jumps over the lazy dog", "key");
 * // Returns "b42af09057bac1e2d41708e48a902e09b5ff7f12ab428a4fe86653c73dd248fb82f948a549f7b791a5b41915ee4d1ec3935357e4e2317250d0372afa2ebeeb3a"
 */
static uc_value_t *
uc_digest_sha512_hmac(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_hmac_data(uc_fn_arg(0), uc_fn_arg(1),
				SHA512_BLOCK_LENGTH, SHA512_DIGEST_LENGTH, sizeof(SHA2_CTX),
				uc_digest_sha512_init, uc_digest_sha512_update,
				uc_digest_sha512_final, 0);
}

/**
 * Calculates the HMAC-SHA512 of a given file using the given secret key and
 * returns the hexadecimal digest.
 *
 * Returns `null` if an error occurred or a non-string argument is given.
 *
 * @function module:digest#sha512_hmac_file
 *
 * @param {string} path
 * The path to the file.
 *
 * @param {string} key
 * The secret key.
 *
 * @returns {?string}
 */
static uc_value_t *
uc_digest_sha512_hmac_file(uc_vm_t *vm, size_t nargs)
{
	return uc_digest_hmac_data(uc_fn_arg(0), uc_fn_arg(1),
				SHA512_BLOCK_LENGTH, SHA512_DIGEST_LENGTH, sizeof(SHA2_CTX),
				uc_digest_sha512_init, uc_digest_sha512_update,
				uc_digest_sha512_final, 1);
}
#endif

static const uc_function_list_t global_fns[] = {
	{ "md5",              uc_digest_md5              },
	{ "sha1",             uc_digest_sha1             },
	{ "sha256",           uc_digest_sha256           },
	{ "fnv1a64",          uc_digest_fnv1a64          },
	{ "md5_file",         uc_digest_md5_file         },
	{ "sha1_file",        uc_digest_sha1_file        },
	{ "sha256_file",      uc_digest_sha256_file      },
	{ "fnv1a64_file",     uc_digest_fnv1a64_file     },
	{ "sha1_hmac",        uc_digest_sha1_hmac        },
	{ "sha1_hmac_file",   uc_digest_sha1_hmac_file   },
	{ "sha256_hmac",      uc_digest_sha256_hmac      },
	{ "sha256_hmac_file", uc_digest_sha256_hmac_file },
#ifdef HAVE_DIGEST_EXTENDED
	{ "md2",              uc_digest_md2              },
	{ "md4",              uc_digest_md4              },
	{ "sha384",           uc_digest_sha384           },
	{ "sha512",           uc_digest_sha512           },
	{ "md2_file",         uc_digest_md2_file         },
	{ "md4_file",         uc_digest_md4_file         },
	{ "sha384_file",      uc_digest_sha384_file      },
	{ "sha512_file",      uc_digest_sha512_file      },
	{ "sha384_hmac",      uc_digest_sha384_hmac      },
	{ "sha384_hmac_file", uc_digest_sha384_hmac_file },
	{ "sha512_hmac",      uc_digest_sha512_hmac      },
	{ "sha512_hmac_file", uc_digest_sha512_hmac_file },
#endif
};

void uc_module_init(uc_vm_t *vm, uc_value_t *scope)
{
	uc_function_list_register(scope, global_fns);
}
