/*
 * Copyright (C) 2026 John Crispin <john@phrozen.org>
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

/* Incremental JSON parser that builds ucode values, on top of the tokener
 * of json-c */

#include <stdlib.h>

#include "ucode/json.h"
#include "ucode/internal/types.h"
#include "ucode/internal/json-c-compat.h"

struct uc_json_parser {
	uc_vm_t *vm;
	struct json_tokener *tok;
	uc_json_error_t err;
	size_t offset;
};

static const char *uc_json_errors[] = {
	"success",
	"continue",
	"nesting too deep",
	"unexpected end of data",
	"unexpected character",
	"null expected",
	"boolean expected",
	"number expected",
	"array value separator ',' expected",
	"quoted object property name expected",
	"object property name separator ':' expected",
	"object value separator ',' expected",
	"invalid string sequence",
	"expected comment",
};

const char *
uc_json_error_desc(uc_json_error_t err)
{
	if ((size_t)err >= sizeof(uc_json_errors) / sizeof(uc_json_errors[0]))
		return "unknown error";

	return uc_json_errors[err];
}

uc_json_parser_t *
uc_json_parser_new(uc_vm_t *vm)
{
	uc_json_parser_t *p = xalloc(sizeof(*p));

	p->vm = vm;
	p->tok = json_tokener_new();

	if (!p->tok) {
		fprintf(stderr, "Out of memory\n");
		abort();
	}

	return p;
}

void
uc_json_parser_free(uc_json_parser_t *p)
{
	if (!p)
		return;

	json_tokener_free(p->tok);
	free(p);
}

uc_json_error_t
uc_json_parser_error(uc_json_parser_t *p)
{
	return p->err;
}

size_t
uc_json_parser_end(uc_json_parser_t *p)
{
	return p->offset;
}

/* The errors up to the comment error have the values of json-c. The
 * tokener reports a UTF-8 error only in its strict mode, and a size error
 * only for more than INT32_MAX bytes of input. */
static uc_json_error_t
uc_json_error_from_tokener(enum json_tokener_error err)
{
	if (err <= json_tokener_error_parse_comment)
		return (uc_json_error_t)err;

	if (err == json_tokener_error_memory) {
		fprintf(stderr, "Out of memory\n");
		abort();
	}

	return UC_JSON_ERROR_UNEXPECTED;
}

uc_value_t *
uc_json_parse(uc_json_parser_t *p, const char *buf, size_t len)
{
	json_object *jso = json_tokener_parse_ex(p->tok, buf, len);
	uc_value_t *val;

	p->err = uc_json_error_from_tokener(json_tokener_get_error(p->tok));
	p->offset = json_tokener_get_parse_end(p->tok);

	if (p->err != UC_JSON_SUCCESS) {
		json_object_put(jso);

		return NULL;
	}

	val = ucv_from_json(p->vm, jso);
	json_object_put(jso);

	return val;
}
