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

/* Incremental JSON parser that builds ucode values. Its grammar, its errors
 * and the positions where it stops are compatible with the tokener of
 * json-c 0.18 in its default mode: comments, single quoted strings, NaN,
 * Infinity, literals in any case and trailing commas are accepted, and a
 * NUL byte ends the input. Object keys keep NUL bytes. */

#include <ctype.h>
#include <errno.h>
#include <locale.h>
#include <math.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#ifdef __APPLE__
#include <xlocale.h>
#endif

#include "ucode/json.h"
#include "ucode/internal/types.h"
#include "ucode/internal/lexer.h" /* utf8enc() */

#define UC_JSON_MAX_DEPTH 32

typedef enum {
	STATE_EATWS,
	STATE_START,
	STATE_FINISH,
	STATE_NULL,
	STATE_COMMENT_START,
	STATE_COMMENT,
	STATE_COMMENT_EOL,
	STATE_COMMENT_END,
	STATE_STRING,
	STATE_STRING_ESCAPE,
	STATE_ESCAPE_UNICODE,
	STATE_ESCAPE_UNICODE_NEED_ESCAPE,
	STATE_ESCAPE_UNICODE_NEED_U,
	STATE_BOOLEAN,
	STATE_NUMBER,
	STATE_ARRAY,
	STATE_ARRAY_AFTER_SEP,
	STATE_ARRAY_ADD,
	STATE_ARRAY_SEP,
	STATE_OBJECT_FIELD_START,
	STATE_OBJECT_FIELD_START_AFTER_SEP,
	STATE_OBJECT_FIELD,
	STATE_OBJECT_FIELD_END,
	STATE_OBJECT_VALUE,
	STATE_OBJECT_VALUE_ADD,
	STATE_OBJECT_SEP,
	STATE_INF,
} uc_json_state_t;

typedef struct {
	uc_json_state_t state, saved_state;
	uc_value_t *current;
	uc_value_t *key;
} uc_json_level_t;

struct uc_json_parser {
	uc_vm_t *vm;
	/* the arrays and objects of the unfinished value, unknown to the collector */
	uc_weakref_t values;
	size_t nvalues;
	uc_json_level_t stack[UC_JSON_MAX_DEPTH];
	int depth;
	uc_json_error_t err;
	size_t offset;
	uc_stringbuf_t pb;
	char quote;
	int st_pos;
	bool is_double;
	unsigned int ucs_char, high_surrogate;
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

static bool
uc_json_is_ws(char c)
{
	return c == ' ' || c == '\t' || c == '\n' || c == '\r';
}

static unsigned int
uc_json_hex(char c)
{
	return (c <= '9') ? c - '0' : (c & 7) + 9;
}

static void
uc_json_level_reset(uc_json_parser_t *p, int depth)
{
	uc_json_level_t *l = &p->stack[depth];

	l->state = STATE_EATWS;
	l->saved_state = STATE_START;
	ucv_put(l->current);
	l->current = NULL;
	ucv_put(l->key);
	l->key = NULL;
}

static void
uc_json_reset(uc_json_parser_t *p)
{
	for (int i = p->depth; i >= 0; i--)
		uc_json_level_reset(p, i);

	p->depth = 0;
}

static void
uc_json_value_track(uc_json_parser_t *p, uc_weakref_t *ref)
{
	if (!p->vm)
		return;

	ucv_ref(&p->values, ref);
	p->nvalues++;
}

static void
uc_json_values_register(uc_json_parser_t *p)
{
	uc_weakref_t *head = &p->vm->values, *first = p->values.next, *last = p->values.prev;

	p->vm->alloc_refs += p->nvalues;
	p->nvalues = 0;

	if (first == &p->values)
		return;

	first->prev = head;
	last->next = head->next;
	head->next->prev = last;
	head->next = first;
	p->values.prev = p->values.next = &p->values;
}

uc_json_parser_t *
uc_json_parser_new(uc_vm_t *vm)
{
	uc_json_parser_t *p = xalloc(sizeof(*p));

	p->vm = vm;
	p->values.prev = p->values.next = &p->values;
	uc_json_reset(p);

	return p;
}

void
uc_json_parser_free(uc_json_parser_t *p)
{
	if (!p)
		return;

	uc_json_reset(p);
	free(p->pb.buf);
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

static void
uc_json_utf8_add(uc_stringbuf_t *pb, unsigned int c)
{
	char u[4], *up = u;
	int rem = sizeof(u);

	utf8enc(&up, &rem, c);
	uc_stringbuf_add(pb, u, up - u);
}

/* strtod() follows LC_NUMERIC, which a program that embeds ucode can set */
static double
uc_json_strtod(const char *s, char **end)
{
	static __thread locale_t c_locale;
	locale_t prev;
	double d;

	if (!c_locale)
		c_locale = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);

	if (!c_locale)
		return strtod(s, end);

	prev = uselocale(c_locale);
	d = strtod(s, end);
	uselocale(prev);

	return d;
}

/* An integer out of range saturates, and INT64_MAX is an unsigned value,
 * both as in json-c. */
static bool
uc_json_number(uc_json_parser_t *p, uc_value_t **res)
{
	const char *s = p->pb.buf;
	uint64_t u64;
	int64_t n64;
	double d;
	char *end;

	if (p->is_double) {
		d = uc_json_strtod(s, &end);

		if (end != s + uc_stringbuf_length(&p->pb))
			return false;

		*res = ucv_double_new(d);

		return true;
	}

	errno = 0;

	if (*s == '-') {
		n64 = strtoll(s, &end, 10);

		if (end == s || (n64 == 0 && errno != 0))
			return false;

		*res = ucv_int64_new(n64);

		return true;
	}

	u64 = strtoull(s, &end, 10);

	if (end == s || (u64 == 0 && errno != 0))
		return false;

	*res = (u64 < INT64_MAX) ? ucv_int64_new((int64_t)u64) : ucv_uint64_new(u64);

	return true;
}

#define state p->stack[p->depth].state
#define saved_state p->stack[p->depth].saved_state
#define current p->stack[p->depth].current
#define field_key p->stack[p->depth].key

/* `c` is the byte at `str`, as of the last uc_json_peek() */
typedef struct {
	const char *str;
	size_t len;
	char c;
} uc_json_input_t;

typedef enum {
	STEP_NEXT,
	/* the new state reads the current byte again */
	STEP_REDO,
	STEP_STOP,
} uc_json_step_t;

/* At the end of the input, sets the result of the call, which is complete
 * if a top-level value is. */
static bool
uc_json_peek(uc_json_parser_t *p, uc_json_input_t *in)
{
	if (p->offset != in->len) {
		in->c = *in->str;

		return true;
	}

	if (p->depth == 0 && state == STATE_EATWS && saved_state == STATE_FINISH)
		p->err = UC_JSON_SUCCESS;
	else
		p->err = UC_JSON_CONTINUE;

	return false;
}

/* Returns false behind a NUL byte, which ends the input */
static bool
uc_json_advance(uc_json_parser_t *p, uc_json_input_t *in)
{
	in->str++;
	p->offset++;

	return in->c != 0;
}

static bool
uc_json_next(uc_json_parser_t *p, uc_json_input_t *in)
{
	return uc_json_advance(p, in) && uc_json_peek(p, in);
}

/* Adds the bytes before the next `stop1` or `stop2` to the buffer; returns
 * false if the input ends first. */
static bool
uc_json_take_until(uc_json_parser_t *p, uc_json_input_t *in, char stop1, char stop2)
{
	const char *start = in->str;
	bool more = true;

	while (more && in->c != stop1 && in->c != stop2)
		more = uc_json_next(p, in);

	uc_stringbuf_add(&p->pb, start, in->str - start);

	return more;
}

static uc_json_step_t
uc_json_fail(uc_json_parser_t *p, uc_json_error_t err)
{
	p->err = err;

	return STEP_STOP;
}

static uc_json_step_t
uc_json_expect(uc_json_parser_t *p, uc_json_state_t next)
{
	saved_state = next;
	state = STATE_EATWS;

	return STEP_NEXT;
}

static uc_json_step_t
uc_json_value_finish(uc_json_parser_t *p, uc_value_t *val)
{
	current = val;
	saved_state = STATE_FINISH;
	state = STATE_EATWS;

	return STEP_REDO;
}

static uc_json_step_t
uc_json_literal_start(uc_json_parser_t *p, uc_json_state_t next)
{
	state = next;
	uc_stringbuf_reset(&p->pb);
	p->st_pos = 0;

	return STEP_REDO;
}

static bool
uc_json_literal_match(uc_json_parser_t *p, const char *literal)
{
	size_t len = strlen(literal), have = p->st_pos + 1;

	return strncasecmp(literal, p->pb.buf, (have < len) ? have : len) == 0;
}

static uc_json_step_t
uc_json_descend(uc_json_parser_t *p, uc_json_state_t next)
{
	if (p->depth >= UC_JSON_MAX_DEPTH - 1)
		return uc_json_fail(p, UC_JSON_ERROR_DEPTH);

	state = next;
	p->depth++;
	uc_json_level_reset(p, p->depth);

	return STEP_REDO;
}

static uc_json_step_t
uc_json_separator(uc_json_parser_t *p, char c, char close, uc_json_state_t next,
                  uc_json_error_t err)
{
	if (c == close)
		return uc_json_expect(p, STATE_FINISH);

	if (c == ',')
		return uc_json_expect(p, next);

	return uc_json_fail(p, err);
}

static uc_json_step_t
uc_json_state_eatws(uc_json_parser_t *p, uc_json_input_t *in)
{
	while (uc_json_is_ws(in->c))
		if (!uc_json_next(p, in))
			return STEP_STOP;

	if (in->c != '/') {
		state = saved_state;

		return STEP_REDO;
	}

	uc_stringbuf_reset(&p->pb);
	uc_stringbuf_add(&p->pb, &in->c, 1);
	state = STATE_COMMENT_START;

	return STEP_NEXT;
}

static uc_json_step_t
uc_json_state_start(uc_json_parser_t *p, char c)
{
	switch (c) {
	case '{':
		current = ucv_object_new(NULL);
		uc_json_value_track(p, &ucv_as_object(current)->ref);

		return uc_json_expect(p, STATE_OBJECT_FIELD_START);

	case '[':
		current = ucv_array_new(NULL);
		uc_json_value_track(p, &ucv_as_array(current)->ref);

		return uc_json_expect(p, STATE_ARRAY);

	case 'I':
	case 'i':
		return uc_json_literal_start(p, STATE_INF);

	case 'N':
	case 'n':
		return uc_json_literal_start(p, STATE_NULL);

	case '\'':
	case '"':
		state = STATE_STRING;
		uc_stringbuf_reset(&p->pb);
		p->quote = c;

		return STEP_NEXT;

	case 'T':
	case 't':
	case 'F':
	case 'f':
		return uc_json_literal_start(p, STATE_BOOLEAN);

	case '0': case '1': case '2': case '3': case '4':
	case '5': case '6': case '7': case '8': case '9':
	case '-':
		state = STATE_NUMBER;
		uc_stringbuf_reset(&p->pb);
		p->is_double = false;

		return STEP_REDO;

	default:
		return uc_json_fail(p, UC_JSON_ERROR_UNEXPECTED);
	}
}

static uc_json_step_t
uc_json_state_finish(uc_json_parser_t *p, uc_value_t **obj)
{
	if (p->depth == 0)
		return STEP_STOP;

	*obj = current;
	current = NULL;
	uc_json_level_reset(p, p->depth);
	p->depth--;

	return STEP_REDO;
}

static uc_json_step_t
uc_json_state_inf(uc_json_parser_t *p, uc_json_input_t *in)
{
	bool negative;

	while (p->st_pos < 8) {
		if (in->c != "Infinity"[p->st_pos] && in->c != "iNFINITY"[p->st_pos])
			return uc_json_fail(p, UC_JSON_ERROR_UNEXPECTED);

		p->st_pos++;

		if (!uc_json_next(p, in))
			return STEP_STOP;
	}

	negative = (uc_stringbuf_length(&p->pb) > 0 && p->pb.buf[0] == '-');

	return uc_json_value_finish(p, ucv_double_new(negative ? -INFINITY : INFINITY));
}

static uc_json_step_t
uc_json_state_null(uc_json_parser_t *p, char c)
{
	bool is_null, is_nan;

	uc_stringbuf_add(&p->pb, &c, 1);
	is_null = uc_json_literal_match(p, "null");
	is_nan = !is_null && uc_json_literal_match(p, "NaN");

	if (!is_null && !is_nan)
		return uc_json_fail(p, UC_JSON_ERROR_NULL);

	if (is_null && p->st_pos == 4)
		return uc_json_value_finish(p, NULL);

	if (is_nan && p->st_pos == 3)
		return uc_json_value_finish(p, ucv_double_new(NAN));

	p->st_pos++;

	return STEP_NEXT;
}

static uc_json_step_t
uc_json_state_boolean(uc_json_parser_t *p, char c)
{
	bool is_true, is_false;

	uc_stringbuf_add(&p->pb, &c, 1);
	is_true = uc_json_literal_match(p, "true");
	is_false = !is_true && uc_json_literal_match(p, "false");

	if (!is_true && !is_false)
		return uc_json_fail(p, UC_JSON_ERROR_BOOLEAN);

	if (is_true && p->st_pos == 4)
		return uc_json_value_finish(p, ucv_boolean_new(true));

	if (is_false && p->st_pos == 5)
		return uc_json_value_finish(p, ucv_boolean_new(false));

	p->st_pos++;

	return STEP_NEXT;
}

static uc_json_step_t
uc_json_state_comment_start(uc_json_parser_t *p, char c)
{
	if (c != '*' && c != '/')
		return uc_json_fail(p, UC_JSON_ERROR_COMMENT);

	state = (c == '*') ? STATE_COMMENT : STATE_COMMENT_EOL;
	uc_stringbuf_add(&p->pb, &c, 1);

	return STEP_NEXT;
}

static uc_json_step_t
uc_json_state_comment(uc_json_parser_t *p, uc_json_input_t *in)
{
	if (!uc_json_take_until(p, in, '*', '*'))
		return STEP_STOP;

	uc_stringbuf_add(&p->pb, &in->c, 1);
	state = STATE_COMMENT_END;

	return STEP_NEXT;
}

static uc_json_step_t
uc_json_state_comment_eol(uc_json_parser_t *p, uc_json_input_t *in)
{
	if (!uc_json_take_until(p, in, '\n', '\n'))
		return STEP_STOP;

	state = STATE_EATWS;

	return STEP_NEXT;
}

static uc_json_step_t
uc_json_state_string(uc_json_parser_t *p, uc_json_input_t *in)
{
	if (!uc_json_take_until(p, in, p->quote, '\\'))
		return STEP_STOP;

	if (in->c == '\\') {
		saved_state = state;
		state = STATE_STRING_ESCAPE;

		return STEP_NEXT;
	}

	if (state == STATE_STRING) {
		current = ucv_string_new_length(p->pb.buf, uc_stringbuf_length(&p->pb));

		return uc_json_expect(p, STATE_FINISH);
	}

	field_key = ucv_string_new_length(p->pb.buf, uc_stringbuf_length(&p->pb));

	return uc_json_expect(p, STATE_OBJECT_FIELD_END);
}

static uc_json_step_t
uc_json_state_string_escape(uc_json_parser_t *p, char c)
{
	switch (c) {
	case '"':
	case '\\':
	case '/':
		uc_stringbuf_add(&p->pb, &c, 1);
		break;

	case 'b': uc_stringbuf_add(&p->pb, "\b", 1); break;
	case 'n': uc_stringbuf_add(&p->pb, "\n", 1); break;
	case 'r': uc_stringbuf_add(&p->pb, "\r", 1); break;
	case 't': uc_stringbuf_add(&p->pb, "\t", 1); break;
	case 'f': uc_stringbuf_add(&p->pb, "\f", 1); break;

	case 'u':
		p->ucs_char = 0;
		p->st_pos = 0;
		state = STATE_ESCAPE_UNICODE;

		return STEP_NEXT;

	default:
		return uc_json_fail(p, UC_JSON_ERROR_STRING);
	}

	state = saved_state;

	return STEP_NEXT;
}

static uc_json_step_t
uc_json_surrogate_drop(uc_json_parser_t *p, uc_json_state_t next)
{
	uc_json_utf8_add(&p->pb, 0xfffd);
	p->high_surrogate = 0;
	p->ucs_char = 0;
	p->st_pos = 0;
	state = next;

	return STEP_REDO;
}

static uc_json_step_t
uc_json_unicode_add(uc_json_parser_t *p)
{
	p->st_pos = 0;

	if (p->high_surrogate && (p->ucs_char & 0xfc00) == 0xdc00)
		p->ucs_char = ((p->high_surrogate & 0x3ff) << 10) + (p->ucs_char & 0x3ff) + 0x10000;
	else if (p->high_surrogate)
		uc_json_utf8_add(&p->pb, 0xfffd);

	p->high_surrogate = 0;

	if ((p->ucs_char & 0xfc00) == 0xd800) {
		p->high_surrogate = p->ucs_char;
		p->ucs_char = 0;
		state = STATE_ESCAPE_UNICODE_NEED_ESCAPE;

		return STEP_NEXT;
	}

	if ((p->ucs_char & 0xfc00) == 0xdc00)
		uc_json_utf8_add(&p->pb, 0xfffd);
	else
		uc_json_utf8_add(&p->pb, p->ucs_char);

	state = saved_state;

	return STEP_NEXT;
}

static uc_json_step_t
uc_json_state_escape_unicode(uc_json_parser_t *p, uc_json_input_t *in)
{
	while (true) {
		if (!isxdigit((unsigned char)in->c))
			return uc_json_fail(p, UC_JSON_ERROR_STRING);

		p->ucs_char |= uc_json_hex(in->c) << ((3 - p->st_pos) * 4);
		p->st_pos++;

		if (p->st_pos >= 4)
			return uc_json_unicode_add(p);

		if (!uc_json_next(p, in))
			return STEP_STOP;
	}
}

typedef struct {
	bool is_exponent, neg_sign_ok, pos_sign_ok;
} uc_json_number_flags_t;

/* The flags of a number that the last input ended in */
static void
uc_json_number_resume(uc_json_parser_t *p, uc_json_number_flags_t *flags)
{
	char *e_loc;

	if (!uc_stringbuf_length(&p->pb))
		return;

	e_loc = memchr(p->pb.buf, 'e', uc_stringbuf_length(&p->pb));

	if (!e_loc)
		e_loc = memchr(p->pb.buf, 'E', uc_stringbuf_length(&p->pb));

	if (!e_loc)
		return;

	flags->is_exponent = true;
	flags->pos_sign_ok = flags->neg_sign_ok = (e_loc == &p->pb.buf[uc_stringbuf_length(&p->pb) - 1]);
}

static bool
uc_json_number_char(uc_json_parser_t *p, char c, uc_json_number_flags_t *flags)
{
	bool is_e = (c == 'e' || c == 'E');

	if (!((c >= '0' && c <= '9') || (!flags->is_exponent && is_e) ||
	      (flags->neg_sign_ok && c == '-') || (flags->pos_sign_ok && c == '+') ||
	      (!p->is_double && c == '.')))
		return false;

	flags->pos_sign_ok = flags->neg_sign_ok = (c == '.' || is_e);

	if (c == '.' || is_e)
		p->is_double = true;

	if (is_e)
		flags->is_exponent = true;

	return true;
}

/* "123e+" and the like parse as their digits */
static void
uc_json_number_trim(uc_json_parser_t *p)
{
	char last;

	while (p->is_double && uc_stringbuf_length(&p->pb) > 1) {
		last = p->pb.buf[uc_stringbuf_length(&p->pb) - 1];

		if (last != 'e' && last != 'E' && last != '-' && last != '+')
			break;

		uc_stringbuf_truncate(&p->pb, uc_stringbuf_length(&p->pb) - 1);
	}
}

static uc_json_step_t
uc_json_state_number(uc_json_parser_t *p, uc_json_input_t *in)
{
	uc_json_number_flags_t flags = { .neg_sign_ok = true };
	const char *start = in->str;
	size_t len = 0;
	uc_value_t *res;
	char c;

	uc_json_number_resume(p, &flags);

	while (uc_json_number_char(p, in->c, &flags)) {
		len++;

		if (uc_json_next(p, in))
			continue;

		uc_stringbuf_add(&p->pb, start, len);

		return STEP_STOP;
	}

	c = in->c;

	/* within a container, a byte that cannot follow a number is an error;
	 * at the top level, it may start the next input */
	if (p->depth > 0 && c != ',' && c != ']' && c != '}' && c != '/' &&
	    c != 'I' && c != 'i' && !uc_json_is_ws(c))
		return uc_json_fail(p, UC_JSON_ERROR_NUMBER);

	if (len > 0)
		uc_stringbuf_add(&p->pb, start, len);

	if (p->pb.buf[0] == '-' && len <= 1 && (c == 'i' || c == 'I')) {
		state = STATE_INF;
		p->st_pos = 0;

		return STEP_REDO;
	}

	uc_json_number_trim(p);

	if (!uc_json_number(p, &res))
		return uc_json_fail(p, UC_JSON_ERROR_NUMBER);

	return uc_json_value_finish(p, res);
}

static uc_json_step_t
uc_json_state_field_start(uc_json_parser_t *p, char c)
{
	if (c == '}')
		return uc_json_expect(p, STATE_FINISH);

	if (c != '"' && c != '\'')
		return uc_json_fail(p, UC_JSON_ERROR_KEY_NAME);

	p->quote = c;
	uc_stringbuf_reset(&p->pb);
	state = STATE_OBJECT_FIELD;

	return STEP_NEXT;
}

static uc_json_step_t
uc_json_state_array_add(uc_json_parser_t *p, uc_value_t **obj)
{
	ucv_array_push(current, *obj);
	*obj = NULL;
	saved_state = STATE_ARRAY_SEP;
	state = STATE_EATWS;

	return STEP_REDO;
}

static uc_json_step_t
uc_json_state_value_add(uc_json_parser_t *p, uc_value_t **obj)
{
	ucv_object_set(current, field_key, *obj);
	*obj = NULL;
	field_key = NULL;
	saved_state = STATE_OBJECT_SEP;
	state = STATE_EATWS;

	return STEP_REDO;
}

/* `obj` is the finished value of the level below, which its container
 * takes in the next step */
static uc_json_step_t
uc_json_step(uc_json_parser_t *p, uc_json_input_t *in, uc_value_t **obj)
{
	char c = in->c;

	switch (state) {
	case STATE_EATWS:
		return uc_json_state_eatws(p, in);

	case STATE_START:
		return uc_json_state_start(p, c);

	case STATE_FINISH:
		return uc_json_state_finish(p, obj);

	case STATE_INF:
		return uc_json_state_inf(p, in);

	case STATE_NULL:
		return uc_json_state_null(p, c);

	case STATE_COMMENT_START:
		return uc_json_state_comment_start(p, c);

	case STATE_COMMENT:
		return uc_json_state_comment(p, in);

	case STATE_COMMENT_EOL:
		return uc_json_state_comment_eol(p, in);

	case STATE_COMMENT_END:
		uc_stringbuf_add(&p->pb, &c, 1);
		state = (c == '/') ? STATE_EATWS : STATE_COMMENT;

		return STEP_NEXT;

	case STATE_STRING:
	case STATE_OBJECT_FIELD:
		return uc_json_state_string(p, in);

	case STATE_STRING_ESCAPE:
		return uc_json_state_string_escape(p, c);

	case STATE_ESCAPE_UNICODE:
		return uc_json_state_escape_unicode(p, in);

	case STATE_ESCAPE_UNICODE_NEED_ESCAPE:
		if (c != '\\')
			return uc_json_surrogate_drop(p, saved_state);

		state = STATE_ESCAPE_UNICODE_NEED_U;

		return STEP_NEXT;

	case STATE_ESCAPE_UNICODE_NEED_U:
		if (c != 'u')
			return uc_json_surrogate_drop(p, STATE_STRING_ESCAPE);

		state = STATE_ESCAPE_UNICODE;

		return STEP_NEXT;

	case STATE_BOOLEAN:
		return uc_json_state_boolean(p, c);

	case STATE_NUMBER:
		return uc_json_state_number(p, in);

	case STATE_ARRAY_AFTER_SEP:
	case STATE_ARRAY:
		if (c == ']')
			return uc_json_expect(p, STATE_FINISH);

		return uc_json_descend(p, STATE_ARRAY_ADD);

	case STATE_ARRAY_ADD:
		return uc_json_state_array_add(p, obj);

	case STATE_ARRAY_SEP:
		return uc_json_separator(p, c, ']', STATE_ARRAY_AFTER_SEP, UC_JSON_ERROR_ARRAY);

	case STATE_OBJECT_FIELD_START:
	case STATE_OBJECT_FIELD_START_AFTER_SEP:
		return uc_json_state_field_start(p, c);

	case STATE_OBJECT_FIELD_END:
		if (c != ':')
			return uc_json_fail(p, UC_JSON_ERROR_KEY_SEP);

		return uc_json_expect(p, STATE_OBJECT_VALUE);

	case STATE_OBJECT_VALUE:
		return uc_json_descend(p, STATE_OBJECT_VALUE_ADD);

	case STATE_OBJECT_VALUE_ADD:
		return uc_json_state_value_add(p, obj);

	case STATE_OBJECT_SEP:
		return uc_json_separator(p, c, '}', STATE_OBJECT_FIELD_START_AFTER_SEP,
		                         UC_JSON_ERROR_VALUE_SEP);
	}

	return STEP_NEXT;
}

uc_value_t *
uc_json_parse(uc_json_parser_t *p, const char *str, size_t len)
{
	uc_json_input_t in = { .str = str, .len = len, .c = '\1' };
	uc_json_step_t step = STEP_NEXT;
	uc_value_t *obj = NULL, *res;

	p->offset = 0;
	p->err = UC_JSON_SUCCESS;

	while (step != STEP_STOP && uc_json_peek(p, &in)) {
		do
			step = uc_json_step(p, &in, &obj);
		while (step == STEP_REDO);

		if (step == STEP_NEXT && !uc_json_advance(p, &in))
			break;
	}

	/* a NUL byte ends the input */
	if (!in.c && state != STATE_FINISH && saved_state != STATE_FINISH)
		p->err = UC_JSON_ERROR_EOF;

	ucv_put(obj);

	if (p->err != UC_JSON_SUCCESS)
		return NULL;

	res = current;
	current = NULL;
	uc_json_reset(p);

	if (p->vm)
		uc_json_values_register(p);

	return res;
}
