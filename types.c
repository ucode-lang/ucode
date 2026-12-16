/*
 * Copyright (C) 2021 Jo-Philipp Wich <jo@mein.io>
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

#include <ctype.h>
#include <stdlib.h>
#include <assert.h>
#include <errno.h>
#include <math.h>
#include <float.h>
#include <inttypes.h>
#include <stddef.h>
#include <limits.h>
#include <fcntl.h>
#include <time.h>
#include <unistd.h>

#include "ucode/internal/regexp.h"
#include "ucode/internal/types.h"
#include "ucode/internal/vm.h" /* ISA: I_* opcodes */
#include "ucode/internal/program.h"
#include "ucode/internal/source.h"
#include "ucode/internal/chunk.h"
#include "ucode/internal/json-c-compat.h"

/* initial capacity step of array entry vectors; must be at least 2 */
#define UC_ARRAY_INIT_SIZE 2

/* The count of a value with this many references stays at this value, so
 * that it cannot wrap: the value is then not freed through its count. */
#define UC_REFCOUNT_MAX 0x01ffffff

static char *uc_default_search_path[] = { LIB_SEARCH_PATH };

uc_parse_config_t uc_default_parse_config = {
	.module_search_path = {
		.count = ARRAY_SIZE(uc_default_search_path),
		.entries = uc_default_search_path
	}
};

uc_type_t
ucv_type(uc_value_t *uv)
{
	uc_type_t type = ((uintptr_t)uv & 3);

	if (type == UC_NULL && uv != NULL)
		type = uv->type;

	return type;
}

const char *
ucv_typename(uc_value_t *uv)
{
	switch (ucv_type(uv)) {
	case UC_NULL:      return "null";
	case UC_INTEGER:   return "integer";
	case UC_BOOLEAN:   return "boolean";
	case UC_STRING:    return "string";
	case UC_DOUBLE:    return "double";
	case UC_ARRAY:     return "array";
	case UC_OBJECT:    return "object";
	case UC_REGEXP:    return "regexp";
	case UC_CFUNCTION: return "cfunction";
	case UC_CLOSURE:   return "closure";
	case UC_UPVALUE:   return "upvalue";
	case UC_RESOURCE:  return "resource";
	case UC_PROGRAM:   return "program";
	case UC_SOURCE:    return "source";
	}

	return "unknown";
}

void
ucv_unref(uc_weakref_t *ref)
{
	ref->prev->next = ref->next;
	ref->next->prev = ref->prev;
}

static void
ucv_ref_tail(uc_weakref_t *head, uc_weakref_t *item)
{
	item->next = head;
	item->prev = head->prev;
	head->prev->next = item;
	head->prev = item;
}

void
ucv_ref(uc_weakref_t *head, uc_weakref_t *item)
{
	item->next = head->next;
	item->prev = head;
	head->next->prev = item;
	head->next = item;
}

static uc_value_t **
ucv_resource_values(uc_resource_ext_t *res)
{
	void *data;

	if (!res->uvcount && !res->hasproto)
		return NULL;

	data = res + 1;
	data += res->datasize * 8;

	return data;
}

#if 0
static uc_weakref_t *
ucv_get_weakref(uc_value_t *uv)
{
	switch (ucv_type(uv)) {
	case UC_ARRAY:
		return &ucv_as_array(uv)->ref;

	case UC_OBJECT:
		return &ucv_as_object(uv)->ref;

	case UC_CLOSURE:
		return &ucv_as_closure(uv)->ref;

	default:
		return NULL;
	}
}
#endif

static void
ucv_put_value(uc_value_t *uv, bool retain)
{
	if (uv == NULL || (uintptr_t)uv & 3)
		return;

	assert(uv->type == UC_NULL || uv->refcount > 0);

	if (uv->refcount == UC_REFCOUNT_MAX)
		return;

	if (uv->refcount > 0)
		uv->refcount--;

	if (uv->refcount == 0)
		ucv_free(uv, retain);
}

/* The collector keeps its reachability marks in a dedicated bit, separate
 * from the mark used for stringification cycle detection: a tostring
 * callback may trigger a collection while the formatter has marked the
 * active traversal path, and the mark phase must then descend into those
 * marked containers instead of stopping at their marks. */
static inline bool
ucv_is_gc_marked(uc_value_t *uv)
{
	return (((uintptr_t)uv & 3) == 0 && uv != NULL && uv->gc_mark == true);
}

static inline void
ucv_set_gc_mark(uc_value_t *uv)
{
	if (((uintptr_t)uv & 3) == 0 && uv != NULL)
		uv->gc_mark = true;
}

static void
ucv_gc_mark(uc_value_t *uv);

static void
ucv_gc_mark(uc_value_t *uv)
{
	uc_function_t *function;
	uc_closure_t *closure;
	uc_upvalref_t *upval;
	uc_object_t *object;
	uc_array_t *array;
	uc_resource_type_t *restype;
	uc_export_instance_t *instance;
	uc_program_t *program;
	uc_value_t **values;
	size_t i;

	if (ucv_is_gc_marked(uv))
		return;

	switch (ucv_type(uv)) {
	case UC_ARRAY:
		array = ucv_as_array(uv);

		if (array->ref.next)
			ucv_set_gc_mark(uv);

		ucv_gc_mark(array->proto);

		for (i = 0; i < array->count; i++)
			ucv_gc_mark(array->entries[i]);

		break;

	case UC_OBJECT:
		object = ucv_as_object(uv);

		if (object->ref.next)
			ucv_set_gc_mark(uv);

		ucv_gc_mark(object->proto);

		for (i = 0; i < object->used; i++) {
			ucv_gc_mark(object->entries[i].key);
			ucv_gc_mark(object->entries[i].value);
		}

		break;

	case UC_CLOSURE:
		closure = ucv_as_closure(uv);
		function = closure->function;

		if (closure->ref.next)
			ucv_set_gc_mark(uv);

		for (i = 0; i < function->nupvals; i++)
			ucv_gc_mark(&closure->upvals[i]->header);

		/* The exports are values of the VM of this closure. A program can
		 * hold instances of other VMs, so they are not marked from there. */
		instance = uc_program_instance_get(function->program, closure, false);

		for (i = 0; instance && i < instance->exports.count; i++)
			ucv_gc_mark(&instance->exports.entries[i]->header);

		ucv_gc_mark(&function->program->header);

		break;

	case UC_UPVALUE:
		upval = ucv_as_upvalue(uv);
		ucv_gc_mark(upval->value);
		break;

	case UC_RESOURCE:
		if (uv->ext_flag) {
			uc_resource_ext_t *res = (uc_resource_ext_t *)uv;

			if (res->ref.next)
				ucv_set_gc_mark(uv);

			values = ucv_resource_values(res);

			if (!values)
				break;

			for (i = 0; i < (size_t)res->uvcount + res->hasproto; i++)
				ucv_gc_mark(values[i]);
		}

		restype = ucv_resource_type(uv);
		if (restype)
			ucv_gc_mark(restype->proto);

		break;

	case UC_PROGRAM:
		program = ucv_as_program(uv);

		for (i = 0; i < program->sources.count; i++)
			ucv_gc_mark(&program->sources.entries[i]->header);

		break;

	default:
		break;
	}
}

void
uc_program_instance_free(uc_program_t *program, uc_closure_t *closure, bool retain)
{
	uc_export_instance_t *instance = uc_program_instance_get(program, closure, false);
	uc_modexports_t exports;
	size_t i;

	if (!instance)
		return;

	/* the release of an export can free another closure of the program */
	exports = instance->exports;
	*instance = program->instances.entries[--program->instances.count];

	for (i = 0; i < exports.count; i++)
		ucv_put_value(&exports.entries[i]->header, retain);

	uc_vector_clear(&exports);
}

static void
ucv_object_iterators_detach(uc_object_t *object)
{
	uc_object_iterator_t *iter;

	while ((iter = object->iterators) != NULL) {
		object->iterators = iter->next;
		iter->object = NULL;
		iter->next = NULL;
	}
}

void
ucv_free(uc_value_t *uv, bool retain)
{
	uc_function_t *function;
	uc_closure_t *closure;
	uc_program_t *program;
	uc_upvalref_t *upval;
	uc_regexp_t *regexp;
	uc_object_t *object;
	uc_array_t *array;
	uc_weakref_t *ref;
	size_t i;

	if (uv == NULL || (uintptr_t)uv & 3)
		return;

	if (uv->mark)
		return;

	uv->mark = true;

	ref = NULL;

	switch (uv->type) {
	case UC_ARRAY:
		array = ucv_as_array(uv);
		ref = &array->ref;
		ucv_put_value(array->proto, retain);

		for (i = 0; i < array->count; i++)
			ucv_put_value(array->entries[i], retain);

		uc_vector_clear(array);
		break;

	case UC_OBJECT:
		object = ucv_as_object(uv);
		ref = &object->ref;
		ucv_object_iterators_detach(object);
		ucv_put_value(object->proto, retain);

		for (i = 0; i < object->used; i++) {
			ucv_put(object->entries[i].key);
			ucv_put(object->entries[i].value);
		}

		free(object->entries);
		free(object->index);
		break;

	case UC_REGEXP:
		regexp = ucv_as_regexp(uv);
		regfree(&regexp->regexp);
		break;

	case UC_CLOSURE:
		closure = ucv_as_closure(uv);
		function = closure->function;
		ref = &closure->ref;

		uc_program_instance_free(function->program, closure, retain);

		for (i = 0; i < function->nupvals; i++)
			if (closure->upvals[i])
				ucv_put_value(&closure->upvals[i]->header, retain);

		function->program->closure_refs--;
		ucv_put_value(&function->program->header, retain);
		break;

	case UC_RESOURCE:
		if (uv->ext_flag) {
			uc_resource_ext_t *res = (uc_resource_ext_t *)uv;
			void *data = res + 1;
			uc_value_t **values;

			values = ucv_resource_values(res);

			if (values) {
				for (i = 0; i < (size_t)res->uvcount + res->hasproto; i++) {
					ucv_put_value(values[i], retain);
					values[i] = NULL;
				}
			}

			if (res->type && res->type->free)
				res->type->free(data);

			ref = &res->ref;
		}
		else {
			uc_resource_t *res = ucv_as_resource(uv);

			if (res->type && res->type->free)
				res->type->free(res->data);
		}
		break;

	case UC_UPVALUE:
		upval = ucv_as_upvalue(uv);
		ucv_put_value(upval->value, retain);
		break;

	case UC_PROGRAM:
		program = ucv_as_program(uv);

		uc_program_function_foreach_safe(program, func)
			uc_program_function_free(func);

		uc_vallist_free(&program->constants);

		for (i = 0; i < program->sources.count; i++)
			ucv_put_value(&program->sources.entries[i]->header, retain);

		/* each instance belongs to a closure, which holds the program */
		uc_vector_clear(&program->sources);
		uc_vector_clear(&program->instances);
		uc_vector_clear(&program->runs);
		break;

	case UC_SOURCE:
		uc_source_free(ucv_as_source(uv));
		break;
	}

	if (!ref || !retain || !ref->prev || !ref->next) {
		if (ref && ref->prev && ref->next)
			ucv_unref(ref);

		free(uv);
	}
	else {
		uv->type = UC_NULL;
	}
}

void
ucv_put(uc_value_t *uv)
{
	ucv_put_value(uv, false);
}

uc_value_t *
ucv_get(uc_value_t *uv)
{
	if (uv == NULL || (uintptr_t)uv & 3)
		return uv;

	if (uv->refcount < UC_REFCOUNT_MAX)
		uv->refcount++;

	return uv;
}

uc_value_t *
ucv_boolean_new(bool val)
{
	uintptr_t pv = UC_BOOLEAN | (val << 2);

	return (uc_value_t *)pv;
}

bool
ucv_boolean_get(uc_value_t *uv)
{
	uintptr_t pv = (uintptr_t)uv;

	if ((pv & 3) == UC_BOOLEAN)
		return (pv >> 2) & 1;

	return false;
}


uc_value_t *
ucv_string_new(const char *str)
{
	return ucv_string_new_length(str, strlen(str));
}

uc_value_t *
ucv_string_alloc(char **str, size_t length)
{
	uc_string_t *ustr;

	ustr = xalloc(sizeof(*ustr) + length + 1);
	ustr->header.type = UC_STRING;
	ustr->header.refcount = 1;
	ustr->length = length;
	*str = (char *)ustr->str;

	return &ustr->header;
}

uc_value_t *
ucv_string_new_length(const char *str, size_t length)
{
	uc_value_t *ustr;
	char *buf;

	if ((length + 1) < sizeof(void *)) {
		uintptr_t pv = UC_STRING | (length << 2);
		size_t i;
		char *s;

#if __BYTE_ORDER == __LITTLE_ENDIAN
		s = (char *)&pv + 1;
#else
		s = (char *)&pv;
#endif

		for (i = 0; i < length; i++)
			s[i] = str[i];

		return (uc_value_t *)pv;
	}

	ustr = ucv_string_alloc(&buf, length);
	memcpy(buf, str, length);

	return ustr;
}

uc_stringbuf_t *
ucv_stringbuf_new(void)
{
	uc_stringbuf_t *sb = xprintbuf_new();
	uc_string_t ustr = {
		.header = {
			.type = UC_STRING,
			.refcount = 1
		}
	};

	printbuf_memappend_fast(sb, (char *)&ustr, (int)sizeof(ustr));

	return sb;
}

uc_value_t *
ucv_stringbuf_finish(uc_stringbuf_t *sb)
{
	uc_string_t *ustr = (uc_string_t *)sb->buf;

	ustr->length = printbuf_length(sb) - offsetof(uc_string_t, str);

	free(sb);

	return &ustr->header;
}

char *
_ucv_string_get(uc_value_t **uv)
{
	uc_string_t *str;

	switch ((uintptr_t)*uv & 3) {
	case UC_STRING:
#if __BYTE_ORDER == __LITTLE_ENDIAN
		return (char *)uv + 1;
#else
		return (char *)uv;
#endif

	case UC_NULL:
		if (*uv != NULL && (*uv)->type == UC_STRING) {
			str = (uc_string_t *)*uv;

			return str->str;
		}
	}

	return NULL;
}

size_t
ucv_string_length(uc_value_t *uv)
{
	uc_string_t *str = ucv_as_string(uv);
	uintptr_t pv = (uintptr_t)uv;

	if ((pv & 3) == UC_STRING)
		return (pv & 0xff) >> 2;
	else if ((pv & 3) == UC_NULL && uv != NULL && uv->type == UC_STRING)
		return str->length;

	return 0;
}


uc_value_t *
ucv_int64_new(int64_t n)
{
	uint64_t uval = (n < 0) ? ((n > INT64_MIN) ? (~n + 1) : INT64_MAX) : n;
	uint64_t max = (1ULL << ((sizeof(void *) * 8) - 3)) - 1;
	uc_integer_t *integer;
	uintptr_t pv;

	if (uval <= max) {
		pv = UC_INTEGER | ((n < 0) << 2) | (uval << 3);

		return (uc_value_t *)pv;
	}

	integer = xalloc(sizeof(*integer));
	integer->header.type = UC_INTEGER;
	integer->header.refcount = 1;
	integer->header.ext_flag = 0;
	integer->i.s64 = n;

	return &integer->header;
}

uc_value_t *
ucv_uint64_new(uint64_t n)
{
	uint64_t max = (1ULL << ((sizeof(void *) * 8) - 3)) - 1;
	uc_integer_t *integer;
	uintptr_t pv;

	if (n <= max) {
		pv = UC_INTEGER | (n << 3);

		return (uc_value_t *)pv;
	}

	integer = xalloc(sizeof(*integer));
	integer->header.type = UC_INTEGER;
	integer->header.refcount = 1;
	integer->header.ext_flag = 1;
	integer->i.u64 = n;

	return &integer->header;
}

uint64_t
ucv_uint64_get(uc_value_t *uv)
{
	uintptr_t pv = (uintptr_t)uv;
	uc_integer_t *integer;
	double d;

	errno = 0;

	if ((pv & 3) == UC_INTEGER) {
		if (((pv >> 2) & 1) == 0)
			return (uint64_t)(pv >> 3);

		errno = ERANGE;

		return 0;
	}

	switch (ucv_type(uv)) {
	case UC_INTEGER:
		integer = ucv_as_integer(uv);

		if (integer->header.ext_flag)
			return integer->i.u64;

		if (integer->i.s64 >= 0)
			return (uint64_t)integer->i.s64;

		errno = ERANGE;

		return 0;

	case UC_DOUBLE:
		d = ucv_double_get(uv);

		if (d < 0.0) {
			errno = ERANGE;

			return 0;
		}

		if (d >= ldexp(1.0, 64)) {
			errno = ERANGE;

			return UINT64_MAX;
		}

		return (uint64_t)d;

	default:
		errno = EINVAL;

		return 0;
	}
}

int64_t
ucv_int64_get(uc_value_t *uv)
{
	uintptr_t pv = (uintptr_t)uv;
	uc_integer_t *integer;
	double d;

	errno = 0;

	if ((pv & 3) == UC_INTEGER) {
		if (((pv >> 2) & 1) == 0)
			return (int64_t)(pv >> 3);

		return -(int64_t)(pv >> 3);
	}

	switch (ucv_type(uv)) {
	case UC_INTEGER:
		integer = ucv_as_integer(uv);

		if (integer->header.ext_flag && integer->i.u64 <= (uint64_t)INT64_MAX)
			return (int64_t)integer->i.u64;

		if (!integer->header.ext_flag)
			return integer->i.s64;

		errno = ERANGE;

		return INT64_MAX;

	case UC_DOUBLE:
		d = ucv_double_get(uv);

		if (d < ldexp(-1.0, 63)) {
			errno = ERANGE;

			return INT64_MIN;
		}

		if (d >= ldexp(1.0, 63)) {
			errno = ERANGE;

			return INT64_MAX;
		}

		return (int64_t)d;

	default:
		errno = EINVAL;

		return 0;
	}
}


uc_value_t *
ucv_double_new(double d)
{
	uc_double_t *dbl;

	dbl = xalloc(sizeof(*dbl));
	dbl->header.type = UC_DOUBLE;
	dbl->header.refcount = 1;
	dbl->dbl = d;

	return &dbl->header;
}

double
ucv_double_get(uc_value_t *uv)
{
	uint64_t max_int = (2ULL << (DBL_MANT_DIG - 1));
	uc_double_t *dbl;
	uint64_t u;
	int64_t n;

	errno = 0;

	switch (ucv_type(uv)) {
	case UC_DOUBLE:
		dbl = ucv_as_double(uv);

		return dbl->dbl;

	case UC_INTEGER:
		n = ucv_int64_get(uv);

		if (errno == ERANGE) {
			u = ucv_uint64_get(uv);

			/* signal precision loss for integral values >2^53 */
			if (u > max_int)
				errno = ERANGE;

			return (double)u;
		}

		/* signal precision loss for integral values <-2^53 or >2^53 */
		if (n < -(int64_t)max_int || n > (int64_t)max_int)
			errno = ERANGE;

		return (double)n;

	default:
		errno = EINVAL;

		return NAN;
	}
}


uc_value_t *
ucv_array_new(uc_vm_t *vm)
{
	return ucv_array_new_length(vm, 0);
}

uc_value_t *
ucv_array_new_length(uc_vm_t *vm, size_t length)
{
	uc_array_t *array;

	array = xalloc(sizeof(*array));
	array->header.type = UC_ARRAY;
	array->header.refcount = 1;

	/* preallocate memory */
	if (length)
		uc_vector_extend_init(array, UC_ARRAY_INIT_SIZE, length);

	if (vm) {
		ucv_ref(&vm->values, &array->ref);
		vm->alloc_refs++;
	}

	return &array->header;
}

uc_value_t *
ucv_array_pop(uc_value_t *uv)
{
	uc_array_t *array = ucv_as_array(uv);
	uc_value_t *item;

	if (ucv_type(uv) != UC_ARRAY || ucv_is_constant(uv) || array->count == 0)
		return NULL;

	item = ucv_get(array->entries[array->count - 1]);

	ucv_array_delete(uv, array->count - 1, 1);

	return item;
}

uc_value_t *
ucv_array_push(uc_value_t *uv, uc_value_t *item)
{
	uc_array_t *array = ucv_as_array(uv);

	if (ucv_type(uv) != UC_ARRAY || uv->ext_flag)
		return NULL;

	ucv_array_set(uv, array->count, item);

	return item;
}

uc_value_t *
ucv_array_shift(uc_value_t *uv)
{
	uc_array_t *array = ucv_as_array(uv);
	uc_value_t *item;

	if (ucv_type(uv) != UC_ARRAY || ucv_is_constant(uv) || array->count == 0)
		return NULL;

	item = ucv_get(array->entries[0]);

	ucv_array_delete(uv, 0, 1);

	return item;
}

uc_value_t *
ucv_array_unshift(uc_value_t *uv, uc_value_t *item)
{
	uc_array_t *array = ucv_as_array(uv);
	size_t i;

	if (ucv_type(uv) != UC_ARRAY || ucv_is_constant(uv))
		return NULL;

	uc_vector_extend_init(array, UC_ARRAY_INIT_SIZE, 1);

	for (i = ++array->count; i > 1; i--)
		array->entries[i - 1] = array->entries[i - 2];

	array->entries[0] = item;

	return item;
}

typedef struct {
	int (*cmp)(uc_value_t *, uc_value_t *, void *);
	void *ud;
} array_sort_ctx_t;

static uc_vector_sort_cb(ucv_array_sort_r_cb, uc_value_t *, array_sort_ctx_t *, {
	return ctx->cmp(v1, v2, ctx->ud);
});

void
ucv_array_sort_r(uc_value_t *uv,
                 int (*cmp)(uc_value_t *, uc_value_t *, void *), void *ud)
{
	array_sort_ctx_t ctx = { .cmp = cmp, .ud = ud };
	uc_array_t *array = ucv_as_array(uv);

	if (ucv_type(uv) != UC_ARRAY || ucv_is_constant(uv) || array->count <= 1)
		return;

	/* Comparators must not invalidate the storage used by qsort. */
	ucv_set_constant(uv, true);
	uc_vector_sort(array, ucv_array_sort_r_cb, &ctx);
	ucv_set_constant(uv, false);
}

void
ucv_array_sort(uc_value_t *uv, int (*cmp)(const void *, const void *))
{
	uc_array_t *array = ucv_as_array(uv);

	if (ucv_type(uv) != UC_ARRAY || ucv_is_constant(uv) || array->count <= 1)
		return;

	ucv_set_constant(uv, true);
	qsort(array->entries, array->count, sizeof(array->entries[0]), cmp);
	ucv_set_constant(uv, false);
}

bool
ucv_array_delete(uc_value_t *uv, size_t offset, size_t count)
{
	uc_array_t *array = ucv_as_array(uv);
	size_t i;

	if (ucv_type(uv) != UC_ARRAY || ucv_is_constant(uv) || array->count == 0)
		return false;

	if (offset >= array->count)
		return false;

	if ((offset + count) < offset)
		return false;

	if ((offset + count) > array->count)
		count = array->count - offset;

	for (i = 0; i < count; i++)
		ucv_put(array->entries[offset + i]);

	memmove(&array->entries[offset],
	        &array->entries[offset + count],
	        (array->count - (offset + count)) * sizeof(array->entries[0]));

	uc_vector_reduce_init(array, UC_ARRAY_INIT_SIZE, count);
	array->count -= count;

	return true;
}

bool
ucv_array_set(uc_value_t *uv, size_t index, uc_value_t *item)
{
	uc_array_t *array = ucv_as_array(uv);

	if (ucv_type(uv) != UC_ARRAY || ucv_is_constant(uv))
		return false;

	if (index >= array->count) {
		uc_vector_extend_init(array, UC_ARRAY_INIT_SIZE, index + 1 - array->count);
		array->count = index + 1;
	}
	else {
		ucv_put(array->entries[index]);
	}

	array->entries[index] = item;

	return true;
}

uc_value_t *
ucv_array_get(uc_value_t *uv, size_t index)
{
	uc_array_t *array = ucv_as_array(uv);

	if (ucv_type(uv) != UC_ARRAY)
		return NULL;

	if (index >= array->count)
		return NULL;

	return array->entries[index];
}
size_t
ucv_array_length(uc_value_t *uv)
{
	uc_array_t *array = ucv_as_array(uv);

	if (ucv_type(uv) != UC_ARRAY)
		return 0;

	return array->count;
}


/* Objects keep their entries in insertion order, with the key as a value,
 * so that string keys may contain NUL bytes and are shared with constants
 * and other strings. Small objects are searched entry by entry; above
 * UC_OBJECT_INDEX_MIN entries a hash index of open addressing finds them.
 * A deleted entry stays as a gap until the array grows or the object is
 * sorted, so that a delete moves no entry under a caller that walks the
 * entries by position. */

#define UC_OBJECT_INDEX_MIN 8

#define UC_OBJECT_GAP ((uc_value_t *)(uintptr_t)(UC_BOOLEAN | (2 << 2)))

/* The index of an entry array of this size has 2^31 slots, the most that
 * the 32 bit `mask` describes. */
#define UC_OBJECT_SIZE_MAX ((size_t)1 << 30)

static uint64_t ucv_object_hash_seed[2];

/* The hash is keyed with a random seed as the one of json-c, so that keys
 * chosen to collide cannot be prepared in advance. */
__attribute__((constructor)) static void
ucv_object_hash_init(void)
{
	struct timespec ts = { 0 };
	ssize_t n = -1;
	int fd;

	fd = open("/dev/urandom", O_RDONLY | O_CLOEXEC);

	if (fd >= 0) {
		n = read(fd, ucv_object_hash_seed, sizeof(ucv_object_hash_seed));
		close(fd);
	}

	if (n == (ssize_t)sizeof(ucv_object_hash_seed))
		return;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	ucv_object_hash_seed[0] = (uint64_t)ts.tv_nsec * 0x9e3779b97f4a7c15ULL ^ (uint64_t)getpid();
	ucv_object_hash_seed[1] = (uint64_t)ts.tv_sec ^ (uint64_t)(uintptr_t)&ts;
}

#define UCV_ROTL(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))

/* -Os keeps a function call per round otherwise */
static inline __attribute__((always_inline)) void
ucv_object_hash_round(uint64_t *v)
{
	v[0] += v[1]; v[1] = UCV_ROTL(v[1], 13); v[1] ^= v[0]; v[0] = UCV_ROTL(v[0], 32);
	v[2] += v[3]; v[3] = UCV_ROTL(v[3], 16); v[3] ^= v[2];
	v[0] += v[3]; v[3] = UCV_ROTL(v[3], 21); v[3] ^= v[0];
	v[2] += v[1]; v[1] = UCV_ROTL(v[1], 17); v[1] ^= v[2]; v[2] = UCV_ROTL(v[2], 32);
}

static inline uint64_t
ucv_object_hash_le64(uint64_t v)
{
#if __BYTE_ORDER__ == __ORDER_BIG_ENDIAN__
	return __builtin_bswap64(v);
#else
	return v;
#endif
}

/* SipHash-1-3 */
static uint64_t
ucv_object_hash_bytes(const char *p, size_t len)
{
	uint64_t v[4] = {
		0x736f6d6570736575ULL ^ ucv_object_hash_seed[0],
		0x646f72616e646f6dULL ^ ucv_object_hash_seed[1],
		0x6c7967656e657261ULL ^ ucv_object_hash_seed[0],
		0x7465646279746573ULL ^ ucv_object_hash_seed[1]
	};
	uint64_t m, b = 0;
	size_t i;

	for (i = 0; i + 8 <= len; i += 8) {
		memcpy(&m, p + i, 8);
		m = ucv_object_hash_le64(m);
		v[3] ^= m;
		ucv_object_hash_round(v);
		v[0] ^= m;
	}

	memcpy(&b, p + i, len & 7);
	b = ucv_object_hash_le64(b) | ((uint64_t)len << 56);

	v[3] ^= b;
	ucv_object_hash_round(v);
	v[0] ^= b;
	v[2] ^= 0xff;
	ucv_object_hash_round(v);
	ucv_object_hash_round(v);
	ucv_object_hash_round(v);

	return v[0] ^ v[1] ^ v[2] ^ v[3];
}

static uint64_t
ucv_object_hash_key(uc_value_t *key)
{
	uint8_t type = ucv_type(key);
	char buf[1 + sizeof(uint64_t)];
	uint64_t n;
	double d;

	switch (type) {
	case UC_STRING:
		return ucv_object_hash_bytes(_ucv_string_get(&key), ucv_string_length(key));

	case UC_INTEGER:
		n = ucv_int64_get(key);

		if (errno == ERANGE) {
			n = ucv_uint64_get(key);
			type |= 0x80;
		}

		break;

	case UC_DOUBLE:
		d = ucv_double_get(key);
		n = 0;

		if (isnan(d))
			type |= 0x80;
		else if (d != 0)
			memcpy(&n, &d, sizeof(n));

		break;

	default:
		n = (uintptr_t)key;
		break;
	}

	buf[0] = type;
	memcpy(buf + 1, &n, sizeof(n));

	return ucv_object_hash_bytes(buf, sizeof(buf));
}

static bool
ucv_object_key_equal(uc_value_t *k1, uc_value_t *k2)
{
	double d1, d2;

	if (k1 == k2)
		return true;

	if (ucv_type(k1) != ucv_type(k2))
		return false;

	switch (ucv_type(k1)) {
	case UC_INTEGER:
		return ucv_is_equal(k1, k2);

	case UC_DOUBLE:
		d1 = ucv_double_get(k1);
		d2 = ucv_double_get(k2);

		return d1 == d2 || (isnan(d1) && isnan(d2));

	default:
		return false;
	}
}

static inline __attribute__((always_inline)) bool
ucv_object_key_is_string(uc_value_t *key)
{
	uintptr_t tag = (uintptr_t)key & 3;

	return tag == UC_STRING || (tag == 0 && key && key->type == UC_STRING);
}

/* Whether entry `e` has the key `s` of `len` bytes; `kv` is the string value
 * of the key if the caller has one, which matches by pointer. */
static inline __attribute__((always_inline)) bool
ucv_object_key_match(uc_object_entry_t *e, const char *s, size_t len, uc_value_t *kv)
{
	if (kv && e->key == kv)
		return true;

	if (((uintptr_t)kv & 3) && ((uintptr_t)e->key & 3))
		return false;

	if (!ucv_object_key_is_string(e->key) || ucv_string_length(e->key) != len)
		return false;

	return !memcmp(_ucv_string_get(&e->key), s, len);
}

static uc_object_entry_t *
ucv_object_find(uc_object_t *object, const char *s, size_t len, uc_value_t *kv)
{
	uint32_t i, n;

	if (!object->index) {
		for (n = 0; n < object->used; n++)
			if (ucv_object_key_match(&object->entries[n], s, len, kv))
				return &object->entries[n];

		return NULL;
	}

	for (i = ucv_object_hash_bytes(s, len) & object->mask;
	     (n = object->index[i]) != 0;
	     i = (i + 1) & object->mask)
		if (ucv_object_key_match(&object->entries[n - 1], s, len, kv))
			return &object->entries[n - 1];

	return NULL;
}

static uc_object_entry_t *
ucv_object_find_key(uc_object_t *object, uc_value_t *key)
{
	uint32_t i, n;

	if (ucv_object_key_is_string(key))
		return ucv_object_find(object, _ucv_string_get(&key), ucv_string_length(key), key);

	if (!object->index) {
		for (n = 0; n < object->used; n++)
			if (ucv_object_key_equal(object->entries[n].key, key))
				return &object->entries[n];

		return NULL;
	}

	for (i = ucv_object_hash_key(key) & object->mask;
	     (n = object->index[i]) != 0;
	     i = (i + 1) & object->mask)
		if (ucv_object_key_equal(object->entries[n - 1].key, key))
			return &object->entries[n - 1];

	return NULL;
}

static void
ucv_object_index_add(uc_object_t *object, uint32_t n)
{
	uint32_t i = ucv_object_hash_key(object->entries[n].key) & object->mask;

	while (object->index[i])
		i = (i + 1) & object->mask;

	object->index[i] = n + 1;
}

/* The index fits the capacity of the entry array at a load of three
 * quarters, so that a new key needs no new index while the array has room. */
static void
ucv_object_index_build(uc_object_t *object)
{
	uint32_t slots = 16;

	while ((uint64_t)slots * 3 < (uint64_t)object->size * 4)
		slots *= 2;

	free(object->index);
	object->index = xcalloc(slots, sizeof(*object->index));
	object->mask = slots - 1;

	for (uint32_t n = 0; n < object->used; n++)
		if (object->entries[n].key != UC_OBJECT_GAP)
			ucv_object_index_add(object, n);
}

/* Each gap on the way gets the result as its position to continue at, so
 * that the next walk passes a run of gaps in one step. A position is an
 * integer without an allocation, so the replaced value needs no release. */
static size_t
ucv_object_gap_skip(uc_object_t *object, size_t pos)
{
	uc_object_entry_t *entries = object->entries;
	size_t end = pos, next;

	while (end < object->used && entries[end].key == UC_OBJECT_GAP)
		end = ucv_uint64_get(entries[end].value);

	while (pos < end) {
		next = ucv_uint64_get(entries[pos].value);
		entries[pos].value = ucv_uint64_new(end);
		pos = next;
	}

	return end;
}

static inline __attribute__((always_inline)) void
ucv_object_iterator_seek(uc_object_iterator_t *iter, size_t pos)
{
	uc_object_t *object = iter->object;

	if (pos < object->used && object->entries[pos].key == UC_OBJECT_GAP)
		pos = ucv_object_gap_skip(object, pos);

	iter->pos = pos;
	iter->end = (pos >= object->used);
}

static void
ucv_object_iterators_skip(uc_object_t *object, size_t pos)
{
	uc_object_iterator_t *iter;

	for (iter = object->iterators; iter; iter = iter->next)
		if (!iter->end && iter->pos == pos)
			ucv_object_iterator_seek(iter, pos + 1);
}

/* Moves the iterations of the object to the positions that their entries
 * have in `sorted`, which holds the entries of the object in a new order */
static void
ucv_object_iterators_reorder(uc_object_t *object, uc_object_entry_t *sorted)
{
	uc_object_iterator_t *iter;
	uc_value_t *key;
	size_t pos;

	for (iter = object->iterators; iter; iter = iter->next) {
		if (iter->end)
			continue;

		key = object->entries[iter->pos].key;

		for (pos = 0; sorted[pos].key != key; pos++)
			assert(pos + 1 < object->used);

		iter->pos = pos;
	}
}

static void
ucv_object_compact(uc_object_t *object)
{
	uc_object_iterator_t *iter;
	uint32_t from, to = 0;
	size_t live;

	for (iter = object->iterators; iter; iter = iter->next) {
		if (iter->end)
			continue;

		for (live = 0, from = 0; from < iter->pos; from++)
			live += (object->entries[from].key != UC_OBJECT_GAP);

		iter->pos = live;
	}

	for (from = 0; from < object->used; from++)
		if (object->entries[from].key != UC_OBJECT_GAP)
			object->entries[to++] = object->entries[from];

	object->used = to;
}

/* A size above the limit gives a request that no allocation can meet, so
 * that the program ends as it does when memory runs out. */
static size_t
ucv_object_entries_size(size_t size)
{
	if (size > UC_OBJECT_SIZE_MAX || size > SIZE_MAX / sizeof(uc_object_entry_t))
		return SIZE_MAX;

	return size * sizeof(uc_object_entry_t);
}

/* A compaction that frees less than a quarter of the array comes due again
 * too soon: the array doubles then. */
static void
ucv_object_grow(uc_object_t *object)
{
	size_t size;

	if (object->used < object->size)
		return;

	if (object->used && (uint64_t)(object->used - object->count) * 4 >= object->used) {
		ucv_object_compact(object);
	}
	else {
		size = object->size ? (size_t)object->size * 2 : 4;
		object->entries = xrealloc(object->entries, ucv_object_entries_size(size));
		object->size = size;
	}

	if (object->index)
		ucv_object_index_build(object);
}

static void
ucv_object_append(uc_object_t *object, uc_value_t *key, uc_value_t *val)
{
	uc_object_entry_t *e;

	ucv_object_grow(object);

	e = &object->entries[object->used];
	e->key = key;
	e->value = val;

	if (object->index)
		ucv_object_index_add(object, object->used);

	object->used++;
	object->count++;

	if (!object->index && object->count > UC_OBJECT_INDEX_MIN)
		ucv_object_index_build(object);
}

static void
ucv_object_entry_update(uc_object_entry_t *e, uc_value_t *val)
{
	uc_value_t *old = e->value;

	e->value = val;
	ucv_put(old);
}

/* Consumes `val` only on success */
static bool
ucv_object_store(uc_value_t *uv, const char *s, size_t len, uc_value_t *kv, uc_value_t *val)
{
	uc_object_t *object = ucv_as_object(uv);
	uc_object_entry_t *e;

	if (ucv_type(uv) != UC_OBJECT || uv->ext_flag)
		return false;

	e = ucv_object_find(object, s, len, kv);

	if (e)
		ucv_object_entry_update(e, val);
	else
		ucv_object_append(object, kv ? ucv_get(kv) : ucv_string_new_length(s, len), val);

	return true;
}

uc_value_t *
ucv_object_new(uc_vm_t *vm)
{
	return ucv_object_new_size(vm, 0);
}

uc_value_t *
ucv_object_new_size(uc_vm_t *vm, size_t size)
{
	uc_object_t *object = xalloc(sizeof(*object));

	object->header.type = UC_OBJECT;
	object->header.refcount = 1;

	if (size) {
		object->entries = xalloc(ucv_object_entries_size(size));
		object->size = size;
	}

	if (vm) {
		ucv_ref(&vm->values, &object->ref);
		vm->alloc_refs++;
	}

	return &object->header;
}

bool
ucv_object_set(uc_value_t *uv, uc_value_t *key, uc_value_t *val)
{
	uc_object_t *object = ucv_as_object(uv);
	uc_object_entry_t *e;

	if (ucv_type(uv) != UC_OBJECT || uv->ext_flag)
		return false;

	e = ucv_object_find_key(object, key);

	if (e) {
		ucv_object_entry_update(e, val);
		ucv_put(key);

		return true;
	}

	ucv_object_append(object, key, val);

	return true;
}

bool
ucv_object_add(uc_value_t *uv, const char *key, uc_value_t *val)
{
	return ucv_object_store(uv, key, strlen(key), NULL, val);
}

typedef struct {
	int (*cmp)(const void *, const void *);
	int (*cmpr)(const char *, uc_value_t *, const char *, uc_value_t *, void *);
	int (*cmpv)(uc_value_t *, uc_value_t *, uc_value_t *, uc_value_t *, void *);
	void *ud;
} object_sort_ctx_t;

static uc_vector_sort_cb(ucv_object_sort_cb, uc_object_entry_t, object_sort_ctx_t *, {
	uc_object_entry_t *e1 = (uc_object_entry_t *)k1, *e2 = (uc_object_entry_t *)k2;
	bool s1 = ucv_object_key_is_string(v1.key), s2 = ucv_object_key_is_string(v2.key);

	if (ctx->cmpv)
		return ctx->cmpv(v1.key, v1.value, v2.key, v2.value, ctx->ud);

	if (ctx->cmpr && (!s1 || !s2))
		return s2 - s1;

	if (ctx->cmpr)
		return ctx->cmpr(_ucv_string_get(&e1->key), e1->value,
		                 _ucv_string_get(&e2->key), e2->value, ctx->ud);

	return ctx->cmp(e1, e2);
});

static void
ucv_object_sort_common(uc_value_t *uv, object_sort_ctx_t *ctx)
{
	uc_object_t *object = ucv_as_object(uv);
	struct {
		size_t count;
		uc_object_entry_t *entries;
	} entries;
	size_t size;

	if (ucv_type(uv) != UC_OBJECT || ucv_is_constant(uv) || object->count <= 1)
		return;

	if (object->used != object->count) {
		ucv_object_compact(object);

		if (object->index)
			ucv_object_index_build(object);
	}

	size = object->used * sizeof(*object->entries);
	entries.count = object->used;
	entries.entries = memcpy(xalloc(size), object->entries, size);

	/* The sort moves a copy of the entries, so that a comparator that reads
	 * the object finds each key; it must not change the object. */
	ucv_set_constant(uv, true);
	uc_vector_sort(&entries, ucv_object_sort_cb, ctx);
	ucv_set_constant(uv, false);

	ucv_object_iterators_reorder(object, entries.entries);
	memcpy(object->entries, entries.entries, size);
	free(entries.entries);

	if (object->index)
		ucv_object_index_build(object);
}

void
ucv_object_sort_ex(uc_value_t *uv,
                   int (*cmp)(uc_value_t *, uc_value_t *,
                              uc_value_t *, uc_value_t *, void *),
                   void *ud)
{
	object_sort_ctx_t ctx = { .cmpv = cmp, .ud = ud };

	ucv_object_sort_common(uv, &ctx);
}

void
ucv_object_sort_r(uc_value_t *uv,
                  int (*cmp)(const char *, uc_value_t *,
                             const char *, uc_value_t *, void *),
                  void *ud)
{
	object_sort_ctx_t ctx = { .cmpr = cmp, .ud = ud };

	ucv_object_sort_common(uv, &ctx);
}

/* `cmp` receives pointers to two uc_object_entry_t */
void
ucv_object_sort(uc_value_t *uv, int (*cmp)(const void *, const void *))
{
	object_sort_ctx_t ctx = { .cmp = cmp };

	ucv_object_sort_common(uv, &ctx);
}

static bool
ucv_object_entry_remove(uc_object_t *object, uc_object_entry_t *e)
{
	uc_object_entry_t removed;
	size_t pos;

	if (!e)
		return false;

	removed = *e;
	pos = e - object->entries;
	e->key = UC_OBJECT_GAP;
	e->value = ucv_uint64_new(pos + 1);
	object->count--;
	ucv_object_iterators_skip(object, pos);

	ucv_put(removed.key);
	ucv_put(removed.value);

	return true;
}

bool
ucv_object_remove(uc_value_t *uv, const char *key, size_t len)
{
	uc_object_t *object = ucv_as_object(uv);

	if (ucv_type(uv) != UC_OBJECT || uv->ext_flag)
		return false;

	return ucv_object_entry_remove(object, ucv_object_find(object, key, len, NULL));
}

bool
ucv_object_unset(uc_value_t *uv, uc_value_t *key)
{
	uc_object_t *object = ucv_as_object(uv);

	if (ucv_type(uv) != UC_OBJECT || uv->ext_flag)
		return false;

	return ucv_object_entry_remove(object, ucv_object_find_key(object, key));
}

bool
ucv_object_delete(uc_value_t *uv, const char *key)
{
	return ucv_object_remove(uv, key, strlen(key));
}

static uc_value_t *
ucv_object_lookup_key(uc_value_t *uv, const char *s, size_t len, uc_value_t *kv, bool *found)
{
	uc_object_entry_t *e = NULL;

	if (ucv_type(uv) == UC_OBJECT)
		e = ucv_object_find(ucv_as_object(uv), s, len, kv);

	if (found != NULL)
		*found = (e != NULL);

	return e ? e->value : NULL;
}

uc_value_t *
ucv_object_lookup_bytes(uc_value_t *uv, const char *key, size_t len, bool *found)
{
	return ucv_object_lookup_key(uv, key, len, NULL, found);
}

uc_value_t *
ucv_object_lookup(uc_value_t *uv, uc_value_t *key, bool *found)
{
	uc_object_entry_t *e = NULL;

	if (ucv_type(uv) == UC_OBJECT)
		e = ucv_object_find_key(ucv_as_object(uv), key);

	if (found != NULL)
		*found = (e != NULL);

	return e ? e->value : NULL;
}

uc_value_t *
ucv_object_get(uc_value_t *uv, const char *key, bool *found)
{
	return ucv_object_lookup_bytes(uv, key, strlen(key), found);
}

uc_object_iterator_t *
uc_object_iterator_init(uc_object_iterator_t *iter, uc_value_t *uv)
{
	uc_object_t *object = ucv_as_object(uv);

	memset(iter, 0, sizeof(*iter));

	if (ucv_type(uv) != UC_OBJECT)
		return iter;

	iter->object = object;
	iter->next = object->iterators;
	object->iterators = iter;
	ucv_object_iterator_seek(iter, 0);

	return iter;
}

void
uc_object_iterator_finish(uc_object_iterator_t *iter)
{
	uc_object_iterator_t **link;

	if (!iter->object)
		return;

	link = &iter->object->iterators;

	while (*link != iter)
		link = &(*link)->next;

	*link = iter->next;
	iter->object = NULL;
	iter->next = NULL;
}

bool
uc_object_iterator_next(uc_object_iterator_t *iter, uc_value_t **key, uc_value_t **val)
{
	uc_object_entry_t *e;

	if (!iter->object)
		return false;

	if (iter->end) {
		uc_object_iterator_finish(iter);

		return false;
	}

	e = &iter->object->entries[iter->pos];
	*key = e->key;
	*val = e->value;
	ucv_object_iterator_seek(iter, iter->pos + 1);

	return true;
}

bool
uc_object_iterator_next_string(uc_object_iterator_t *iter, uc_value_t **keyval,
                               char **key, uc_value_t **val)
{
	uc_value_t *k, *v;

	do {
		if (!uc_object_iterator_next(iter, &k, &v))
			return false;
	} while (!ucv_object_key_is_string(k));

	*keyval = k;
	*key = _ucv_string_get(keyval);
	*val = v;

	return true;
}

static void
ucv_object_iterator_free(void *ud)
{
	uc_object_iterator_finish(ud);
}

static uc_resource_type_t uc_object_iterator_type = {
	.name = "object iterator",
	.free = ucv_object_iterator_free
};

enum {
	ITERATOR_SLOT_OBJECT,
	ITERATOR_SLOT_KEY,
	ITERATOR_SLOT_VALUE,
	__ITERATOR_SLOT_MAX
};

uc_value_t *
ucv_object_iterator_new(uc_vm_t *vm, uc_value_t *obj)
{
	uc_object_iterator_t *iter;
	uc_value_t *uv;

	if (ucv_type(obj) != UC_OBJECT)
		return NULL;

	uv = ucv_resource_new_ex(vm, &uc_object_iterator_type, (void **)&iter,
	                         __ITERATOR_SLOT_MAX, sizeof(*iter));

	ucv_resource_persistent_set(uv, true);
	ucv_resource_value_set(uv, ITERATOR_SLOT_OBJECT, ucv_get(obj));
	uc_object_iterator_init(iter, obj);

	return uv;
}

bool
ucv_object_iterator_next(uc_value_t *uv, uc_value_t **key, uc_value_t **val)
{
	if (ucv_type(uv) != UC_RESOURCE || ucv_resource_type(uv) != &uc_object_iterator_type)
		return false;

	if (!uc_object_iterator_next(ucv_resource_data(uv, NULL), key, val)) {
		for (size_t i = 0; i < __ITERATOR_SLOT_MAX; i++)
			ucv_resource_value_set(uv, i, NULL);

		return false;
	}

	ucv_resource_value_set(uv, ITERATOR_SLOT_KEY, ucv_get(*key));
	ucv_resource_value_set(uv, ITERATOR_SLOT_VALUE, ucv_get(*val));

	return true;
}

size_t
ucv_object_length(uc_value_t *uv)
{
	uc_object_t *object = ucv_as_object(uv);

	if (ucv_type(uv) != UC_OBJECT)
		return 0;

	return object->count;
}

size_t
ucv_object_string_keys_count(uc_value_t *uv)
{
	size_t n = 0;

	if (ucv_type(uv) != UC_OBJECT)
		return 0;

	ucv_object_foreach_uv(uv, key, val)
		n += ucv_object_key_is_string(key);

	return n;
}


uc_value_t *
ucv_cfunction_new(const char *name, uc_cfn_ptr_t fptr)
{
	uc_cfunction_t *cfn;
	size_t namelen = 0;

	if (name)
		namelen = strlen(name);

	cfn = xalloc(sizeof(*cfn) + namelen + 1);
	cfn->header.type = UC_CFUNCTION;
	cfn->header.refcount = 1;

	if (name)
		strcpy(cfn->name, name);

	cfn->cfn = fptr;

	return &cfn->header;
}


uc_value_t *
ucv_closure_new(uc_vm_t *vm, uc_function_t *function, bool arrow_fn)
{
	uc_closure_t *closure;

	closure = xalloc(sizeof(*closure) + (sizeof(uc_upvalref_t *) * function->nupvals));
	closure->header.type = UC_CLOSURE;
	closure->header.refcount = 1;
	closure->function = function;
	closure->is_arrow = arrow_fn;
	closure->upvals = function->nupvals ? (uc_upvalref_t **)((uintptr_t)closure + ALIGN(sizeof(*closure))) : NULL;

	if (vm) {
		ucv_ref(&vm->values, &closure->ref);
		vm->alloc_refs++;
	}

	uc_program_get(function->program);
	function->program->closure_refs++;

	return &closure->header;
}


uc_resource_type_t *
ucv_resource_type_add(uc_vm_t *vm, const char *name, uc_value_t *proto, void (*freefn)(void *))
{
	uc_resource_type_t *type;

	type = ucv_resource_type_lookup(vm, name);

	if (type) {
		ucv_put(proto);

		return type;
	}

	type = xalloc(sizeof(*type));
	type->name = name;
	type->proto = proto;
	type->free = freefn;

	uc_vector_push(&vm->restypes, type);

	return type;
}

uc_resource_type_t *
ucv_resource_type_lookup(uc_vm_t *vm, const char *name)
{
	size_t i;

	for (i = 0; i < vm->restypes.count; i++)
		if (!strcmp(vm->restypes.entries[i]->name, name))
			return vm->restypes.entries[i];

	return NULL;
}


uc_value_t *
ucv_resource_new(uc_resource_type_t *type, void *data)
{
	uc_resource_t *res;

	res = xalloc(sizeof(*res));
	res->header.type = UC_RESOURCE;
	res->header.refcount = 1;
	res->type = type;
	res->data = data;

	return &res->header;
}

uc_value_t *
ucv_resource_new_ex(uc_vm_t *vm, uc_resource_type_t *type, void **data, size_t uvcount, size_t datasize)
{
	uc_resource_ext_t *res;
	size_t size;

	assert(uvcount < (1 << 8));
	assert(datasize < (8 << 20));

	size = sizeof(*res);
	size += datasize = (datasize + 7) & ~7;
	size += uvcount * sizeof(uc_value_t *);

	res = xalloc(size);
	res->header.type = UC_RESOURCE;
	res->header.refcount = 1;
	res->header.ext_flag = 1;
	res->type = type;
	res->uvcount = uvcount;
	res->datasize = datasize / 8;
	res->hasproto = 0;
	if (data)
		*data = res + 1;

	if (vm && uvcount) {
		ucv_ref_tail(&vm->values, &res->ref);
		vm->alloc_refs++;
	}

	return &res->header;
}

uc_value_t *
ucv_resource_new_with_proto(uc_vm_t *vm, uc_resource_type_t *type, void **data, size_t uvcount, size_t datasize, uc_value_t *proto)
{
	uc_resource_ext_t *res;
	size_t size;
	uc_value_t **values;

	assert(uvcount < (1 << 8));
	assert(datasize < (8 << 20));

	/* If no proto provided, fall back to type->proto (no instance proto slot) */
	if (!proto)
		return ucv_resource_new_ex(vm, type, data, uvcount, datasize);

	size = sizeof(*res);
	size += datasize = (datasize + 7) & ~7;
	size += (uvcount + 1) * sizeof(uc_value_t *);

	res = xalloc(size);
	res->header.type = UC_RESOURCE;
	res->header.refcount = 1;
	res->header.ext_flag = 1;
	res->type = type;
	res->uvcount = uvcount;
	res->datasize = datasize / 8;
	res->hasproto = 1;

	if (data)
		*data = res + 1;

	if (vm && uvcount) {
		ucv_ref_tail(&vm->values, &res->ref);
		vm->alloc_refs++;
	}

	/* Chain the given proto to type->proto so prototype lookup works correctly */
	if (type)
		ucv_prototype_set(proto, ucv_get(type->proto));

	values = (uc_value_t **)((char *)(res + 1) + datasize);
	values[0] = proto;

	return &res->header;
}

static bool
ucv_resource_check(uc_value_t *uv, const char *name)
{
	uc_resource_type_t *restype;

	if (ucv_type(uv) != UC_RESOURCE)
		return false;

	if (!name)
		return true;

	restype = ucv_resource_type(uv);

	return restype && !strcmp(restype->name, name);
}

void *
ucv_resource_data(uc_value_t *uv, const char *name)
{
	if (!ucv_resource_check(uv, name))
		return NULL;

	if (uv->ext_flag) {
		uc_resource_ext_t *res = (uc_resource_ext_t *)uv;
		void *data = res + 1;

		return data;
	}
	else {
		uc_resource_t *res = ucv_as_resource(uv);

		return res->data;
	}
}

void **
ucv_resource_dataptr(uc_value_t *uv, const char *name)
{
	uc_resource_t *res = ucv_as_resource(uv);

	if (!ucv_resource_check(uv, name) || res->header.ext_flag)
		return NULL;

	return &res->data;
}

uc_value_t *
ucv_resource_value_get(uc_value_t *uv, size_t idx)
{
	uc_resource_ext_t *res = (uc_resource_ext_t *)uv;
	uc_value_t **uvdata = ucv_resource_values(res);

	if (!uvdata)
		return NULL;

	if (idx == UCV_RESOURCE_PROTO_IDX) {
		if (!res->hasproto)
			return NULL;

		return uvdata[0];
	}

	if (idx >= res->uvcount)
		return NULL;

	return uvdata[idx + res->hasproto];
}

bool
ucv_resource_value_set(uc_value_t *uv, size_t idx, uc_value_t *val)
{
	uc_resource_ext_t *res = (uc_resource_ext_t *)uv;
	uc_value_t **uvdata = ucv_resource_values(res);

	if (!uvdata)
		return false;

	if (idx == UCV_RESOURCE_PROTO_IDX) {
		if (!res->hasproto)
			return false;

		ucv_put(uvdata[0]);
		uvdata[0] = val;

		return true;
	}

	if (idx >= res->uvcount)
		return false;

	ucv_put(uvdata[idx + res->hasproto]);
	uvdata[idx + res->hasproto] = val;

	return true;
}

/* Bracket expression scanning, shared with the regexp literal scanning of
 * lexer.c: the lexer has to tell a slash delimitting a literal from one
 * embedded in a list, and the pattern preprocessing has to know where a list
 * ends before taking it apart, so both drive this state machine one byte at a
 * time and cannot disagree about where a list ends.
 *
 * A right bracket closes the expression unless it is the first member, and
 * only the byte behind the opening bracket negates. A `[` may open a character
 * class, collating or equivalence element, which extends to its closing
 * delimiter and never closes the expression itself. A backslash escapes the
 * byte behind it here, which the engines do not do - to them it is an ordinary
 * member - so the preprocessor hands regcomp() a normalized expression. */
__hidden bool
uc_re_class_step(uc_re_class_t *cls, int ch)
{
	/* a character class, collating or equivalence element extends to its
	 * closing delimiter followed by a right bracket and never closes the
	 * bracket expression itself */
	if (cls->elem) {
		if (cls->elemend && ch == ']') {
			cls->elem = 0;
			cls->elemend = false;
		}
		else {
			cls->elemend = (ch == cls->elem);
		}

		return false;
	}

	/* an escaped byte is always a member, whatever it is, and having seen a
	 * member a following right bracket closes the expression again */
	if (cls->esc) {
		cls->esc = false;
		cls->first = false;

		return false;
	}

	if (ch == '\\') {
		cls->esc = true;

		return false;
	}

	/* a `[` opens an element only when followed by `:', `.' or `=', otherwise
	 * it is an ordinary member and the current byte still has to be read */
	if (cls->pending) {
		cls->pending = false;

		if (ch == ':' || ch == '.' || ch == '=') {
			cls->elem = ch;

			return false;
		}
	}

	/* Only the byte right behind the opening bracket negates, and a right
	 * bracket in that position - and in the one following a negation - is an
	 * ordinary member. A second caret is an ordinary member too, which is
	 * what makes `[^^]` the list of everything but a caret. */
	if (cls->first) {
		if (!cls->neg && ch == '^') {
			cls->neg = true;

			return false;
		}

		cls->first = false;

		if (ch == ']')
			return false;
	}

	if (ch == ']')
		return true;

	cls->pending = (ch == '[');

	return false;
}


uc_declare_vector(uc_re_bytes_t, char);

#define uc_re_push(v, c) \
	do { \
		if ((v)) \
			uc_vector_push((v), (c)); \
	} while (0)

static void
uc_re_bytes_append(uc_re_bytes_t *v, const char *s, size_t n)
{
	if (!v || !n)
		return;

	memcpy(uc_vector_extend(v, n), s, n);

	v->count += n;
}

static void
uc_re_bytes_append_utf8(uc_re_bytes_t *v, uint32_t cp)
{
	if (cp < 0x80) {
		uc_re_push(v, (char)cp);
	}
	else if (cp < 0x800) {
		uc_re_push(v, (char)(0xc0 | (cp >> 6)));
		uc_re_push(v, (char)(0x80 | (cp & 0x3f)));
	}
	else if (cp < 0x10000) {
		uc_re_push(v, (char)(0xe0 | (cp >> 12)));
		uc_re_push(v, (char)(0x80 | ((cp >> 6) & 0x3f)));
		uc_re_push(v, (char)(0x80 | (cp & 0x3f)));
	}
	else {
		uc_re_push(v, (char)(0xf0 | (cp >> 18)));
		uc_re_push(v, (char)(0x80 | ((cp >> 12) & 0x3f)));
		uc_re_push(v, (char)(0x80 | ((cp >> 6) & 0x3f)));
		uc_re_push(v, (char)(0x80 | (cp & 0x3f)));
	}
}

static bool
uc_re_bytes_is(const uc_re_bytes_t *v, const char *s)
{
	return v->count == strlen(s) && memcmp(v->entries, s, v->count) == 0;
}

static int
uc_re_hex(int ch)
{
	return (ch >= '0' && ch <= '9') ? ch - '0' : ((ch | 32) - 'a' + 10);
}


/* What an escape sequence denotes: bytes which are already what the engine
 * should see, bytes denoting a character, or a bracket expression which has to
 * go through the normalization of its own. */
enum uc_re_esc {
	UC_RE_ESC_RAW,
	UC_RE_ESC_LITERAL,
	UC_RE_ESC_CLASS,
};

/* The escapes which denote an atom of the pattern rather than a character, and
 * which therefore keep their backslash outside a bracket expression: the
 * anchoring, grouping and repetition operators of ERE, the word boundary
 * anchors, and the backslash. */
#define UC_RE_ESCAPED_LITERAL "^bB<>.[$()|*+?{\\"

/* The escapes which stand for a set of characters, and which expand to a
 * bracket expression outside one. */
#define UC_RE_CLASS_MACROS "dDwWsS"

/* The bytes an engine reads as an operator rather than as a character, and
 * which therefore have to be quoted when an escape sequence denotes one. A
 * dash is not among them, since outside a bracket expression it is ordinary. */
#define UC_RE_METACHARS "\\.[]{}()*+?|^$"

/* Resolves the escape sequence starting at `*pp`, appending the bytes it
 * denotes to `lit`, reporting what they denote in `kind` and advancing `*pp`
 * past the sequence.
 *
 * An escape sequence denotes a character, never an atom of the pattern: the
 * bytes it decodes to have to reach the engine quoted, so that `\u002e` is a
 * full stop and not the dot operator. The escapes which do denote an atom keep
 * their backslash and are reported as raw bytes, and the macros standing for a
 * set of characters are reported as a bracket expression, which then gets the
 * same treatment as one written in the pattern.
 *
 * Within a bracket expression a backslash does not quote, since the engines
 * read it as an ordinary member; the atoms therefore denote themselves there,
 * and only the members can come out of an escape. */
static bool
uc_re_escape(const char **pp, uc_re_bytes_t *lit, enum uc_re_esc *kind,
             bool inclass, char **error)
{
	/* the caller consumed the backslash already, p denotes the escaped byte */
	const char *p = *pp;
	uint32_t cp, lo;
	size_t i;

	/* a backslash at the end of the pattern escapes nothing; the check has to
	 * precede the macro lookup below since strchr() matches the terminator */
	if (!*p)
		goto invalid;

	if (*p == 'u') {
		for (i = 1, cp = 0; i <= 4; i++) {
			if (!isxdigit((unsigned char) p[i]))
				goto invalid;

			cp = cp * 16 + uc_re_hex(p[i]);
		}

		p += 5;

		/* a leading surrogate combines with a trailing one following it
		 * immediately, and denotes the replacement character where there is
		 * none; the replacement is written here rather than when the next
		 * sequence arrives, so that it keeps its position */
		if ((cp & 0xfc00) == 0xd800) {
			if (p[0] == '\\' && p[1] == 'u') {
				for (i = 0, lo = 0; i < 4; i++) {
					if (!isxdigit((unsigned char) p[2 + i]))
						break;

					lo = lo * 16 + uc_re_hex(p[2 + i]);
				}

				if (i == 4 && (lo & 0xfc00) == 0xdc00) {
					cp = 0x10000 + ((cp & 0x3ff) << 10) + (lo & 0x3ff);
					p += 6;
				}
			}

			if ((cp & 0xfc00) == 0xd800)
				cp = 0xfffd;
		}
		else if ((cp & 0xfc00) == 0xdc00) {
			/* a trailing surrogate without a leading one */
			cp = 0xfffd;
		}

		if (!cp)
			goto nul;

		uc_re_bytes_append_utf8(lit, cp);

		*kind = UC_RE_ESC_LITERAL;
		*pp = p;

		return true;
	}

	if (*p == 'x') {
		if (!isxdigit((unsigned char) p[1]) || !isxdigit((unsigned char) p[2]))
			goto invalid;

		cp = uc_re_hex(p[1]) * 16 + uc_re_hex(p[2]);

		if (!cp)
			goto nul;

		uc_re_push(lit, (char)cp);

		*kind = UC_RE_ESC_LITERAL;
		*pp = p + 3;

		return true;
	}

	if (*p >= '0' && *p <= '7') {
		for (i = 0, cp = 0; i < 3 && *p >= '0' && *p <= '7'; i++)
			cp = cp * 8 + (uint32_t)(*p++ - '0');

		if (cp > 255)
			goto invalid;

		if (!cp)
			goto nul;

		uc_re_push(lit, (char)cp);

		*kind = UC_RE_ESC_LITERAL;
		*pp = p;

		return true;
	}

	/* the macros which stand for a set of characters expand to a bracket
	 * expression; within a bracket expression they denote the letter, as
	 * they always have */
	if (!inclass && strchr(UC_RE_CLASS_MACROS, *p)) {
		const char *cls;

		switch (*p) {
		case 'd': cls = "[[:digit:]]"; break;
		case 'D': cls = "[^[:digit:]]"; break;
		case 'w': cls = "[[:alnum:]_]"; break;
		case 'W': cls = "[^[:alnum:]_]"; break;
		case 's': cls = "[[:space:]]"; break;
		default: cls = "[^[:space:]]"; break;
		}

		uc_re_bytes_append(lit, cls, strlen(cls));

		*kind = UC_RE_ESC_CLASS;
		*pp = p + 1;

		return true;
	}

	/* outside a bracket expression the atoms of the pattern keep their
	 * backslash, which is what makes `\.` the dot operator and `\\` a
	 * backslash */
	if (!inclass && strchr(UC_RE_ESCAPED_LITERAL, *p)) {
		uc_re_push(lit, '\\');
		uc_re_push(lit, *p);

		*kind = UC_RE_ESC_RAW;
		*pp = p + 1;

		return true;
	}

	switch (*p) {
	case 'a': uc_re_push(lit, '\a'); break;
	case 'b': uc_re_push(lit, '\b'); break;
	case 'e': uc_re_push(lit, '\033'); break;
	case 'f': uc_re_push(lit, '\f'); break;
	case 'n': uc_re_push(lit, '\n'); break;
	case 'r': uc_re_push(lit, '\r'); break;
	case 't': uc_re_push(lit, '\t'); break;
	case 'v': uc_re_push(lit, '\v'); break;

	default:
		/* any other escape denotes the character itself */
		uc_re_push(lit, *p);
		break;
	}

	*kind = UC_RE_ESC_LITERAL;
	*pp = p + 1;

	return true;

nul:
	/* the pattern is a C string, so a NUL character would truncate it rather
	 * than denote itself */
	if (error && !*error)
		*error = strdup("Regular expression must not contain NUL");

	return false;

invalid:
	if (error && !*error)
		*error = strdup("Invalid escape sequence");

	return false;
}


/* A unit of a bracket expression: a member, a range of two members, or a
 * character class, collating or equivalence element. */
enum uc_re_unit_kind {
	UC_RE_UNIT_MEMBER,
	UC_RE_UNIT_RANGE,
	UC_RE_UNIT_ELEMENT,
};

typedef struct {
	uint8_t kind;

	/* the bytes of a member, or the text of an element */
	uc_re_bytes_t text;

	/* the endpoints of a range, which are single bytes */
	char lo, hi;
} uc_re_unit_t;

uc_declare_vector(uc_re_units_t, uc_re_unit_t);

static void
uc_re_units_clear(uc_re_units_t *units)
{
	size_t i;

	for (i = 0; i < units->count; i++)
		uc_vector_clear(&units->entries[i].text);

	uc_vector_clear(units);
}

/* Reads the next unit of the bracket expression which starts at `*pp` into
 * `unit` and advances `*pp` past it. The expression ends at `end`, which
 * points behind its closing right bracket. */
static bool
uc_re_class_unit(const char **pp, const char *end, uc_re_unit_t *unit, char **error)
{
	const char *p = *pp;

	memset(unit, 0, sizeof(*unit));

	/* a character class, collating or equivalence element extends to its
	 * closing delimiter followed by a right bracket, and is not made up of
	 * members the way a bracket expression is */
	if (p[0] == '[' && (p[1] == ':' || p[1] == '.' || p[1] == '=')) {
		const char *e = p + 2;

		while (e < end && *e != p[1])
			e++;

		if (e >= end || *e != p[1] || e[1] != ']')
			goto unmatched;

		unit->kind = UC_RE_UNIT_ELEMENT;
		uc_re_bytes_append(&unit->text, p, (size_t)(e + 2 - p));

		*pp = e + 2;

		return true;
	}

	if (p[0] == '\\') {
		enum uc_re_esc kind;

		p++;

		if (!uc_re_escape(&p, &unit->text, &kind, true, error))
			return false;

		/* within a bracket expression an escape cannot denote an atom of the
		 * pattern, so all it can yield is a member */
		unit->kind = UC_RE_UNIT_MEMBER;
		*pp = p;

		return true;
	}

	unit->kind = UC_RE_UNIT_MEMBER;
	uc_vector_push(&unit->text, *p);
	*pp = p + 1;

	return true;

unmatched:
	if (error && !*error)
		*error = strdup("Unmatched [ or [^");

	return false;
}

/* Parses the bracket expression starting at `*pp` - which points just behind
 * its opening `[` - into `units` and advances `*pp` past its closing bracket.
 *
 * The expression is parsed into members and ranges rather than copied, because
 * an engine reads a bracket expression as raw text: a member which the pattern
 * quotes cannot be quoted to the engine, since the backslash is read as an
 * ordinary member and the right bracket it precedes ends the expression.
 * Telling the members and the ranges apart is what allows the members to be
 * written to a position where they are read as members without turning a range
 * into a list, or a list into a range.
 *
 * Where the expression ends is not decided here but by the state machine which
 * lexer.c drives too, and the units are read from exactly the bytes it claims,
 * so that a pattern scanned out of a script and the same pattern handed to the
 * constructor cannot come to describe different expressions. */
static bool
uc_re_class_parse(const char **pp, uc_re_units_t *units, bool *neg, char **error)
{
	const char *p = *pp, *end;
	uc_re_class_t cls = { .first = true };
	uc_re_unit_t u, v;

	*neg = false;

	for (end = p; *end != 0; end++)
		if (uc_re_class_step(&cls, (unsigned char)*end))
			break;

	/* an expression which is not closed is an error rather than something to
	 * be passed on: an engine closes an expression at a right bracket which
	 * the pattern quotes, which would make the pattern mean something else
	 * than the same pattern written as a literal */
	if (*end == 0)
		goto unmatched;

	end++;

	/* a caret in leading position negates the expression */
	if (*p == '^') {
		*neg = true;
		p++;
	}

	/* the closing right bracket is the byte at end - 1, so any right bracket
	 * before it is a member */
	while (p < end - 1) {
		if (!uc_re_class_unit(&p, end, &u, error))
			return false;

		/* a dash between two single-byte members denotes a range; anywhere
		 * else it is an ordinary member, which is also how the engines read
		 * it */
		if (u.kind == UC_RE_UNIT_MEMBER && u.text.count == 1 &&
		    p[0] == '-' && p + 1 < end - 1) {
			p++;

			if (!uc_re_class_unit(&p, end, &v, error)) {
				uc_vector_clear(&u.text);

				return false;
			}

			if (v.kind == UC_RE_UNIT_MEMBER && v.text.count == 1) {
				/* a range which ends below where it begins denotes nothing; the
				 * engines reject it and so do we, rather than reading the dash
				 * as a member and quietly matching more than was written */
				if ((unsigned char) u.text.entries[0] > (unsigned char) v.text.entries[0]) {
					uc_vector_clear(&u.text);
					uc_vector_clear(&v.text);

					goto badrange;
				}

				u.kind = UC_RE_UNIT_RANGE;
				u.lo = u.text.entries[0];
				u.hi = v.text.entries[0];

				uc_vector_clear(&u.text);
				uc_vector_clear(&v.text);
			}
			else {
				/* the dash denotes itself, and so do the units around it */
				*uc_vector_extend(units, 1) = u;
				units->count++;

				memset(&u, 0, sizeof(u));
				u.kind = UC_RE_UNIT_MEMBER;
				uc_re_push(&u.text, '-');

				*uc_vector_extend(units, 1) = u;
				units->count++;

				*uc_vector_extend(units, 1) = v;
				units->count++;

				continue;
			}
		}

		*uc_vector_extend(units, 1) = u;
		units->count++;
	}

	*pp = end;

	return true;

unmatched:
	if (error && !*error)
		*error = strdup("Unmatched [ or [^");

	return false;

badrange:
	if (error && !*error)
		*error = strdup("Invalid range end");

	return false;
}

/* Appends to `expr` the bracket expression denoting the same characters as the
 * parsed units, in a form the engines read back unchanged, and reports in
 * `has_lf` whether a newline is one of them.
 *
 * A member which the pattern quotes cannot be quoted to the engines, since
 * they read a backslash inside a bracket expression as an ordinary member, so
 * such a member is written to a position where it is read as a member: a right
 * bracket to the front of the expression, where one always is a member, and a
 * dash, a backslash, an opening bracket or a caret to the end of it, where a
 * dash cannot denote a range, an opening bracket cannot open an element and a
 * caret cannot negate. The dash goes last where that does not put a caret in
 * leading position.
 *
 * A range whose start or end is one of those bytes is written as the
 * contiguous residual range between them, since the engines read such a byte
 * as a delimiter at either end: a right bracket or a dash at the start is
 * moved to the front or the tail respectively, and a right bracket, an opening
 * bracket or a caret at the end is moved to the front or the tail respectively.
 * The residual is stripped again until neither end is special, which is what
 * keeps a range which the pattern quotes from becoming a list and a list which
 * the pattern quotes from becoming a range.
 *
 * The only list that cannot be written as an expression is a lone caret, which
 * the caller writes as the escaped character instead. */
static bool
uc_re_class_write(const uc_re_units_t *units, bool neg, uc_re_bytes_t *expr,
                  bool *has_lf)
{
	uc_re_bytes_t body = { 0, NULL };
	bool front_bracket = false, dash = false, caret = false;
	bool bracket = false, backslash = false;
	size_t i;

	*has_lf = false;

	for (i = 0; i < units->count; i++) {
		const uc_re_unit_t *u = &units->entries[i];

		switch (u->kind) {
		case UC_RE_UNIT_MEMBER:
			if (u->text.count == 1) {
				char c = u->text.entries[0];

				if (c == '\n')
					*has_lf = true;

				if (c == ']') {
					front_bracket = true;

					break;
				}

				if (c == '-') {
					dash = true;

					break;
				}

				if (c == '\\') {
					backslash = true;

					break;
				}

				if (c == '[') {
					bracket = true;

					break;
				}

				if (c == '^') {
					caret = true;

					break;
				}
			}

			uc_re_bytes_append(&body, u->text.entries, u->text.count);

			break;

		case UC_RE_UNIT_RANGE: {
			unsigned char lo = (unsigned char)u->lo;
			unsigned char hi = (unsigned char)u->hi;

			if (lo <= '\n' && hi >= '\n')
				*has_lf = true;

			if (lo == hi) {
				/* a range of a single byte is a member */
				char c = (char)lo;

				if (c == ']')
					front_bracket = true;
				else if (c == '-')
					dash = true;
				else if (c == '\\')
					backslash = true;
				else if (c == '[')
					bracket = true;
				else if (c == '^')
					caret = true;
				else
					uc_vector_push(&body, c);

				break;
			}

			/* strip the bytes the engines read as delimiters from the range's
			 * ends and write them as members where they are read as members */
			while (lo <= hi) {
				bool changed = false;

				if (lo == ']') { front_bracket = true; lo = '^'; changed = true; }
				if (hi == ']') { front_bracket = true; hi = '\\'; changed = true; }
				if (lo == '-') { dash = true; lo = '.'; changed = true; }
				if (hi == '-') { dash = true; hi = ','; changed = true; }
				if (lo == '^') { caret = true; lo = '_'; changed = true; }
				if (hi == '^') { caret = true; hi = ']'; changed = true; }
				/* an opening bracket at the end could open an element with the
				 * byte that follows it, so it is moved to the tail */
				if (hi == '[') { bracket = true; hi = 'Z'; changed = true; }

				if (!changed)
					break;
			}

			if (lo <= hi) {
				uc_vector_push(&body, (char)lo);
				uc_vector_push(&body, '-');
				uc_vector_push(&body, (char)hi);
			}

			break;
		}

		default:
			if (uc_re_bytes_is(&u->text, "[:space:]") ||
			    uc_re_bytes_is(&u->text, "[:cntrl:]"))
				*has_lf = true;

			uc_re_bytes_append(&body, u->text.entries, u->text.count);

			break;
		}
	}

	uc_vector_push(expr, '[');

	if (neg)
		uc_vector_push(expr, '^');

	if (front_bracket)
		uc_vector_push(expr, ']');

	uc_re_bytes_append(expr, body.entries, body.count);

	/* a caret at the front of a positive expression would negate it; a dash
	 * can be written before it in the only case where nothing else precedes
	 * it */
	if (!neg && caret && dash && body.count == 0 && !front_bracket &&
	    !backslash && !bracket) {
		uc_vector_push(expr, '-');
		uc_vector_push(expr, '^');
	}
	else {
		if (backslash)
			uc_vector_push(expr, '\\');

		if (bracket)
			uc_vector_push(expr, '[');

		if (caret)
			uc_vector_push(expr, '^');

		if (dash)
			uc_vector_push(expr, '-');
	}

	uc_vector_push(expr, ']');

	uc_vector_clear(&body);

	return true;
}

/* The capture groups of a preprocessed pattern: the number of groups of the
 * pattern as it is handed to regcomp(), and the indices of the groups the
 * preprocessing introduced itself, numbered as in that pattern. */
uc_declare_vector(uc_re_groupidx_t, size_t);

typedef struct {
	size_t ngroups;
	uc_re_groupidx_t injected;
} uc_re_groups_t;


/* The character list standing in for the dot operator when the pattern is
 * compiled with newline-sensitive matching and the dot shall match newlines
 * too. It has to be a positive list, since REG_NEWLINE keeps a negated list
 * from matching a newline.
 *
 * The POSIX character classes cover every character of the current locale, but
 * in a single-byte locale they leave out the high bytes, which the dot
 * operator does match there, so the range of high bytes is added. That range
 * cannot be written in a multi-byte locale, where the engines reject a range
 * of raw bytes, but there the classes alone already cover everything. */
static const char *
uc_re_dotall_class(void)
{
	static const char classes[] = "[[:print:][:cntrl:]]";
	static const char classes_bytes[] = "[[:print:][:cntrl:]\200-\377]";

	return MB_CUR_MAX > 1 ? classes : classes_bytes;
}

/* Copies the bracket expression starting at `*pp` - which points just behind
 * its opening `[` - to `out` in a normalized form and advances `*pp` past it.
 *
 * Under newline-sensitive matching a negated expression does not match a
 * newline, which surprises anyone writing `[^a]`; a newline is restored by an
 * alternative against one, at the cost of a capture group which
 * ucv_regexp_exec() filters out again. */
static bool
uc_re_class_prepare(const char **pp, uc_re_bytes_t *out, bool multiline,
                    uc_re_groups_t *grp, char **error)
{
	uc_re_units_t units = { 0, NULL };
	uc_re_bytes_t expr = { 0, NULL };
	const char *p = *pp;
	bool neg, has_lf;

	if (!uc_re_class_parse(&p, &units, &neg, error))
		goto error;

	/* a list of a single caret cannot be written, since a caret in leading
	 * position negates; the caret alone denotes the same character */
	if (!neg && units.count == 1 &&
	    ((units.entries[0].kind == UC_RE_UNIT_MEMBER &&
	      units.entries[0].text.count == 1 &&
	      units.entries[0].text.entries[0] == '^') ||
	     (units.entries[0].kind == UC_RE_UNIT_RANGE &&
	      units.entries[0].lo == '^' && units.entries[0].hi == '^'))) {
		uc_vector_push(out, '\\');
		uc_vector_push(out, '^');

		uc_re_units_clear(&units);

		*pp = p;

		return true;
	}

	uc_re_class_write(&units, neg, &expr, &has_lf);

	uc_re_units_clear(&units);

	if (multiline && neg && !has_lf) {
		grp->ngroups++;
		uc_vector_push(&grp->injected, grp->ngroups);

		uc_vector_push(out, '(');
		uc_re_bytes_append(out, expr.entries, expr.count);
		uc_re_bytes_append(out, "|\n)", 3);
	}
	else
		uc_re_bytes_append(out, expr.entries, expr.count);

	uc_vector_clear(&expr);

	*pp = p;

	return true;

error:
	uc_re_units_clear(&units);
	uc_vector_clear(&expr);

	return false;
}



/* Preprocesses a pattern before it is handed to regcomp(): resolves the escape
 * sequences, expands the extension macros, normalizes the bracket expressions
 * and rewrites the atoms whose meaning the flags change.
 *
 * The lexer scans a regexp literal only far enough to find the slash which
 * delimits it and the flags following it, and hands the pattern over as
 * written; the regexp() constructor receives the pattern as written too. Both
 * paths come here, which is what keeps a regexp literal and the equivalent
 * constructor call from describing different patterns.
 *
 * The dot operator and the negated character lists are the atoms whose meaning
 * depends on the flags. The engines implement `.` as matching any character
 * unless REG_NEWLINE is given, but REG_NEWLINE also turns `^` and `$` into
 * line anchors and keeps negated lists from matching newlines. Relying on
 * REG_NEWLINE alone therefore lets an anchored pattern such as `/^[a-z]+$/`
 * match a single line of a multi-line subject, which breaks input validation
 * based on such patterns, while giving up on it entirely would leave the
 * multi-line flag unimplementable. The atoms are rewritten instead, so that
 * anchoring and the dot operator stay independent of each other.
 *
 * With `wrap` off the negated lists are normalized but not wrapped, which is
 * what ucv_regexp_new_ex() falls back to should the groups it counted not be
 * the groups regcomp() reports. */
static bool
uc_regexp_prepare(const char *pattern, unsigned int flags, bool wrap,
                  uc_re_bytes_t *out, uc_re_groups_t *grp, char **error)
{
	bool multiline = (flags & UC_REGEXP_MULTILINE) != 0;
	bool dotall = (flags & UC_REGEXP_DOTALL) != 0;
	const char *dotall_class = uc_re_dotall_class();
	uc_re_bytes_t lit = { 0, NULL };
	enum uc_re_esc kind;
	const char *p;

	for (p = pattern; *p != 0;) {
		unsigned char c = (unsigned char)*p++;

		if (c == '\\') {
			if (!uc_re_escape(&p, &lit, &kind, false, error))
				goto error;

			switch (kind) {
			case UC_RE_ESC_CLASS: {
				/* the expansion is a bracket expression like any other, and
				 * goes through the same normalization so that it is rewritten
				 * under newline-sensitive matching too */
				const char *q = lit.entries + 1;

				if (!uc_re_class_prepare(&q, out, multiline && wrap, grp, error))
					goto error;

				break;
			}

			case UC_RE_ESC_RAW:
				uc_re_bytes_append(out, lit.entries, lit.count);

				break;

			default:
				/* an escape sequence denotes a character, so the bytes it
				 * denotes have to be quoted to keep the engine from reading
				 * them as an operator */
				if (lit.count == 1 && strchr(UC_RE_METACHARS, lit.entries[0]))
					uc_vector_push(out, '\\');

				uc_re_bytes_append(out, lit.entries, lit.count);

				break;
			}

			uc_vector_clear(&lit);

			continue;
		}

		if (c == '[') {
			if (!uc_re_class_prepare(&p, out, multiline && wrap, grp, error))
				goto error;

			continue;
		}

		if (c == '(') {
			/* POSIX ERE has no non-capturing groups, every group counts */
			grp->ngroups++;

			uc_re_push(out, (char)c);

			continue;
		}

		if (c == '.') {
			/* without newline-sensitive matching the dot already excludes
			 * nothing, so it has to be told to; with it, the dot already
			 * excludes newlines, so only dotAll has to undo that */
			if (!multiline && !dotall)
				uc_re_bytes_append(out, "[^\n]", 4);
			else if (multiline && dotall)
				uc_re_bytes_append(out, dotall_class, strlen(dotall_class));
			else
				uc_re_push(out, (char)c);

			continue;
		}

		uc_re_push(out, (char)c);
	}

	uc_re_push(out, '\0');

	return true;

error:
	uc_vector_clear(&lit);
	uc_vector_clear(out);

	return false;
}


/* Whether the group with the given index of a preprocessed pattern was
 * introduced by the preprocessing rather than written in the pattern. */
static bool
uc_re_group_injected(const uc_re_groups_t *grp, size_t idx)
{
	size_t i;

	for (i = 0; i < grp->injected.count; i++)
		if (grp->injected.entries[i] == idx)
			return true;

	return false;
}

uc_value_t *
ucv_regexp_new_ex(const char *pattern, unsigned int flags, char **error)
{
	int cflags = REG_EXTENDED, res;
	uc_re_bytes_t expr = { 0, NULL };
	uc_re_groups_t grp = { 0, { 0, NULL } };
	uint32_t *map;
	uc_regexp_t *re;
	size_t j, n, len, maplen;

	if (!uc_regexp_prepare(pattern, flags, true, &expr, &grp, error)) {
		/* the scan may have recorded groups before running into the error */
		uc_vector_clear(&grp.injected);

		return NULL;
	}

	/* the copy of the pattern and, when the preprocessing introduced groups,
	 * the group map share the allocation trailing the struct; the map follows
	 * the pattern at an offset aligned for it, and is sized by the scan, since
	 * regcomp() has not run yet: one entry for each capture group of the
	 * prepared pattern which the script sees, the whole match excluded since it
	 * always maps to itself */
	len = ALIGN(strlen(pattern) + 1);
	maplen = grp.injected.count != 0
		? (grp.ngroups - grp.injected.count) * sizeof(uint32_t)
		: 0;

	re = xalloc(sizeof(*re) + len + maplen);
	re->header.type = UC_REGEXP;
	re->header.refcount = 1;
	re->icase = flags & UC_REGEXP_ICASE;
	re->global = flags & UC_REGEXP_GLOBAL;
	re->newline = flags & UC_REGEXP_DOTALL;
	re->multiline = flags & UC_REGEXP_MULTILINE;
	strcpy(re->source, pattern);

	if (re->icase)
		cflags |= REG_ICASE;

	if (re->multiline)
		cflags |= REG_NEWLINE;

	res = regcomp(&re->regexp, expr.entries, cflags);

	uc_vector_clear(&expr);

	if (res != 0)
		goto failed;

	/* The scan counts the groups of the pattern it wrote, so regcomp() has to
	 * report the same number. Should it ever not, the groups the preprocessing
	 * introduced cannot be mapped; the pattern is then prepared without them,
	 * which costs a negated list the newline it had restored but keeps the
	 * capture groups and the flags the script asked for. */
	if (grp.injected.count != 0 && re->regexp.re_nsub != grp.ngroups) {
		regfree(&re->regexp);
		uc_vector_clear(&grp.injected);

		grp.ngroups = 0;

		if (!uc_regexp_prepare(pattern, flags, false, &expr, &grp, error))
			goto bail;

		res = regcomp(&re->regexp, expr.entries, cflags);
		uc_vector_clear(&expr);

		if (res != 0)
			goto failed;
	}

	/* the group map holds the indices the scan recorded, in the order the
	 * script sees them, indexed from zero by the number of the group */
	if (grp.injected.count != 0) {
		map = (uint32_t *)(void *)(re->source + len);
		n = 0;

		for (j = 1; j <= re->regexp.re_nsub; j++)
			if (!uc_re_group_injected(&grp, j))
				map[n++] = j;

		re->groupmap = map;
		re->nsub = n;
	}
	else
		re->nsub = re->regexp.re_nsub;

	uc_vector_clear(&grp.injected);

	return &re->header;

failed:
	/* regerror() describes the compiled pattern, so it has to run before that
	 * pattern is released */
	if (error) {
		len = regerror(res, &re->regexp, NULL, 0);
		*error = xalloc(len);

		regerror(res, &re->regexp, *error, len);
	}

bail:
	uc_vector_clear(&grp.injected);

	free(re);

	return NULL;
}

uc_value_t *
ucv_regexp_new(const char *pattern, bool icase, bool newline, bool global, char **error)
{
	return ucv_regexp_new_ex(pattern,
	                         (global    ? UC_REGEXP_GLOBAL : 0) |
	                         (icase     ? UC_REGEXP_ICASE  : 0) |
	                         (newline   ? UC_REGEXP_DOTALL : 0),
	                         error);
}

/* The number of match array entries a match against this regexp reports, the
 * whole match included. While preprocessing a pattern ucode may introduce
 * groups of its own, so this can be more than the capture groups visible to
 * the script, which are the nsub field plus one. */
size_t
ucv_regexp_nmatch(uc_value_t *val)
{
	return 1 + ucv_as_regexp(val)->regexp.re_nsub;
}

/* Matches a subject string, storing the extents of the whole match and of up
 * to nmatch - 1 capture groups in an array of nmatch entries. The array has to
 * be large enough for the groups of the compiled pattern, see
 * ucv_regexp_nmatch(); the extents of the groups written in the pattern are
 * left at its front, in the order the script sees them. */
bool
ucv_regexp_exec(uc_value_t *val, const char *subject, size_t nmatch,
                regmatch_t *pmatch, int eflags)
{
	uc_regexp_t *re = ucv_as_regexp(val);
	size_t i;

	/* group 0 is never one of the groups the preprocessing introduced, so a
	 * caller asking for the whole match alone needs no mapping */
	if (!re->groupmap || nmatch < 2)
		return regexec(&re->regexp, subject, nmatch, pmatch, eflags) == 0;

	if (regexec(&re->regexp, subject, nmatch, pmatch, eflags) != 0)
		return false;

	/* move the groups the script wrote to the front of the array, in the order
	 * it sees them; the map is ascending and never maps a group to a lower
	 * index, so an entry is moved only after it has been read for the last
	 * time. The entries behind them are those of the introduced groups */
	for (i = 1; i <= re->nsub && i < nmatch; i++)
		pmatch[i] = pmatch[re->groupmap[i - 1]];

	return true;
}

uc_value_t *
ucv_upvalref_new(size_t slot)
{
	uc_upvalref_t *up;

	up = xalloc(sizeof(*up));
	up->header.type = UC_UPVALUE;
	up->header.refcount = 1;
	up->slot = slot;

	return &up->header;
}


uc_value_t *
ucv_prototype_get(uc_value_t *uv)
{
	uc_resource_type_t *restype;
	uc_object_t *object;
	uc_array_t *array;

	switch (ucv_type(uv)) {
	case UC_ARRAY:
		array = ucv_as_array(uv);

		return array->proto;

	case UC_OBJECT:
		object = ucv_as_object(uv);

		return object->proto;

	case UC_RESOURCE:
		if (ucv_resource_hasproto(uv))
			return ucv_resource_proto_get(uv);

		restype = ucv_resource_type(uv);

		return restype ? restype->proto : NULL;

	default:
		return NULL;
	}
}

bool
ucv_prototype_set(uc_value_t *uv, uc_value_t *proto)
{
	uc_object_t *object;
	uc_array_t *array;

	if (ucv_type(proto) != UC_OBJECT)
		return false;

	switch (ucv_type(uv)) {
	case UC_ARRAY:
		array = ucv_as_array(uv);
		ucv_put(array->proto);
		array->proto = proto;

		return true;

	case UC_OBJECT:
		object = ucv_as_object(uv);
		ucv_put(object->proto);
		object->proto = proto;

		return true;

	case UC_RESOURCE:
		if (!ucv_resource_hasproto(uv))
			return false;

		return ucv_resource_proto_set(uv, proto);

	default:
		return false;
	}
}

uc_value_t *
ucv_metamethod_lookup(uc_value_t *v, const char *name)
{
	uc_value_t *m;

	/* The walk starts at the prototype, not at the instance: an own property
	 * with a dunder name is plain data, not a metamethod. Honoring own keys
	 * would let ordinary property writes (mixin loops, external data, a
	 * function stored under a dunder name) silently change how the value
	 * behaves; metamethods are an explicit, prototype-level mechanism. */
	for (v = ucv_prototype_get(v); v; v = ucv_prototype_get(v)) {
		m = ucv_object_get(v, name, NULL);

		if (ucv_type(m) != UC_NULL)
			return m;
	}

	return NULL;
}

uc_value_t *
ucv_property_get(uc_value_t *uv, const char *key)
{
	uc_value_t *val;
	bool found;

	for (; uv; uv = ucv_prototype_get(uv)) {
		val = ucv_object_get(uv, key, &found);

		if (found)
			return val;
	}

	return NULL;
}


uc_value_t *
ucv_from_json(uc_vm_t *vm, json_object *jso)
{
	//uc_array_t *arr;
	uc_value_t *uv, *item;
	int64_t n;
	size_t i;

	switch (json_object_get_type(jso)) {
	case json_type_null:
		return NULL;

	case json_type_boolean:
		return ucv_boolean_new(json_object_get_boolean(jso));

	case json_type_double:
		return ucv_double_new(json_object_get_double(jso));

	case json_type_int:
		n = json_object_get_int64(jso);

		if (n == INT64_MAX)
			return ucv_uint64_new(json_object_get_uint64(jso));

		return ucv_int64_new(n);

	case json_type_object:
		uv = ucv_object_new(vm);

		json_object_object_foreach(jso, key, val) {
			item = ucv_from_json(vm, val);

			if (!ucv_object_add(uv, key, item))
				ucv_put(item);

#ifdef __clang_analyzer__
			/* Clang static analyzer does not understand that the object retains
			 * our item so pretend to free it here to suppress the false positive
			 * memory leak warning. */
			ucv_put(item);
#endif
		}

		return uv;

	case json_type_array:
		/* XXX
		arr = (uc_array_t *)ucv_array_new_length(vm, json_object_array_length(jso));

		for (i = 0; i < arr->count; i++)
			arr->entries[i] = ucv_from_json(vm, json_object_array_get_idx(jso, i));

		return &arr->header;
		*/
		uv = ucv_array_new(vm);

		for (i = 0; i < json_object_array_length(jso); i++) {
			item = ucv_from_json(vm, json_object_array_get_idx(jso, i));

			if (!ucv_array_push(uv, item))
				ucv_put(item);

#ifdef __clang_analyzer__
			/* Clang static analyzer does not understand that the array retains
			 * our item so pretend to free it here to suppress the false positive
			 * memory leak warning. */
			ucv_put(item);
#endif
		}

		return uv;

	case json_type_string:
		return ucv_string_new_length(json_object_get_string(jso), json_object_get_string_len(jso));
	}

	return NULL;
}

json_object *
ucv_to_json(uc_value_t *uv)
{
	uc_regexp_t *regexp;
	uc_array_t *array;
	json_object *jso;
	size_t i;
	char *s;

	switch (ucv_type(uv)) {
	case UC_BOOLEAN:
		return json_object_new_boolean(ucv_boolean_get(uv));

	case UC_INTEGER:
		if (ucv_is_u64(uv))
			return json_object_new_uint64(ucv_uint64_get(uv));

		return json_object_new_int64(ucv_int64_get(uv));

	case UC_DOUBLE:
		return json_object_new_double(ucv_double_get(uv));

	case UC_STRING:
		return json_object_new_string_len(ucv_string_get(uv), ucv_string_length(uv));

	case UC_ARRAY:
		array = ucv_as_array(uv);
		jso = json_object_new_array_ext(array->count);

		for (i = 0; i < array->count; i++)
			json_object_array_put_idx(jso, i, ucv_to_json(array->entries[i]));

		return jso;

	case UC_OBJECT:
		jso = json_object_new_object();

		if (ucv_object_is_dict(uv)) {
			ucv_object_foreach_uv(uv, key, val) {
				char *ks = ucv_to_string(NULL, key);

				json_object_object_add(jso, ks ? ks : "", ucv_to_json(val));
				free(ks);
			}
		}
		else {
			ucv_object_foreach(uv, key, val)
				json_object_object_add(jso, key, ucv_to_json(val));
		}

		return jso;

	case UC_REGEXP:
		regexp = ucv_as_regexp(uv);
		i = asprintf(&s, "/%s/%s%s%s%s",
			regexp->source,
			regexp->global ? "g" : "",
			regexp->icase ? "i" : "",
			regexp->newline ? "s" : "",
			regexp->multiline ? "m" : "");

		if (i <= 0)
			return NULL;

		jso = json_object_new_string_len(s, i);

		free(s);

		return jso;

	case UC_CLOSURE:
	case UC_CFUNCTION:
	case UC_RESOURCE:
	case UC_UPVALUE:
	case UC_PROGRAM:
	case UC_SOURCE:
	case UC_NULL:
		return NULL;
	}

	return NULL;
}

/*
 * Length of the UTF-8 sequence starting at s, or zero if the bytes there
 * do not form a valid RFC 3629 sequence: no overlong forms, no surrogates,
 * no codepoints above U+10FFFF and the sequence must not be truncated at
 * the end of the len bytes. Only the len bytes at s are accessed.
 */
static size_t
utf8_sequence_length(const char *s, size_t len)
{
	const uint8_t *b = (const uint8_t *)s;
	size_t size, k;
	uint8_t low = 0x80, high = 0xbf;
	uint8_t first = b[0];

	if (first < 0x80)
		return 1;

	if (first >= 0xc2 && first <= 0xdf) {
		size = 2;
	}
	else if (first >= 0xe0 && first <= 0xef) {
		size = 3;

		if (first == 0xe0)
			low = 0xa0;
		else if (first == 0xed)
			high = 0x9f;
	}
	else if (first >= 0xf0 && first <= 0xf4) {
		size = 4;

		if (first == 0xf0)
			low = 0x90;
		else if (first == 0xf4)
			high = 0x8f;
	}
	else {
		return 0;
	}

	if (size > len)
		return 0;

	for (k = 1; k < size; k++) {
		if (b[k] < low || b[k] > high)
			return 0;

		low = 0x80;
		high = 0xbf;
	}

	return size;
}

static void
ucv_to_string_json_encoded(uc_stringbuf_t *pb, const char *s, size_t len, bool regexp)
{
	size_t i, size = 0;

	if (!regexp)
		ucv_stringbuf_append(pb, "\"");

	for (i = 0; s != NULL && i < len; i++) {
		/* index-based rather than advancing `s` alongside `i`, since the
		 * default case may consume more than one byte per iteration and the
		 * two would otherwise drift apart */
		const uint8_t *b = (const uint8_t *)s + i;

		switch (*b) {
		case '"':
			ucv_stringbuf_append(pb, "\\\"");
			break;

		case '\\':
			ucv_stringbuf_append(pb, "\\\\");
			break;

		case '\b':
			ucv_stringbuf_append(pb, "\\b");
			break;

		case '\f':
			ucv_stringbuf_append(pb, "\\f");
			break;

		case '\n':
			ucv_stringbuf_append(pb, "\\n");
			break;

		case '\r':
			ucv_stringbuf_append(pb, "\\r");
			break;

		case '\t':
			ucv_stringbuf_append(pb, "\\t");
			break;

		case '/':
			ucv_stringbuf_append(pb, "/");
			break;

		default:
			if (*b < 0x20) {
				ucv_stringbuf_printf(pb, "\\u%04x", *b);

				break;
			}

			if (*b < 0x80) {
				ucv_stringbuf_addstr(pb, s + i, 1);

				break;
			}

			/* Bytes >= 0x80 are either part of a valid UTF-8 sequence, in
			 * which case the whole sequence is passed through, or invalid
			 * UTF-8, in which case the byte is replaced by the unicode
			 * replacement character so that the encoded JSON remains valid
			 * UTF-8 no matter which bytes the string contains.
			 */
			size = utf8_sequence_length(s + i, len - i);

			if (size > 0) {
				ucv_stringbuf_addstr(pb, s + i, size);

				i += size - 1;
			}
			else
				ucv_stringbuf_addstr(pb, "\\ufffd", 6);

			break;
		}
	}

	if (!regexp)
		ucv_stringbuf_append(pb, "\"");
}

static bool
ucv_call_tostring(uc_vm_t *vm, uc_stringbuf_t *pb, uc_value_t *uv, bool json)
{
	uc_value_t *tostr;
	uc_value_t *str;
	size_t l;
	char *s;

	/* Generalized from the old direct-prototype `tostring` lookup: the full
	 * chain is walked, `__tostring__` wins over the legacy `tostring` alias, a
	 * strict superset of the old behavior */
	tostr = ucv_metamethod_lookup(uv, "__tostring__");
	if (tostr == NULL)
		tostr = ucv_metamethod_lookup(uv, "tostring");

	if (!ucv_is_callable(tostr))
		return false;

	uc_vm_stack_push(vm, ucv_get(uv));
	uc_vm_stack_push(vm, ucv_get(tostr));

	if (uc_vm_call(vm, true, 0) != EXCEPTION_NONE)
		return false;

	str = uc_vm_stack_pop(vm);

	if (ucv_type(str) == UC_STRING) {
		s = ucv_string_get(str);
		l = ucv_string_length(str);

		if (json)
			ucv_to_string_json_encoded(pb, s, l, false);
		else if (s)
			ucv_stringbuf_addstr(pb, s, l);
	}
	else if (json) {
		ucv_stringbuf_append(pb, "\"\"");
	}

	ucv_put(str);

	return true;
}

void
_ucv_stringbuf_append(uc_stringbuf_t *pb, const char *str, size_t len)
{
	printbuf_memappend_fast(pb, str, (int)len);
}

static void
ucv_to_stringbuf_add_padding(uc_stringbuf_t *pb, char pad_char, size_t pad_size)
{
	if (pad_char != '\0' && pad_char != '\1') {
		ucv_stringbuf_append(pb, "\n");
		printbuf_memset(pb, -1, pad_char, pad_size);
	}
	else {
		ucv_stringbuf_append(pb, " ");
	}
}

static void
ucv_to_stringbuf_add_double(uc_stringbuf_t *pb, double val, bool json)
{
	int len = ucv_stringbuf_printf(pb, "%.14g", val);

	if (!json)
		return;

	for (char *p = pb->buf + pb->bpos - len; len > 0; len--, p++)
		if (*p == '.' || *p == 'e')
			return;

	ucv_stringbuf_append(pb, ".0");
}

void
ucv_to_stringbuf_formatted(uc_vm_t *vm, uc_stringbuf_t *pb, uc_value_t *uv, size_t depth, char pad_char, size_t pad_size)
{
	bool json = (pad_char != '\0');
	bool constified = false;
	bool pending = false;
	bool dict;
	uc_resource_type_t *restype;
	uc_cfunction_t *cfunction;
	uc_function_t *function;
	uc_closure_t *closure;
	uc_regexp_t *regexp;
	uc_value_t *argname;
	uc_upvalref_t *ref;
	uc_array_t *array;
	size_t i, l;
	double d;
	char *s;

	if (ucv_is_marked(uv)) {
		ucv_stringbuf_append(pb, "null");

		return;
	}

	/* with a VM, keep the value on the stack while its tostring callback (or
	 * those of its children) may unlink it or run the collector, and make the
	 * container constant so those callbacks cannot modify it during the
	 * traversal; no callbacks are invoked while an exception is pending since
	 * calling them would discard it */
	if (vm != NULL) {
		uc_vm_stack_push(vm, ucv_get(uv));

		pending = (vm->exception.type != EXCEPTION_NONE);

		if (!pending && ucv_call_tostring(vm, pb, uv, json))
			goto out;

		/* do not fall back to formatting the value after its callback
		 * failed, nor while an exit is pending: the program ends */
		if (vm->exception.type == EXCEPTION_EXIT ||
		    (!pending && vm->exception.type != EXCEPTION_NONE))
			goto out;

		constified = ucv_set_constant(uv, true);
	}

	ucv_set_mark(uv);

	switch (ucv_type(uv)) {
	case UC_NULL:
		ucv_stringbuf_append(pb, "null");
		break;

	case UC_BOOLEAN:
		if (ucv_boolean_get(uv))
			ucv_stringbuf_append(pb, "true");
		else
			ucv_stringbuf_append(pb, "false");
		break;

	case UC_INTEGER:
		if (ucv_is_u64(uv))
			ucv_stringbuf_printf(pb, "%" PRIu64, ucv_uint64_get(uv));
		else
			ucv_stringbuf_printf(pb, "%" PRId64, ucv_int64_get(uv));
		break;

	case UC_DOUBLE:
		d = ucv_double_get(uv);

		if (json && isnan(d))
			ucv_stringbuf_append(pb, "\"NaN\"");
		else if (json && d == INFINITY)
			ucv_stringbuf_append(pb, "1e309");
		else if (json && d == -INFINITY)
			ucv_stringbuf_append(pb, "-1e309");
		else if (isnan(d))
			ucv_stringbuf_append(pb, "NaN");
		else if (d == INFINITY)
			ucv_stringbuf_append(pb, "Infinity");
		else if (d == -INFINITY)
			ucv_stringbuf_append(pb, "-Infinity");
		else
			ucv_to_stringbuf_add_double(pb, d, json);

		break;

	case UC_STRING:
		s = ucv_string_get(uv);
		l = ucv_string_length(uv);

		if (s) {
			if (json)
				ucv_to_string_json_encoded(pb, s, l, false);
			else
				ucv_stringbuf_addstr(pb, s, l);
		}

		break;

	case UC_ARRAY:
		array = ucv_as_array(uv);

		ucv_stringbuf_append(pb, "[");

		for (i = 0; i < array->count; i++) {
			if (i)
				ucv_stringbuf_append(pb, ",");

			ucv_to_stringbuf_add_padding(pb, pad_char, (depth + 1) * pad_size);
			ucv_to_stringbuf_formatted(vm, pb, array->entries[i], depth + 1, pad_char ? pad_char : '\1', pad_size);

			if (vm != NULL && !pending && vm->exception.type != EXCEPTION_NONE)
				break;
		}

		ucv_to_stringbuf_add_padding(pb, pad_char, depth * pad_size);
		ucv_stringbuf_append(pb, "]");
		break;

	case UC_OBJECT:
		ucv_stringbuf_append(pb, "{");

		i = 0;
		dict = ucv_object_is_dict(uv);

		ucv_object_foreach_uv(uv, key, val) {
			if (!dict && !ucv_object_key_is_string(key))
				continue;

			if (i++)
				ucv_stringbuf_append(pb, ",");

			ucv_to_stringbuf_add_padding(pb, pad_char, (depth + 1) * pad_size);

			if (dict) {
				if (json) {
					/* JSON mode: stringify the value key to a JSON string,
					 * preserving the full byte length of string keys */
					if (ucv_type(key) == UC_STRING) {
						ucv_to_string_json_encoded(pb, ucv_string_get(key),
						                           ucv_string_length(key), false);
					}
					else {
						s = ucv_to_string(vm, key);
						l = s ? strlen(s) : 0;
						ucv_to_string_json_encoded(pb, s, l, false);
						free(s);
					}
				}
				else {
					/* plain mode: emit the key as a computed property expression */
					ucv_stringbuf_append(pb, "[");
					ucv_to_stringbuf_formatted(vm, pb, key, depth + 1,
					                           pad_char ? pad_char : '\1', pad_size);
					ucv_stringbuf_append(pb, "]");
				}
			}
			else {
				ucv_to_string_json_encoded(pb, _ucv_string_get(&key),
				                           ucv_string_length(key), false);
			}

			ucv_stringbuf_append(pb, ": ");
			ucv_to_stringbuf_formatted(vm, pb, val, depth + 1, pad_char ? pad_char : '\1', pad_size);

			if (vm != NULL && !pending && vm->exception.type != EXCEPTION_NONE)
				break;
		}

		ucv_to_stringbuf_add_padding(pb, pad_char, depth * pad_size);
		ucv_stringbuf_append(pb, "}");
		break;

	case UC_REGEXP:
		regexp = ucv_as_regexp(uv);

		if (json)
			ucv_stringbuf_append(pb, "\"");

		ucv_stringbuf_append(pb, "/");
		ucv_to_string_json_encoded(pb, regexp->source, strlen(regexp->source), true);
		ucv_stringbuf_append(pb, "/");

		if (regexp->global)
			ucv_stringbuf_append(pb, "g");

		if (regexp->icase)
			ucv_stringbuf_append(pb, "i");

		if (regexp->newline)
			ucv_stringbuf_append(pb, "s");

		if (regexp->multiline)
			ucv_stringbuf_append(pb, "m");

		if (json)
			ucv_stringbuf_append(pb, "\"");

		break;

	case UC_CLOSURE:
		closure = ucv_as_closure(uv);
		function = closure->function;

		if (json)
			ucv_stringbuf_append(pb, "\"");

		if (!closure->is_arrow) {
			ucv_stringbuf_append(pb, "function");

			if (function->name[0]) {
				ucv_stringbuf_append(pb, " ");
				ucv_stringbuf_addstr(pb, function->name, strlen(function->name));
			}
		}

		ucv_stringbuf_append(pb, "(");

		for (i = 1; i <= function->nargs; i++) {
			argname = uc_chunk_debug_get_variable(&function->chunk, i - 1, i, false);

			if (i > 1)
				ucv_stringbuf_append(pb, ", ");

			if (i == function->nargs && function->vararg)
				ucv_stringbuf_append(pb, "...");

			if (argname) {
				s = ucv_string_get(argname);
				l = ucv_string_length(argname);

				if (s)
					ucv_stringbuf_addstr(pb, s, l);

				ucv_put(argname);

				continue;
			}

			ucv_stringbuf_printf(pb, "[arg%zu]", i);
		}

		ucv_stringbuf_printf(pb, ")%s { ... }%s",
			closure->is_arrow ? " =>" : "",
			json ? "\"" : "");

		break;

	case UC_CFUNCTION:
		cfunction = ucv_as_cfunction(uv);

		ucv_stringbuf_printf(pb, "%sfunction%s%s(...) { [native code] }%s",
			json ? "\"" : "",
			cfunction->name[0] ? " " : "",
			cfunction->name[0] ? cfunction->name : "",
			json ? "\"" : "");

		break;

	case UC_RESOURCE:
		restype = ucv_resource_type(uv);

		ucv_stringbuf_printf(pb, "%s<%s %p>%s",
			json ? "\"" : "",
			restype ? restype->name : "resource",
			ucv_resource_data(uv, NULL),
			json ? "\"" : "");

		break;

	case UC_UPVALUE:
		ref = ucv_as_upvalue(uv);

		if (ref->closed)
			ucv_to_stringbuf_formatted(vm, pb, ref->value, depth, pad_char, pad_size);
		else if (vm != NULL && ref->slot < vm->stack.count)
			ucv_to_stringbuf_formatted(vm, pb, vm->stack.entries[ref->slot], depth, pad_char, pad_size);
		else
			ucv_stringbuf_printf(pb, "%s<upvalref %p>%s",
				json ? "\"" : "",
				uv,
				json ? "\"" : "");

		break;

	case UC_PROGRAM:
		ucv_stringbuf_printf(pb, "%s<program %p>%s",
			json ? "\"" : "",
			uv,
			json ? "\"" : "");

		break;

	case UC_SOURCE:
		ucv_stringbuf_printf(pb, "%s<source %p>%s",
			json ? "\"" : "",
			uv,
			json ? "\"" : "");
	}

	ucv_clear_mark(uv);

	if (constified)
		ucv_set_constant(uv, false);

out:
	if (vm != NULL)
		ucv_put(uc_vm_stack_pop(vm));
}

static char *
ucv_to_string_any(uc_vm_t *vm, uc_value_t *uv, char pad_char, size_t pad_size)
{
	uc_stringbuf_t *pb = xprintbuf_new();
	char *rv;

	ucv_to_stringbuf_formatted(vm, pb, uv, 0, pad_char, pad_size);

	rv = pb->buf;

	free(pb);

	return rv;
}

char *
ucv_to_string(uc_vm_t *vm, uc_value_t *uv)
{
	return ucv_to_string_any(vm, uv, '\0', 0);
}

char *
ucv_to_jsonstring_formatted(uc_vm_t *vm, uc_value_t *uv, char pad_char, size_t pad_size)
{
	return ucv_to_string_any(vm, uv, pad_char ? pad_char : '\1', pad_size);
}


bool
ucv_is_equal(uc_value_t *uv1, uc_value_t *uv2)
{
	uc_type_t t1 = ucv_type(uv1);
	uc_type_t t2 = ucv_type(uv2);
	const char *s1, *s2;
	uint64_t u1, u2;
	int64_t n1, n2;
	bool b1, b2;

	if (t1 != t2)
		return false;

	if (t1 != UC_DOUBLE && uv1 == uv2)
		return true;

	switch (t1) {
	case UC_NULL:
		return true;

	case UC_BOOLEAN:
		return ucv_boolean_get(uv1) == ucv_boolean_get(uv2);

	case UC_DOUBLE:
		return ucv_double_get(uv1) == ucv_double_get(uv2);

	case UC_INTEGER:
		n1 = ucv_int64_get(uv1);
		b1 = (errno == 0);

		n2 = ucv_int64_get(uv2);
		b2 = (errno == 0);

		if (b1 && b2)
			return (n1 == n2);

		u1 = ucv_uint64_get(uv1);
		b1 = (errno == 0);

		u2 = ucv_uint64_get(uv2);
		b2 = (errno == 0);

		if (b1 && b2)
			return (u1 == u2);

		return false;

	case UC_STRING:
		s1 = ucv_string_get(uv1);
		s2 = ucv_string_get(uv2);
		u1 = ucv_string_length(uv1);
		u2 = ucv_string_length(uv2);

		if (s1 == NULL || s2 == NULL || u1 != u2)
			return false;

		return (memcmp(s1, s2, u1) == 0);

	case UC_ARRAY:
		u1 = ucv_array_length(uv1);
		u2 = ucv_array_length(uv2);

		if (u1 != u2)
			return false;

		for (u1 = 0; u1 < u2; u1++)
			if (!ucv_is_equal(ucv_array_get(uv1, u1), ucv_array_get(uv2, u1)))
				return false;

		return true;

	case UC_OBJECT:
		u1 = ucv_object_length(uv1);
		u2 = ucv_object_length(uv2);

		if (u1 != u2)
			return false;

		ucv_object_foreach_uv(uv1, key, val) {
			if (!ucv_is_equal(val, ucv_object_lookup(uv2, key, NULL)))
				return false;
		}

		ucv_object_foreach_uv(uv2, key, val) {
			ucv_object_lookup(uv1, key, &b1);

			if (!b1)
				return false;
		}

		return true;

	default:
		return false;
	}
}

bool
ucv_is_truish(uc_value_t *val)
{
	double d;

	switch (ucv_type(val)) {
	case UC_INTEGER:
		if (ucv_is_u64(val))
			return (ucv_uint64_get(val) != 0);

		return (ucv_int64_get(val) != 0);

	case UC_DOUBLE:
		d = ucv_double_get(val);

		return (d != 0 && !isnan(d));

	case UC_BOOLEAN:
		return ucv_boolean_get(val);

	case UC_STRING:
		return (ucv_string_length(val) > 0);

	case UC_NULL:
		return false;

	default:
		return true;
	}
}

uc_value_t *
ucv_to_number(uc_value_t *v)
{
	switch (ucv_type(v)) {
	case UC_NULL:
		return ucv_uint64_new(0);

	case UC_BOOLEAN:
		return ucv_uint64_new(ucv_boolean_get(v));

	case UC_INTEGER:
		return ucv_get(v);

	case UC_DOUBLE:
		if (isnan(ucv_double_get(v)))
			return NULL;

		return ucv_get(v);

	case UC_STRING:
		return uc_number_parse(ucv_string_get(v), NULL);

	default:
		return NULL;
	}
}

bool
ucv_compare(int how, uc_value_t *v1, uc_value_t *v2, int *deltap)
{
	uc_type_t t1 = ucv_type(v1);
	uc_type_t t2 = ucv_type(v2);
	uc_value_t *nv1, *nv2;
	uint64_t u1, u2;
	int64_t n1, n2;
	double d1, d2;
	int delta;

	/* at least one operand is null and we compare for equality or inequality ... */
	if ((!v1 || !v2) && (how == I_EQ || how == I_NE)) {
		delta = (v1 != v2);
	}

	/* ... otherwise if both operands are strings, compare bytewise ... */
	else if (t1 == UC_STRING && t2 == UC_STRING) {
		u1 = ucv_string_length(v1);
		u2 = ucv_string_length(v2);

		delta = memcmp(ucv_string_get(v1), ucv_string_get(v2),
			(u1 < u2) ? u1 : u2);

		if (delta == 0 && u1 < u2)
			delta = -1;
		else if (delta == 0 && u1 > u2)
			delta = 1;
	}

	/* handle non-string cases... */
	else {
		/* ... both operands are of the same, non-scalar type... */
		if (t1 == t2 && !ucv_is_scalar(v1)) {
			/* ... compare memory addrs */
			if ((uintptr_t)v1 == (uintptr_t)v2)
				delta = 0;
			else if ((uintptr_t)v1 < (uintptr_t)v2)
				delta = -1;
			else
				delta = 1;
		}

		/* ... operands are of different type or at least one is scalar... */
		else {
			nv1 = ucv_to_number(v1);
			nv2 = ucv_to_number(v2);

			/* ... at least one of them is NaN (not convertible)... */
			if (!nv1 || !nv2) {
				ucv_put(nv1);
				ucv_put(nv2);

				if (deltap)
					*deltap = 2;

				/* ... all comparison results except `!=` involving NaN are false */
				return (how == I_NE);
			}

			/* ... either of them is a double, compare both as double */
			if (ucv_type(nv1) == UC_DOUBLE || ucv_type(nv2) == UC_DOUBLE) {
				d1 = ucv_double_get(nv1);
				d2 = ucv_double_get(nv2);

				if (d1 == d2)
					delta = 0;
				else if (d1 < d2)
					delta = -1;
				else
					delta = 1;
			}

			/* ... both are integers... */
			else {
				n1 = ucv_int64_get(nv1);

				/* ... left operand is large positive... */
				if (errno == ERANGE) {
					ucv_int64_get(nv2);

					/* ... right operand is large positive too... */
					if (errno == ERANGE) {
						/* ... compare both as unsigned */
						u1 = ucv_uint64_get(nv1);
						u2 = ucv_uint64_get(nv2);

						if (u1 == u2)
							delta = 0;
						else if (u1 < u2)
							delta = -1;
						else
							delta = 1;
					}

					/* ... right operand is within int64_t range... */
					else {
						/* ... left > right by definition */
						delta = 1;
					}
				}

				/* ... left operand is within int64_t range... */
				else {
					n2 = ucv_int64_get(nv2);

					/* ... right operand is large positive... */
					if (errno == ERANGE) {
						/* ... left < right by definition */
						delta = -1;
					}

					/* ... right operand is within int64_t range... */
					else {
						/* ... compare both as signed */
						if (n1 == n2)
							delta = 0;
						else if (n1 < n2)
							delta = -1;
						else
							delta = 1;
					}
				}
			}

			ucv_put(nv1);
			ucv_put(nv2);
		}
	}

	if (deltap)
		*deltap = delta;

	switch (how) {
	case I_LT:
		return (delta < 0);

	case I_LE:
		return (delta <= 0);

	case I_GT:
		return (delta > 0);

	case I_GE:
		return (delta >= 0);

	case I_EQ:
		return (delta == 0);

	case I_NE:
		return (delta != 0);

	default:
		return false;
	}
}


/* Returns the bytes of the key value `*val` and their number in `len`; a
 * value that is no string is converted to a string in `copy`, which the
 * caller releases. */
static const char *
ucv_key_bytes(uc_vm_t *vm, uc_value_t **val, size_t *len, char **copy)
{
	*copy = NULL;

	if (ucv_type(*val) == UC_STRING) {
		*len = ucv_string_length(*val);

		return _ucv_string_get(val);
	}

	*copy = ucv_to_string(vm, *val);
	*len = strlen(*copy);

	return *copy;
}

static int64_t
ucv_key_to_index(uc_value_t *val)
{
	const char *k;
	int64_t idx;
	double d;
	char *e;

	/* only consider doubles with integer values as array keys */
	if (ucv_type(val) == UC_DOUBLE) {
		d = ucv_double_get(val);

		if (trunc(d) != d)
			return INT64_MIN;

		return (int64_t)d;
	}
	else if (ucv_type(val) == UC_INTEGER) {
		return ucv_int64_get(val);
	}
	else if (ucv_type(val) == UC_STRING) {
		errno = 0;
		k = ucv_string_get(val);
		idx = strtoll(k, &e, 0);

		if (errno != 0 || e == k || e != k + ucv_string_length(val))
			return INT64_MIN;

		return idx;
	}

	return INT64_MIN;
}

/* Store `val` under the raw key `key`, borrowing key and consuming val on
 * success only. Unlike ucv_object_store(), the key is neither converted to a
 * string nor copied: dicts use the value itself, including a null key. */
static bool
ucv_object_put_key_raw(uc_value_t *uv, uc_value_t *key, uc_value_t *val)
{
	uc_value_t *k = ucv_get(key);

	if (ucv_object_set(uv, k, val))
		return true;

	ucv_put(k);
	ucv_put(val);

	return false;
}

/*
 * Raw key lookup: array index, resource type-proto, object prototype chain.
 * Sets *found and returns the located value (or NULL). Does NOT resolve
 * upvalue references and does NOT dispatch __get__ — those are layered on by
 * the aware ucv_key_get(). Dicts look up the value key itself, while regular
 * objects convert the key to a string as before.
 */
static uc_value_t *
ucv_key_get_raw(uc_vm_t *vm, uc_value_t *scope, uc_value_t *key, bool *found)
{
	uc_value_t *o, *v = NULL, *inst_proto, *kv = NULL;
	const char *k = NULL;
	char *copy = NULL;
	int64_t idx;
	size_t len = 0;
	bool dict;

	*found = false;

	if (ucv_type(scope) == UC_ARRAY) {
		idx = ucv_key_to_index(key);

		if (idx < 0 && idx > INT64_MIN && (uint64_t)llabs(idx) <= ucv_array_length(scope))
			idx += ucv_array_length(scope);

		if (idx >= 0 && (uint64_t)idx < ucv_array_length(scope)) {
			v = ucv_array_get(scope, idx);
			*found = true;
		}
	}

	dict = ucv_object_is_dict(scope);

	/* a dict looks up the value key itself before any string conversion */
	if (!*found && dict)
		v = ucv_object_lookup(scope, key, found);

	/* Check resource type prototype first */
	if (!*found && ucv_type(scope) == UC_RESOURCE) {
		uc_value_t *uv = scope;

		k = ucv_key_bytes(vm, &key, &len, &copy);
		kv = copy ? NULL : key;

		if (uv->ext_flag) {
			uc_resource_ext_t *ext = (uc_resource_ext_t *)scope;

			/* Check instance-specific proto first (set via
			 * ucv_resource_new_prototyped); returns NULL for resources
			 * without an instance proto. */
			if ((inst_proto = ucv_resource_proto_get(scope)) != NULL) {
				v = ucv_object_lookup_key(inst_proto, k, len, kv, found);
			}

			/* Then fall back to type prototype */
			if (!*found && ext->type && ext->type->proto) {
				v = ucv_object_lookup_key(ext->type->proto, k, len, kv, found);
			}
		} else {
			uc_resource_t *res = ucv_as_resource(scope);
			if (res->type && res->type->proto) {
				v = ucv_object_lookup_key(res->type->proto, k, len, kv, found);
			}
		}
	}

	/* Then check object prototype chain. A dict already checked its own keys,
	 * so continue at its prototype; a regular object starts at itself. */
	if (!*found) {
		for (o = dict ? ucv_prototype_get(scope) : scope;
		     o; o = ucv_prototype_get(o)) {
			if (ucv_type(o) != UC_OBJECT)
				continue;

			if (ucv_object_is_dict(o)) {
				v = ucv_object_lookup(o, key, found);
			} else {
				if (!k) {
					k = ucv_key_bytes(vm, &key, &len, &copy);
					kv = copy ? NULL : key;
				}

				v = ucv_object_lookup_key(o, k, len, kv, found);
			}

			if (*found)
				break;
		}
	}

	free(copy);

	return v;
}

/* Resolve an upvalue reference (if any) to its current value. */
static uc_value_t *
ucv_key_resolve_upval(uc_vm_t *vm, uc_value_t *v)
{
	uc_upvalref_t *ref;

#ifdef __clang_analyzer__
	/* Clang static analyzer does not understand that ucv_type(NULL) can't
	 * possibly yield UC_UPVALUE. Nudge it. */
	if (v != NULL && ucv_type(v) == UC_UPVALUE)
#else
	if (ucv_type(v) == UC_UPVALUE)
#endif
	{
		ref = ucv_as_upvalue(v);

		if (ref->closed)
			return ucv_get(ref->value);
		else if (vm)
			return ucv_get(vm->stack.entries[ref->slot]);
		else
			return NULL;
	}

	return ucv_get(v);
}

/*
 * Property accessors implementing `foo.bar`, `foo.bar = x` and
 * `delete foo.bar` for any kind of value. Own keys respectively numeric array
 * indices take precedence, metamethods - looked up in the prototype chain of
 * the accessed value, see ucv_metamethod_lookup() - serve as fallback:
 *
 *   __get__(key)      invoked when a raw lookup yields nothing; the result
 *                     of the read is its return value
 *   __set__(key, val) invoked when writing a key an object does not have yet,
 *                     like Lua's __newindex; its return value is discarded
 *   __delete__(key)   invoked when deleting a key an object does not have
 *                     yet; a truthy result means "deleted"
 *
 * A metamethod which is an object (or array) rather than a function is not
 * invoked: the operation is re-dispatched on that value with the same key,
 * which gives the delegated value a chance to store or delete the key itself
 * or provide its own metamethod. Cycles are not a problem, each hop is a
 * fresh property access bound by the VM's recursion limit.
 *
 * Arrays keep their dense storage: keys which are valid indices never dispatch
 * a metamethod at all, on the delete path such a key is refused outright since
 * array elements are positional and not deletable. Passing vm == NULL performs
 * the raw operation only.
 */

/* Invoke `meta` as method on `scope`, passing `key` and optionally `val` and
 * storing the result in `rvp`. Returns false if the metamethod raised, in
 * which case the exception is left pending for the interpreter loop to unwind.
 *
 * The operands are pushed on the VM stack to form the method call argument
 * list, but also to keep them reachable: a garbage collection may run at any
 * instruction of the invoked metamethod and its mark pass walks the VM stack,
 * not C locals. */
static bool
ucv_meta_call(uc_vm_t *vm, uc_value_t *scope, uc_value_t *meta,
              uc_value_t *key, uc_value_t *val, uc_value_t **rvp)
{
	size_t nargs = 1;

	if (rvp)
		*rvp = NULL;

	uc_vm_stack_push(vm, ucv_get(scope));
	uc_vm_stack_push(vm, ucv_get(meta));
	uc_vm_stack_push(vm, ucv_get(key));

	if (val != NULL) {
		uc_vm_stack_push(vm, ucv_get(val));
		nargs = 2;
	}

	if (uc_vm_call(vm, true, nargs) != EXCEPTION_NONE)
		return false;

	*rvp = uc_vm_stack_pop(vm);

	return true;
}

/* Invoke the metamethod held in `meta` on `scope`, passing `key` and
 * optionally `val`, without storing its return value anywhere. Returns
 * false if the call raised, in which case the exception is left pending for
 * the interpreter loop to unwind. */
static bool
ucv_meta_invoke(uc_vm_t *vm, uc_value_t *scope, uc_value_t *meta,
                uc_value_t *key, uc_value_t *val)
{
	uc_value_t *rv;

	if (!ucv_meta_call(vm, scope, meta, key, val, &rv))
		return false;

	ucv_put(rv);

	return true;
}

/* ucv_object_get(), ucv_object_add() and ucv_object_delete() taking a script
 * level key value instead of a C string. Like ucv_object_add(), the value to
 * store is consumed, also where the store fails - which it does for a frozen
 * object or a value which is not an object at all. */
static bool
ucv_object_has_key(uc_vm_t *vm, uc_value_t *obj, uc_value_t *key)
{
	bool found = false;
	const char *k;
	char *copy;
	size_t len;

	k = ucv_key_bytes(vm, &key, &len, &copy);
	ucv_object_lookup_key(obj, k, len, copy ? NULL : key, &found);
	free(copy);

	return found;
}

static bool
ucv_object_put_key(uc_vm_t *vm, uc_value_t *obj, uc_value_t *key, uc_value_t *val)
{
	const char *k;
	char *copy;
	size_t len;
	bool rv;

	k = ucv_key_bytes(vm, &key, &len, &copy);
	rv = ucv_object_store(obj, k, len, copy ? NULL : key, val);
	free(copy);

	if (!rv)
		ucv_put(val);

	return rv;
}

static bool
ucv_object_del_key(uc_vm_t *vm, uc_value_t *obj, uc_value_t *key)
{
	const char *k;
	char *copy;
	size_t len;
	bool rv;

	k = ucv_key_bytes(vm, &key, &len, &copy);
	rv = ucv_object_remove(obj, k, len);
	free(copy);

	return rv;
}

/* Store `val` at the array index denoted by `key`, extending the array as
 * needed. Returns false for keys which are no indices and for negative ones
 * which denote no element; like ucv_array_set(), the value to store is
 * consumed either way. */
static bool
ucv_array_set_key(uc_value_t *arr, uc_value_t *key, uc_value_t *val)
{
	int64_t idx = ucv_key_to_index(key);

	if (idx != INT64_MIN) {
		if (idx < 0 && (uint64_t)llabs(idx) <= ucv_array_length(arr))
			idx += ucv_array_length(arr);

		if (idx >= 0 && ucv_array_set(arr, idx, val))
			return true;
	}

	ucv_put(val);

	return false;
}

uc_value_t *
ucv_key_get(uc_vm_t *vm, uc_value_t *scope, uc_value_t *key)
{
	uc_value_t *meta, *val;
	bool found;

	if (!scope)
		return NULL;

	/* a dict key may be null, unlike a regular object property key */
	if (!ucv_object_is_dict(scope) && !key)
		return NULL;

	val = ucv_key_get_raw(vm, scope, key, &found);

	if (found)
		return ucv_key_resolve_upval(vm, val);

	/* a valid array index which is out of bounds reads as null, it does not
	 * dispatch __get__ */
	if (vm == NULL || (ucv_type(scope) == UC_ARRAY && ucv_key_to_index(key) != INT64_MIN))
		return NULL;

	meta = ucv_metamethod_lookup(scope, "__get__");

	/* a __get__ which is itself an object is a delegation target: look the key
	 * up inside it instead, where it may exist, be virtual, or miss just as
	 * on the original scope */
	if (ucv_type(meta) == UC_OBJECT || ucv_type(meta) == UC_ARRAY)
		return ucv_key_get(vm, meta, key);

	if (!ucv_is_callable(meta))
		return NULL;

	if (!ucv_meta_call(vm, scope, meta, key, NULL, &val))
		return NULL;

	return val;
}

uc_value_t *
ucv_key_set(uc_vm_t *vm, uc_value_t *scope, uc_value_t *key, uc_value_t *val)
{
	uc_value_t *meta = NULL;
	int64_t idx;
	bool found;

	if (!scope)
		return NULL;

	/* a dict key may be null, unlike a regular object property key; a null
	 * value stores null either way */
	if (!ucv_object_is_dict(scope) && !key)
		return NULL;

	switch (ucv_type(scope)) {
	case UC_ARRAY:
		idx = ucv_key_to_index(key);

		if (idx != INT64_MIN)
			return ucv_array_set_key(scope, key, ucv_get(val)) ? ucv_get(val) : NULL;

		/* a non-index key on an array has no own-key storage to fall back to:
		 * without a __set__ metamethod the store is guaranteed to be dropped.
		 * In strict mode that is a type error, consistent with setting a
		 * property on any other non-object type; in non-strict mode it
		 * remains a silent no-op. */
		if (vm != NULL && uc_vm_is_strict(vm)) {
			meta = ucv_metamethod_lookup(scope, "__set__");

			if (!meta) {
				uc_vm_raise_exception(vm, EXCEPTION_TYPE,
				                      "attempt to set property on %s value",
				                      ucv_typename(scope));

				return NULL;
			}
		}

		break;

	case UC_OBJECT:
		if (ucv_object_is_dict(scope)) {
			/* dict keys keep their value semantics, including null keys; use
			 * the found flag because a stored null value is a null pointer */
			ucv_object_lookup(scope, key, &found);
			if (found)
				return ucv_object_put_key_raw(scope, key, ucv_get(val)) ? ucv_get(val) : NULL;
		} else if (ucv_object_has_key(vm, scope, key)) {
			return ucv_object_put_key(vm, scope, key, ucv_get(val)) ? ucv_get(val) : NULL;
		}

		break;

	case UC_RESOURCE:
		break;

	default:
		return NULL;
	}

	/* meta may already be set from the strict array check above */
	if (vm != NULL) {
		if (meta == NULL)
			meta = ucv_metamethod_lookup(scope, "__set__");

		/* a __set__ which is itself an object is a delegation target: store the
		 * key inside it instead, mirroring an object __get__ */
		if (ucv_type(meta) == UC_OBJECT || ucv_type(meta) == UC_ARRAY)
			return ucv_key_set(vm, meta, key, val);

		if (ucv_is_callable(meta)) {
			if (!ucv_meta_invoke(vm, scope, meta, key, val))
				return NULL;

			/* an assignment evaluates to the assigned value, not to whatever
			 * the metamethod returned */
			return ucv_get(val);
		}
	}

	/* without a __set__ in effect, the value ends up as own key */
	if (ucv_object_is_dict(scope))
		return ucv_object_put_key_raw(scope, key, ucv_get(val)) ? ucv_get(val) : NULL;

	return ucv_object_put_key(vm, scope, key, ucv_get(val)) ? ucv_get(val) : NULL;
}

bool
ucv_key_delete(uc_vm_t *vm, uc_value_t *scope, uc_value_t *key)
{
	uc_value_t *meta, *rv;
	bool deleted, refused, found;

	if (!scope)
		return false;

	/* a dict key may be null, unlike a regular object property key */
	if (!ucv_object_is_dict(scope) && !key)
		return false;

	refused = false;

	switch (ucv_type(scope)) {
	case UC_OBJECT:
		if (ucv_object_is_dict(scope)) {
			/* a stored null value is a null pointer, check found instead */
			ucv_object_lookup(scope, key, &found);
			if (found)
				return ucv_object_unset(scope, key);
		} else if (ucv_object_has_key(vm, scope, key)) {
			return ucv_object_del_key(vm, scope, key);
		}

		break;

	case UC_ARRAY:
		/* array elements are positional and not deletable - splice() removes
		 * them - so a key which is an index, in range or not, is refused right
		 * away without consulting a metamethod, just like on the read and write
		 * paths; a key which is no index has no own-key storage to fall back to
		 * either, only a __delete__ below can take care of it */
		refused = (ucv_key_to_index(key) != INT64_MIN);

		break;

	/* resources have no own-key storage either, a __delete__ below is the only
	 * way to handle their keys */
	case UC_RESOURCE:
		break;

	/* any other value kind can neither store keys nor carry a prototype, so no
	 * __delete__ can be in effect for it */
	default:
		refused = true;

		break;
	}

	if (vm != NULL) {
		if (!refused) {
			meta = ucv_metamethod_lookup(scope, "__delete__");

			/* a __delete__ which is itself an object is a delegation target:
			 * delete the key inside it, mirroring an object __get__ */
			if (ucv_type(meta) == UC_OBJECT || ucv_type(meta) == UC_ARRAY)
				return ucv_key_delete(vm, meta, key);

			if (ucv_is_callable(meta)) {
				/* by convention, a truthy return value means "deleted" */
				deleted = ucv_meta_call(vm, scope, meta, key, NULL, &rv) && ucv_is_truish(rv);
				ucv_put(rv);

				return deleted;
			}

			/* objects delete the key as own property below, arrays and resources
			 * have no storage to remove it from */
			refused = (ucv_type(scope) != UC_OBJECT);
		}

		/* a key which neither own storage nor a __delete__ metamethod can handle
		 * makes this an unsupported operation, reported the way the VM reports
		 * `delete 1` and friends: a plain false would merely read as "the key
		 * wasn't there" */
		if (refused) {
			uc_vm_raise_exception(vm, EXCEPTION_REFERENCE,
			                      "left-hand side expression is not an object");

			return false;
		}
	}

	if (ucv_object_is_dict(scope))
		return ucv_object_unset(scope, key);

	return ucv_object_del_key(vm, scope, key);
}

/*
 * Raw counterparts of the accessors above: what `foo.bar`, `foo.bar = x` and
 * `delete foo.bar` do in the absence of metamethods. These are the escape
 * hatch for a metamethod which needs to reach the storage below itself without
 * dispatching again, and are exposed to scripts as rawget(), rawset() and
 * rawdelete().
 */

uc_value_t *
ucv_key_rawget(uc_vm_t *vm, uc_value_t *scope, uc_value_t *key)
{
	uc_value_t *val;
	bool found;

	if (!scope)
		return NULL;

	/* dict keys may be null and are looked up by value */
	if (!ucv_object_is_dict(scope) && !key)
		return NULL;

	val = ucv_key_get_raw(vm, scope, key, &found);

	return (found ? ucv_key_resolve_upval(vm, val) : NULL);
}

uc_value_t *
ucv_key_rawset(uc_vm_t *vm, uc_value_t *scope, uc_value_t *key, uc_value_t *val)
{
	if (!scope)
		return NULL;

	if (!ucv_object_is_dict(scope) && !key)
		return NULL;

	switch (ucv_type(scope)) {
	case UC_ARRAY:
		return ucv_array_set_key(scope, key, ucv_get(val)) ? ucv_get(val) : NULL;

	case UC_OBJECT:
		if (ucv_object_is_dict(scope))
			return ucv_object_put_key_raw(scope, key, ucv_get(val)) ? ucv_get(val) : NULL;

		return ucv_object_put_key(vm, scope, key, ucv_get(val)) ? ucv_get(val) : NULL;

	default:
		return NULL;
	}
}

bool
ucv_key_rawdelete(uc_vm_t *vm, uc_value_t *scope, uc_value_t *key)
{
	if (!scope)
		return false;

	if (!ucv_object_is_dict(scope) && !key)
		return false;

	if (ucv_object_is_dict(scope))
		return ucv_object_unset(scope, key);

	return ucv_object_del_key(vm, scope, key);
}

/*
 * Dict (value-key object) implementation
 *
 * A dict reuses the object entry storage, which already compares string keys
 * by their bytes and non-string keys by value or pointer; the `dict` flag
 * tells property access, iteration and formatting to keep the key values
 * instead of converting them to strings. The aware ucv_key_*() accessors
 * dispatch __get__ / __set__ / __delete__ from the prototype chain for dict
 * scopes just as they do for regular objects.
 */

uc_value_t *
ucv_object_dict_new(uc_vm_t *vm)
{
	uc_value_t *dict = ucv_object_new(vm);

	ucv_as_object(dict)->dict = true;

	return dict;
}

/* The registry holds the closure that uc_vm_execute() runs, so that a later
 * execution of the program finds the module instances of the earlier one.
 * Only the caller of uc_vm_execute() can tell that the program is still in
 * use, and it holds a program reference that is no closure. Without such a
 * reference no later execution can follow. */
static bool
ucv_gc_main_release(uc_vm_t *vm)
{
	uc_program_t *program;

	ucv_object_foreach(vm->registry, key, val) {
		if (strncmp(key, UC_PROGRAM_MAIN_KEY, strlen(UC_PROGRAM_MAIN_KEY)))
			continue;

		program = ucv_as_closure(val)->function->program;

		if (program->header.refcount > program->closure_refs)
			continue;

		ucv_object_delete(vm->registry, key);

		return true;
	}

	return false;
}

static void
ucv_gc_common(uc_vm_t *vm, bool final)
{
	uc_weakref_t *ref, *tmp;
	uc_value_t *val;
	size_t i;

	vm->alloc_refs = 0;

	/* back out early if value list is uninitialized */
	if (!vm->values.prev || !vm->values.next)
		return;

	if (!final) {
		while (vm->registry && ucv_gc_main_release(vm))
			;

		/* mark reachable objects */
		ucv_gc_mark(vm->globals);
		ucv_gc_mark(vm->registry);
		ucv_gc_mark(vm->signal.handler);
		ucv_gc_mark(vm->exception.stacktrace);

		for (i = 0; i < vm->callframes.count; i++) {
			ucv_gc_mark(vm->callframes.entries[i].ctx);

			if (vm->callframes.entries[i].closure)
				ucv_gc_mark(&vm->callframes.entries[i].closure->header);

			if (vm->callframes.entries[i].cfunction)
				ucv_gc_mark(&vm->callframes.entries[i].cfunction->header);
		}

		for (i = 0; i < vm->stack.count; i++)
			ucv_gc_mark(vm->stack.entries[i]);

		for (i = 0; i < vm->restypes.count; i++)
			ucv_gc_mark(vm->restypes.entries[i]->proto);

		/* mark no-gc resources with embedded values */
		for (ref = vm->values.prev; ref != &vm->values; ref = ref->prev) {
			val = (uc_value_t *)((uintptr_t)ref - offsetof(uc_array_t, ref));
			if (ucv_type(val) != UC_RESOURCE)
				break;

			if (ucv_resource_is_persistent(val))
				ucv_gc_mark(val);
		}
	}

	/* unref unreachable objects */
	for (ref = vm->values.next; ref != &vm->values; ref = ref->next) {
		val = (uc_value_t *)((uintptr_t)ref - offsetof(uc_array_t, ref));

		if (val->gc_mark)
			val->gc_mark = false;
		else
			ucv_free(val, true);
	}

	/* free destroyed objects */
	for (ref = vm->values.next, tmp = ref->next; ref != &vm->values; ref = tmp, tmp = tmp->next) {
		val = (uc_value_t *)((uintptr_t)ref - offsetof(uc_array_t, ref));

		if (val->type == UC_NULL) {
			ucv_unref(ref);
			free(val);
		}
	}
}

void
ucv_gc(uc_vm_t *vm)
{
	ucv_gc_common(vm, false);
}

void
ucv_freeall(uc_vm_t *vm)
{
	ucv_gc_common(vm, true);
}

void
uc_search_path_init(uc_search_path_t *search_path)
{
	size_t i;

	for (i = 0; i < ARRAY_SIZE(uc_default_search_path); i++)
		uc_vector_push(search_path, xstrdup(uc_default_search_path[i]));
}
