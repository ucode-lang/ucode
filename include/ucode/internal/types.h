/*
 * Copyright (C) 2020-2021 Jo-Philipp Wich <jo@mein.io>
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

/* Internal type definitions: source, program, function and chunk layouts,
 * thread-context and object-iterator state, and the internal value entry
 * points. Included by ucode's implementation files. */

#ifndef UCODE_INTERNAL_TYPES_H
#define UCODE_INTERNAL_TYPES_H

#include <signal.h>

#include "ucode/types.h"
#include "ucode/internal/util.h"


/* Constant list definitions (internal: backs uc_program_t) */

typedef struct {
	size_t isize;
	size_t dsize;
	uint64_t *index;
	char *data;
} uc_value_list_t;


/* Source buffer */

uc_declare_vector(uc_lineinfo_t, uint8_t);

struct uc_source {
	uc_value_t header;
	char *filename, *runpath, *buffer, *path;
	FILE *fp;
	uint8_t *rbuf;
	size_t off, size;
	uint8_t *ahead;
	size_t ahead_off, ahead_len;
	bool done, sized, moved;
	uc_lineinfo_t lineinfo;
	struct {
		size_t count, offset;
		uc_value_t **entries;
	} exports;
};


/* Bytecode chunk definitions (internal) */

typedef struct {
	size_t from, to, target, slot;
} uc_ehrange_t;

typedef struct {
	size_t from, to, slot, nameidx;
} uc_varrange_t;

typedef struct {
	uint8_t bytes;
	uint8_t insns;
} uc_offset_t;

uc_declare_vector(uc_ehranges_t, uc_ehrange_t);
uc_declare_vector(uc_variables_t, uc_varrange_t);
uc_declare_vector(uc_offsetinfo_t, uc_offset_t);

typedef struct {
	size_t count;
	uint8_t *entries;
	uc_ehranges_t ehranges;
	struct {
		uc_variables_t variables;
		uc_value_list_t varnames;
		uc_offsetinfo_t offsets;
	} debuginfo;
} uc_chunk_t;


/* Function value */

struct uc_function {
	uc_weakref_t progref;
	bool arrow, vararg, strict, module;
	size_t nargs;
	size_t nupvals;
	size_t srcidx;
	size_t srcpos;
	uc_chunk_t chunk;
	struct uc_program *program;
	char name[];
};


/* Program structure */

uc_declare_vector(uc_sources_t, uc_source_t *);

/* The exports of the modules that a program links statically, as created by
 * the runs of one closure of its entry function. */
typedef struct {
	uc_closure_t *closure;
	uc_modexports_t exports;
} uc_export_instance_t;

typedef struct {
	uc_closure_t *closure;
	size_t cursor;
	bool keep;
} uc_program_run_t;

uc_declare_vector(uc_export_instances_t, uc_export_instance_t);
uc_declare_vector(uc_program_runs_t, uc_program_run_t);

struct uc_program {
	uc_value_t header;
	uc_value_list_t constants;
	uc_weakref_t functions;
	uc_sources_t sources;
	uc_export_instances_t instances;
	uc_program_runs_t runs;
	uint32_t closure_refs : 28;
	uint32_t version : 4;     /* bytecode version required, see uc_program_require_version() */
};


/* TLS data (internal) */

typedef struct {
	/* VM owning installed signal handlers */
	uc_vm_t *signal_handler_vm;

	/* Reference counter of this thread context for deallocation purposes */
	size_t refcount;
} uc_thread_context_t;

__hidden uc_thread_context_t *uc_thread_context_get(void);

__hidden void uc_thread_context_free(void);


/* Internal value entry points */

__hidden bool ucv_compare(int, uc_value_t *, uc_value_t *, int *);

__hidden uc_value_t *ucv_closure_new(uc_vm_t *, uc_function_t *, bool);

__hidden void ucv_free(uc_value_t *, bool);
__hidden void ucv_unref(uc_weakref_t *);
__hidden void ucv_ref(uc_weakref_t *, uc_weakref_t *);
__hidden void ucv_freeall(uc_vm_t *);

static inline bool
ucv_is_small_integer(uc_value_t *uv)
{
	return ((uintptr_t)uv & 3) == UC_INTEGER;
}

static inline int64_t
ucv_small_integer_get(uc_value_t *uv)
{
	uintptr_t pv = (uintptr_t)uv;

	if (((pv >> 2) & 1) == 0)
		return (int64_t)(pv >> 3);

	return -(int64_t)(pv >> 3);
}

/* ucv_object_get() and ucv_object_delete() for keys of a given length,
 * which may contain NUL bytes */
__hidden uc_value_t *ucv_object_lookup_bytes(uc_value_t *, const char *, size_t, bool *);
__hidden bool ucv_object_remove(uc_value_t *, const char *, size_t);

/* ucv_object_get() and ucv_object_add() with the key as a string value,
 * which the object shares */
__hidden uc_value_t *ucv_object_lookup_string(uc_value_t *, uc_value_t *, bool *);
__hidden bool ucv_object_insert_string(uc_value_t *, uc_value_t *, uc_value_t *);

__hidden void ucv_object_sort_entries(uc_value_t *,
	int (*)(const uc_object_entry_t *, const uc_object_entry_t *, void *), void *);

/* Type-cast helpers */
#define ucv_as_integer(v)   ((uc_integer_t *)   (v))
#define ucv_as_double(v)    ((uc_double_t *)    (v))
#define ucv_as_string(v)    ((uc_string_t *)    (v))
#define ucv_as_array(v)     ((uc_array_t *)     (v))
#define ucv_as_object(v)    ((uc_object_t *)    (v))
#define ucv_as_regexp(v)    ((uc_regexp_t *)    (v))
#define ucv_as_upvalue(v)   ((uc_upvalref_t *)  (v))
#define ucv_as_closure(v)   ((uc_closure_t *)   (v))
#define ucv_as_cfunction(v) ((uc_cfunction_t *) (v))
#define ucv_as_resource(v)  ((uc_resource_t *)  (v))
#define ucv_as_program(v)   ((uc_program_t *)   (v))
#define ucv_as_source(v)    ((uc_source_t *)    (v))

#endif /* UCODE_INTERNAL_TYPES_H */
