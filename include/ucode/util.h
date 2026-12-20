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

/* Failsafe x* allocators and ALIGN / ARRAY_SIZE helpers. */

#ifndef UCODE_UTIL_H
#define UCODE_UTIL_H

#include <stdio.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdbool.h>
#include <stdarg.h> /* va_start(), va_end(), va_list */
#include <string.h> /* strdup() */
#include <json-c/json.h>


/* alignment & array size */

#ifndef ALIGN
#define ALIGN(x) (((x) + sizeof(size_t) - 1) & -sizeof(size_t))
#endif

#ifndef ARRAY_SIZE
#define ARRAY_SIZE(x) (sizeof(x) / sizeof(x[0]))
#endif

#ifndef autoclean
# if defined(__GNUC__) || defined(__clang__)
#  define autoclean(fn) __attribute__((cleanup(fn)))
# else
#  error "Support for __attribute__((cleanup)) is required"
# endif
#endif


/* "failsafe" utility functions */

static inline void *xcalloc(size_t size, size_t nmemb) {
	void *ptr = calloc(size, nmemb);

	if (!ptr) {
		fprintf(stderr, "Out of memory\n");
		abort();
	}

	return ptr;
}

static inline void *xalloc(size_t size) {
	return xcalloc(1, size);
}

static inline void *xrealloc(void *ptr, size_t size) {
	ptr = realloc(ptr, size);

	if (!ptr) {
		fprintf(stderr, "Out of memory\n");
		abort();
	}

	return ptr;
}

static inline char *xstrdup(const char *s) {
	char *ptr = strdup(s);

	if (!ptr) {
		fprintf(stderr, "Out of memory\n");
		abort();
	}

	return ptr;
}

static inline struct json_tokener *xjs_new_tokener(void) {
	struct json_tokener *tok = json_tokener_new();

	if (!tok) {
		fprintf(stderr, "Out of memory\n");
		abort();
	}

	return tok;
}

__attribute__((format(printf, 2, 0)))
static inline int xasprintf(char **strp, const char *fmt, ...) {
	va_list ap;
	int len;

	va_start(ap, fmt);
	len = vasprintf(strp, fmt, ap);
	va_end(ap);

	if (len == -1) {
		fprintf(stderr, "Out of memory\n");
		abort();
	}

	return len;
}

__attribute__((format(printf, 2, 0)))
static inline int xvasprintf(char **strp, const char *fmt, va_list ap) {
	int len = vasprintf(strp, fmt, ap);

	if (len == -1) {
		fprintf(stderr, "Out of memory\n");
		abort();
	}

	return len;
}

static inline struct printbuf *xprintbuf_new(void) {
	struct printbuf *pb = printbuf_new();

	if (!pb) {
		fprintf(stderr, "Out of memory\n");
		abort();
	}

	return pb;
}


/* linked lists */

typedef struct uc_list {
	struct uc_list *prev;
	struct uc_list *next;
} uc_list_t;

static inline void uc_list_insert(uc_list_t *list, uc_list_t *item)
{
	list->next->prev = item;
	item->next = list->next;
	item->prev = list;
	list->next = item;
}

static inline void uc_list_remove(uc_list_t *item)
{
	item->next->prev = item->prev;
	item->prev->next = item->next;
	item->prev = item->next = item;
}

#define uc_list_foreach(item, list) \
	for (uc_list_t *item = (list)->next; item != (list); item = item->next)


/* vector macros */

#define UC_VECTOR_INIT_SIZE 8

#define uc_vector(type) \
	struct { \
		type *entries; \
		uint32_t count; \
		uint32_t capacity; \
	}

#define uc_declare_vector(name, type) \
	typedef uc_vector(type) name

static inline uint32_t
uc_vector_capacity(uint32_t init, uint32_t count)
{
	if (count == 0)
		return init;

	uint64_t capacity = init;

	while (capacity <= count)
		capacity += (capacity >> 1);

	return capacity < UINT32_MAX ? (uint32_t)capacity : UINT32_MAX;
}

static inline void
uc_vector_reduce_init_(char **base, size_t itemsize, uint32_t init, uint32_t *capacity, uint32_t count, size_t remove)
{
	if (*base == NULL)
		return;

	if (remove > count)
		remove = count;

	uint32_t next_capacity = uc_vector_capacity(init, count - (uint32_t)remove);

	if (next_capacity < *capacity) {
		*base = (__typeof__(*base))xrealloc(*base, itemsize * next_capacity);
		*capacity = next_capacity;
	}
}

static inline void *
uc_vector_extend_init_(char **base, size_t itemsize, uint32_t init, uint32_t *capacity, uint32_t count, size_t add)
{
	if (add >= UINT32_MAX - count) {
		fprintf(stderr, "Out of memory\n");
		abort();
	}

	uint32_t next_capacity = uc_vector_capacity(*capacity ? *capacity : init, count + (uint32_t)add);

	*base = (__typeof__(*base))xrealloc(*base, itemsize * next_capacity);

	memset(*base + itemsize * count, 0,
		itemsize * (next_capacity - count));

	*capacity = next_capacity;

	return *base + itemsize * count;
}

static inline void
uc_vector_reduce_(char **base, size_t itemsize, uint32_t *capacity, uint32_t count, size_t remove)
{
	uc_vector_reduce_init_(base, itemsize, UC_VECTOR_INIT_SIZE, capacity, count, remove);
}

static inline void *
uc_vector_extend_(char **base, size_t itemsize, uint32_t *capacity, uint32_t count, size_t add)
{
	return uc_vector_extend_init_(base, itemsize, UC_VECTOR_INIT_SIZE, capacity, count, add);
}

#define uc_vector_reduce_init(vec, init, remove) \
	uc_vector_reduce_init_((char **)&(vec)->entries, \
		sizeof((vec)->entries[0]), (init), &(vec)->capacity, \
		(vec)->count, (remove))

#define uc_vector_extend_init(vec, init, add) \
	((__typeof__((vec)->entries + 0)) \
		((int64_t)(vec)->count + (add) < (vec)->capacity \
			? (void *)((vec)->entries + (vec)->count) \
			: uc_vector_extend_init_( \
				(char **)&(vec)->entries, \
				sizeof((vec)->entries[0]), \
				(init), &(vec)->capacity, (vec)->count, (add))))

#define uc_vector_reduce(vec, remove) \
	uc_vector_reduce_init((vec), UC_VECTOR_INIT_SIZE, (remove))

#define uc_vector_extend(vec, add) \
	uc_vector_extend_init((vec), UC_VECTOR_INIT_SIZE, (add))

#define uc_vector_grow(vec) \
	uc_vector_extend((vec), 1)

#define uc_vector_init(vec) \
	do { \
		(vec)->entries = NULL; \
		(vec)->count = 0; \
		(vec)->capacity = 0; \
	} while(0)

#define uc_vector_clear(vec) \
	do { \
		free((vec)->entries); \
		uc_vector_init(vec); \
	} while(0)

#define uc_vector_first(vec) \
	(&((vec)->entries[0]))

#define uc_vector_last(vec) \
	((vec)->count ? &((vec)->entries[(vec)->count - 1]) : NULL)

#define uc_vector_push(vec, ...) ({ \
	*uc_vector_extend((vec), 1) = ((__typeof__((vec)->entries[0]))__VA_ARGS__); \
	&(vec)->entries[(vec)->count++]; \
})

#define uc_vector_pop(vec) \
	((vec)->count ? &(vec)->entries[--(vec)->count] : NULL)

#define uc_vector_foreach(vec, iter) \
	for (__typeof__((vec)->entries + 0) iter = (vec)->entries; \
	     iter < (vec)->entries + (vec)->count; \
	     iter++)

#define uc_vector_foreach_reverse(vec, iter) \
	for (__typeof__((vec)->entries + 0) iter = (vec)->count \
	         ? (vec)->entries + (vec)->count - 1 : NULL; \
	     iter != NULL && iter >= (vec)->entries; \
	     iter--)

#ifdef __APPLE__

# define uc_vector_sort_cb(fn_, optype_, udtype_, ...) \
	int fn_(void *ud, const void *k1, const void *k2) { \
		optype_ v1 = *(optype_ *)k1; \
		optype_ v2 = *(optype_ *)k2; \
		udtype_ ctx = (udtype_)ud; \
		__VA_ARGS__ \
	}

# define uc_vector_sort(v_, cmp_, ud_) \
	qsort_r((v_)->entries, (v_)->count, sizeof((v_)->entries[0]), ud_, cmp_)

#else

# define uc_vector_sort_cb(fn_, optype_, udtype_, ...) \
	int fn_(const void *k1, const void *k2, void *ud) { \
		optype_ v1 = *(optype_ *)k1; \
		optype_ v2 = *(optype_ *)k2; \
		udtype_ ctx = (udtype_)ud; \
		__VA_ARGS__ \
	}

# define uc_vector_sort(v_, cmp_, ud_) \
	qsort_r((v_)->entries, (v_)->count, sizeof((v_)->entries[0]), cmp_, ud_)

#endif

#endif /* UCODE_UTIL_H */
