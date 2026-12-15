#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "ucode/compiler.h"
#include "ucode/lib.h"
#include "ucode/vm.h"

#define check(cond) do {												\
	if (!(cond)) {														\
		fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #cond);		\
		exit(1);														\
	}																	\
} while (0)

static uc_value_t *
object_new(uc_vm_t *vm, const char *keys)
{
	uc_value_t *obj = ucv_object_new(vm);
	char key[2] = { 0 };

	for (; *keys; keys++) {
		key[0] = *keys;
		ucv_object_add(obj, key, ucv_int64_new(*keys));
	}

	return obj;
}

static int
keys_descending(const char *k1, uc_value_t *v1, const char *k2, uc_value_t *v2, void *ud)
{
	return strcmp(k2, k1);
}

static void
foreach_insert_compacts(uc_vm_t *vm)
{
	uc_value_t *obj = object_new(vm, "xabc");
	char seen[16] = { 0 };

	ucv_object_delete(obj, "x");

	ucv_object_foreach(obj, key, val) {
		if (!*seen)
			ucv_object_add(obj, "d", NULL);

		strcat(seen, key);
	}

	check(!strcmp(seen, "abcd"));
	ucv_put(obj);
}

static void
foreach_insert_grows(uc_vm_t *vm)
{
	uc_value_t *obj = object_new(vm, "ab");
	size_t n = 0;
	char name[16];

	ucv_object_foreach(obj, key, val) {
		for (int i = 0; n == 0 && i < 100; i++) {
			snprintf(name, sizeof(name), "n%d", i);
			ucv_object_add(obj, name, NULL);
		}

		check(n != 0 || !strcmp(key, "a"));
		n++;
	}

	check(n == 102);
	ucv_put(obj);
}

static void
foreach_delete_and_sort(uc_vm_t *vm)
{
	uc_value_t *obj = object_new(vm, "abcd");
	char seen[16] = { 0 };

	ucv_object_foreach(obj, key, val) {
		strcat(seen, key);

		if (strcmp(key, "a"))
			continue;

		ucv_object_delete(obj, "a");
		ucv_object_delete(obj, "b");
		ucv_object_sort_r(obj, keys_descending, NULL);
	}

	check(!strcmp(seen, "ac"));
	ucv_put(obj);
}

static void
foreach_delete_last_then_insert(uc_vm_t *vm)
{
	uc_value_t *obj = object_new(vm, "abc");
	char seen[16] = { 0 };

	ucv_object_foreach(obj, key, val) {
		strcat(seen, key);

		if (strcmp(key, "b"))
			continue;

		ucv_object_delete(obj, "c");
		ucv_object_sort_r(obj, keys_descending, NULL);
		ucv_object_add(obj, "d", NULL);
	}

	check(!strcmp(seen, "ab"));
	ucv_put(obj);
}

static void
foreach_leave_early(uc_vm_t *vm)
{
	uc_value_t *obj = object_new(vm, "abc");

	ucv_object_foreach(obj, key, val)
		if (!strcmp(key, "b"))
			break;

	check(!strcmp(key, "b"));

	ucv_object_foreach_uv(obj, k, v) {
		ucv_object_foreach_uv(obj, k2, v2)
			break;

		if (!strcmp(ucv_string_get(k), "b"))
			break;
	}

	ucv_object_sort_r(obj, keys_descending, NULL);
	ucv_object_delete(obj, "b");
	ucv_put(obj);
}

static void
foreach_object_freed(uc_vm_t *vm)
{
	uc_value_t *obj = object_new(vm, "abc");
	size_t n = 0;

	ucv_object_foreach(obj, key, val) {
		ucv_put(obj);
		n++;
	}

	check(n == 1);

	obj = object_new(vm, "abc");
	n = 0;

	ucv_object_foreach(obj, key2, val2) {
		ucv_gc(vm);
		n++;
	}

	check(n == 1);
}

static void
foreach_no_object(uc_vm_t *vm)
{
	uc_value_t *arr = ucv_array_new(vm);

	ucv_object_foreach(NULL, key, val)
		check(false);

	ucv_object_foreach(arr, key2, val2)
		check(false);

	ucv_put(arr);
}

static uc_value_t *
heap_string_new(const char *str)
{
	uc_stringbuf_t *buf = ucv_stringbuf_new();

	ucv_stringbuf_addstr(buf, str, strlen(str));

	return ucv_stringbuf_finish(buf);
}

static void
short_keys_match_on_heap(uc_vm_t *vm, size_t padding)
{
	uc_value_t *obj = ucv_object_new(vm);
	uc_value_t *heap = heap_string_new("abc"), *packed = ucv_string_new("abc");
	char name[32];

	check(heap != packed);

	for (size_t i = 0; i < padding; i++) {
		snprintf(name, sizeof(name), "padding %zu", i);
		ucv_object_add(obj, name, NULL);
	}

	ucv_put(ucv_key_rawset(vm, obj, heap, ucv_int64_new(1)));
	check(ucv_int64_get(ucv_key_rawget(vm, obj, packed)) == 1);
	ucv_put(ucv_key_rawset(vm, obj, packed, ucv_int64_new(2)));
	check(ucv_int64_get(ucv_key_rawget(vm, obj, heap)) == 2);
	check(ucv_object_length(obj) == padding + 1);

	ucv_object_delete(obj, "abc");
	ucv_put(ucv_key_rawset(vm, obj, packed, ucv_int64_new(3)));
	check(ucv_int64_get(ucv_key_rawget(vm, obj, heap)) == 3);
	check(ucv_object_length(obj) == padding + 1);

	ucv_put(heap);
	ucv_put(packed);
	ucv_put(obj);
}

static void
iterator_survives_gc(uc_vm_t *vm)
{
	uc_value_t *obj = ucv_object_new(vm), *key, *val;
	uc_value_t *it;

	ucv_object_add(obj, "heap-key-a", heap_string_new("heap-value-a"));
	ucv_object_add(obj, "heap-key-b", heap_string_new("heap-value-b"));
	it = ucv_object_iterator_new(vm, obj);

	ucv_put(obj);

	check(ucv_object_iterator_next(it, &key, &val));
	ucv_object_delete(obj, "heap-key-a");
	ucv_gc(vm);
	check(!strcmp(ucv_string_get(key), "heap-key-a"));
	check(!strcmp(ucv_string_get(val), "heap-value-a"));

	check(ucv_object_iterator_next(it, &key, &val));
	check(!strcmp(ucv_string_get(key), "heap-key-b"));
	check(!strcmp(ucv_string_get(val), "heap-value-b"));
	check(!ucv_object_iterator_next(it, &key, &val));
	check(!ucv_object_iterator_next(it, &key, &val));
	ucv_put(it);

	check(!ucv_object_iterator_new(vm, NULL));
	check(!ucv_object_iterator_next(NULL, &key, &val));
}

int
main(void)
{
	uc_parse_config_t config = { .raw_mode = true };
	uc_vm_t vm = { 0 };

	uc_vm_init(&vm, &config);
	uc_stdlib_load(uc_vm_scope_get(&vm));

	foreach_insert_compacts(&vm);
	foreach_insert_grows(&vm);
	foreach_delete_and_sort(&vm);
	foreach_delete_last_then_insert(&vm);
	foreach_leave_early(&vm);
	foreach_object_freed(&vm);
	foreach_no_object(&vm);
	short_keys_match_on_heap(&vm, 0);
	short_keys_match_on_heap(&vm, 100);
	iterator_survives_gc(&vm);

	uc_vm_free(&vm);

	return 0;
}
