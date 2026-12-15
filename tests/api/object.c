#include <math.h>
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

static bool
key_set(uc_value_t *obj, uc_value_t *key, int64_t val)
{
	return ucv_object_set(obj, key, ucv_int64_new(val));
}

static int64_t
key_get(uc_value_t *obj, uc_value_t *key)
{
	bool found;
	uc_value_t *val = ucv_object_lookup(obj, key, &found);

	ucv_put(key);

	return found ? ucv_int64_get(val) : -1;
}

static bool
key_unset(uc_value_t *obj, uc_value_t *key)
{
	bool rv = ucv_object_unset(obj, key);

	ucv_put(key);

	return rv;
}

static void
keys_compare_by_type_and_value(uc_vm_t *vm, size_t padding)
{
	uc_value_t *obj = ucv_object_new(vm);
	uc_value_t *arr = ucv_array_new(vm), *arr2 = ucv_array_new(vm);
	char name[32];

	for (size_t i = 0; i < padding; i++) {
		snprintf(name, sizeof(name), "padding %zu", i);
		ucv_object_add(obj, name, NULL);
	}

	check(key_set(obj, NULL, 0));
	check(key_set(obj, ucv_boolean_new(false), 1));
	check(key_set(obj, ucv_boolean_new(true), 2));
	check(key_set(obj, ucv_int64_new(1), 3));
	check(key_set(obj, ucv_double_new(1.0), 4));
	check(key_set(obj, ucv_string_new("1"), 5));
	check(key_set(obj, ucv_int64_new(-1), 6));
	check(key_set(obj, ucv_uint64_new(UINT64_MAX), 7));
	check(key_set(obj, ucv_double_new(0.0), 8));
	check(key_set(obj, ucv_double_new(NAN), 9));
	check(key_set(obj, ucv_get(arr), 10));
	check(key_set(obj, ucv_get(arr2), 11));
	check(key_set(obj, ucv_string_new_length("a\0b", 3), 12));
	check(key_set(obj, ucv_string_new("a"), 13));
	check(key_set(obj, ucv_int64_new(INT64_MIN), 14));
	check(ucv_object_length(obj) == padding + 15);

	ucv_array_push(arr, ucv_int64_new(1));

	check(key_get(obj, NULL) == 0);
	check(key_get(obj, ucv_boolean_new(false)) == 1);
	check(key_get(obj, ucv_boolean_new(true)) == 2);
	check(key_get(obj, ucv_uint64_new(1)) == 3);
	check(key_get(obj, ucv_double_new(1.0)) == 4);
	check(key_get(obj, ucv_string_new("1")) == 5);
	check(key_get(obj, ucv_int64_new(-1)) == 6);
	check(key_get(obj, ucv_uint64_new(UINT64_MAX)) == 7);
	check(key_get(obj, ucv_double_new(-0.0)) == 8);
	check(key_get(obj, ucv_double_new(-NAN)) == 9);
	check(key_get(obj, ucv_get(arr)) == 10);
	check(key_get(obj, ucv_get(arr2)) == 11);
	check(key_get(obj, ucv_string_new_length("a\0b", 3)) == 12);
	check(key_get(obj, ucv_string_new("a")) == 13);
	check(key_get(obj, ucv_int64_new(INT64_MIN)) == 14);
	check(key_get(obj, ucv_int64_new(0)) == -1);
	check(key_get(obj, ucv_array_new(vm)) == -1);

	check(key_set(obj, ucv_double_new(-0.0), 20));
	check(key_set(obj, ucv_double_new(-NAN), 21));
	check(ucv_object_length(obj) == padding + 15);
	check(key_get(obj, ucv_double_new(0.0)) == 20);
	check(key_get(obj, ucv_double_new(NAN)) == 21);

	check(key_unset(obj, ucv_boolean_new(true)));
	check(!key_unset(obj, ucv_boolean_new(true)));
	check(key_unset(obj, NULL));
	check(!key_unset(obj, NULL));
	check(key_get(obj, NULL) == -1);
	check(key_get(obj, ucv_boolean_new(false)) == 1);
	check(key_unset(obj, ucv_get(arr)));
	check(ucv_object_length(obj) == padding + 12);

	ucv_put(arr);
	ucv_put(arr2);
	ucv_put(obj);
}

static void
set_takes_ownership_on_success(uc_vm_t *vm)
{
	uc_value_t *obj = ucv_object_new(vm);
	uc_value_t *key = ucv_string_new("a key on the heap");
	uc_value_t *equal = ucv_string_new("a key on the heap");
	uc_value_t *val = ucv_array_new(vm);

	ucv_set_constant(obj, true);
	check(!ucv_object_set(obj, key, val));
	check(!ucv_object_set(NULL, key, val));
	check(!ucv_object_unset(obj, key));
	ucv_set_constant(obj, false);

	check(ucv_object_set(obj, key, val));
	check(ucv_object_set(obj, equal, ucv_get(val)));
	check(ucv_object_length(obj) == 1);

	ucv_object_foreach_uv(obj, k, v)
		check(k == key && v == val);

	ucv_put(obj);
}

static void
keys_survive_gc(uc_vm_t *vm)
{
	uc_value_t *obj = ucv_object_new(vm), *key = ucv_array_new(vm);

	ucv_array_push(key, ucv_object_new(vm));
	ucv_object_set(obj, key, NULL);
	ucv_object_add(uc_vm_scope_get(vm), "gc_test", obj);
	ucv_gc(vm);

	ucv_object_foreach_uv(obj, k, v) {
		check(k == key);
		check(ucv_type(ucv_array_get(k, 0)) == UC_OBJECT);
	}

	ucv_object_delete(uc_vm_scope_get(vm), "gc_test");
}

static int
integers_descending(uc_value_t *k1, uc_value_t *v1, uc_value_t *k2, uc_value_t *v2, void *ud)
{
	int64_t n1 = ucv_int64_get(k1), n2 = ucv_int64_get(k2);

	return (n1 < n2) - (n1 > n2);
}

static void
sort_by_any_key(uc_vm_t *vm)
{
	uc_value_t *obj = ucv_object_new(vm);
	int64_t next = 20;

	for (int64_t i = 0; i < 20; i++)
		key_set(obj, ucv_int64_new((i * 7) % 20), i);

	ucv_object_sort_ex(obj, integers_descending, NULL);

	ucv_object_foreach_uv(obj, k, v)
		check(ucv_int64_get(k) == --next);

	check(next == 0);
	check(key_get(obj, ucv_int64_new(7)) == 1);
	ucv_put(obj);
}

static char *
script_run(uc_vm_t *vm, const char *code)
{
	uc_source_t *source = uc_source_new_buffer("test", strdup(code), strlen(code));
	uc_program_t *program = uc_compile(vm->config, source, NULL);
	uc_value_t *rv = NULL;
	char *str;

	check(program);
	check(uc_vm_execute(vm, program, &rv) == STATUS_OK);
	str = ucv_to_string(vm, rv);
	ucv_put(rv);
	uc_program_put(program);
	uc_source_put(source);

	return str;
}

static void
script_expect(uc_vm_t *vm, const char *code, const char *expected)
{
	char *str = script_run(vm, code);

	if (strcmp(str, expected))
		fprintf(stderr, "%s: got %s\n", code, str);

	check(!strcmp(str, expected));
	free(str);
}

static void
scripts_see_string_keys(uc_vm_t *vm)
{
	uc_value_t *obj = ucv_object_new(vm), *hidden = ucv_object_new(vm);

	key_set(obj, ucv_int64_new(1), 1);
	key_set(obj, ucv_string_new("b"), 2);
	key_set(obj, NULL, 3);
	key_set(obj, ucv_string_new("a"), 4);
	key_set(obj, ucv_double_new(1.5), 5);
	key_set(hidden, ucv_int64_new(1), 1);

	ucv_object_add(uc_vm_scope_get(vm), "o", obj);
	ucv_object_add(uc_vm_scope_get(vm), "h", hidden);

	script_expect(vm, "return length(o);", "2");
	script_expect(vm, "return keys(o);", "[ \"b\", \"a\" ]");
	script_expect(vm, "return values(o);", "[ 2, 4 ]");
	script_expect(vm, "return o;", "{ \"b\": 2, \"a\": 4 }");
	script_expect(vm, "return { ...o, c: 1 };", "{ \"b\": 2, \"a\": 4, \"c\": 1 }");
	script_expect(vm, "let s = ''; for (let k, v in o) s += k + v; return s;", "b2a4");
	script_expect(vm, "return o[1] ?? exists(o, 1) ?? 'none';", "false");
	script_expect(vm, "return keys(sort(o));", "[ \"a\", \"b\" ]");
	script_expect(vm, "return keys(sort(o, (a, b) => a < b ? 1 : -1));", "[ \"b\", \"a\" ]");
	script_expect(vm, "let n = 0; for (let k in h) n++; return [ n, length(h), keys(h) ];", "[ 0, 0, [ ] ]");
	script_expect(vm, "return sprintf('%J', h);", "{ }");

	check(ucv_object_length(obj) == 5);
	ucv_object_delete(uc_vm_scope_get(vm), "o");
	ucv_object_delete(uc_vm_scope_get(vm), "h");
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
	keys_compare_by_type_and_value(&vm, 0);
	keys_compare_by_type_and_value(&vm, 100);
	set_takes_ownership_on_success(&vm);
	keys_survive_gc(&vm);
	sort_by_any_key(&vm);
	scripts_see_string_keys(&vm);

	uc_vm_free(&vm);

	return 0;
}
