#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#include "ucode/util.h"

#define check(cond) do {												\
	if (!(cond)) {														\
		fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #cond);		\
		exit(1);														\
	}																	\
} while (0)

static void
memset_pads_and_overwrites(void)
{
	uc_stringbuf_t *sb = uc_stringbuf_new();

	uc_stringbuf_append(sb, "abc");
	check(uc_stringbuf_memset(sb, 100, 'x', 2) == 0);
	check(uc_stringbuf_length(sb) == 102);
	check(!memcmp(sb->buf, "abc\0\0", 5) && !strcmp(sb->buf + 100, "xx"));
	check(uc_stringbuf_memset(sb, 1, 'y', 1) == 0);
	check(uc_stringbuf_length(sb) == 102);
	check(!strcmp(sb->buf, "ayc"));
	uc_stringbuf_free(sb);
}

static void
memset_reports_overflow(void)
{
	uc_stringbuf_t *sb = uc_stringbuf_new();

	uc_stringbuf_append(sb, "abc");
	check(uc_stringbuf_memset(sb, SIZE_MAX, 0, 1) == -1);
	check(uc_stringbuf_memset(sb, SIZE_MAX - 1, 0, 1) == -1);
	check(uc_stringbuf_memset(sb, 3, 0, SIZE_MAX - 3) == -1);
	check(uc_stringbuf_length(sb) == 3);
	check(!strcmp(sb->buf, "abc"));
	uc_stringbuf_free(sb);
}

static void
truncate_only_shortens(void)
{
	uc_stringbuf_t *sb = uc_stringbuf_new(), empty = { 0 };

	uc_stringbuf_append(sb, "abcdef");
	uc_stringbuf_truncate(sb, 10);
	check(uc_stringbuf_length(sb) == 6);
	uc_stringbuf_truncate(sb, 2);
	check(uc_stringbuf_length(sb) == 2);
	check(!strcmp(sb->buf, "ab"));
	uc_stringbuf_free(sb);

	uc_stringbuf_truncate(&empty, 0);
	check(uc_stringbuf_length(&empty) == 0);
}

static void
printf_grows(void)
{
	uc_stringbuf_t sb = { 0 };
	char str[201] = { 0 };

	memset(str, 'z', sizeof(str) - 1);

	for (size_t i = 1; i <= 50; i++) {
		check(uc_stringbuf_printf(&sb, "%s%zu", str, i % 10) == 201);
		check(uc_stringbuf_length(&sb) == i * 201);
	}

	check(strlen(sb.buf) == 50 * 201);
	free(sb.buf);
}

static void
printf_error_keeps_contents(void)
{
	uc_stringbuf_t *sb = uc_stringbuf_new();
	wchar_t invalid[] = { 0xd800, 0 };

	uc_stringbuf_append(sb, "abc");
	check(uc_stringbuf_printf(sb, "def%ls", invalid) == -1);
	check(uc_stringbuf_length(sb) == 3);
	check(!strcmp(sb->buf, "abc"));
	uc_stringbuf_free(sb);
}

int
main(void)
{
	memset_pads_and_overwrites();
	memset_reports_overflow();
	truncate_only_shortens();
	printf_grows();
	printf_error_keeps_contents();

	return 0;
}
