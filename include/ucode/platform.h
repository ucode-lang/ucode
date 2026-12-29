/*
 * Copyright (C) 2023 Jo-Philipp Wich <jo@mein.io>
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

#ifndef UCODE_PLATFORM_H
#define UCODE_PLATFORM_H

#include <limits.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>

#if defined(NSIG)
# define UC_SYSTEM_SIGNAL_COUNT NSIG
#elif defined(_SIGMAX)
# define UC_SYSTEM_SIGNAL_COUNT (_SIGMAX + 1)
#else
# define UC_SYSTEM_SIGNAL_COUNT 65
#endif

extern const char *uc_system_signal_names[];

/* Signal bitmap helpers. Signal numbers are 1..UC_SYSTEM_SIGNAL_COUNT-1;
 * signal 0 is not a signal. Bitmaps are offset by one so 64 signals fit
 * into a single word on 64-bit Linux/macOS/most BSDs. The signal handler
 * modifies the words atomically, and not every 32-bit platform can do that
 * with 64 bits. */
#define UC_SIGNAL_SET_WORD_BITS (sizeof(unsigned long) * CHAR_BIT)

#define UC_SIGNAL_SET_WORDS \
	((UC_SYSTEM_SIGNAL_COUNT - 1 + UC_SIGNAL_SET_WORD_BITS - 1) / \
	 UC_SIGNAL_SET_WORD_BITS)

#define UC_SIGNAL_SET_WORD(signo) (((signo) - 1) / UC_SIGNAL_SET_WORD_BITS)
#define UC_SIGNAL_SET_BIT(signo)  (1ul << (((signo) - 1) % UC_SIGNAL_SET_WORD_BITS))

#define uc_signal_set_declare(name) \
	unsigned long name[UC_SIGNAL_SET_WORDS]

static inline bool
uc_signal_set_contains(const unsigned long *set, int signo)
{
	if (signo <= 0 || signo >= UC_SYSTEM_SIGNAL_COUNT)
		return false;

	return set[UC_SIGNAL_SET_WORD(signo)] & UC_SIGNAL_SET_BIT(signo);
}

static inline void
uc_signal_set_add(unsigned long *set, int signo)
{
	if (signo <= 0 || signo >= UC_SYSTEM_SIGNAL_COUNT)
		return;

	set[UC_SIGNAL_SET_WORD(signo)] |= UC_SIGNAL_SET_BIT(signo);
}

static inline void
uc_signal_set_remove(unsigned long *set, int signo)
{
	if (signo <= 0 || signo >= UC_SYSTEM_SIGNAL_COUNT)
		return;

	set[UC_SIGNAL_SET_WORD(signo)] &= ~UC_SIGNAL_SET_BIT(signo);
}

static inline bool
uc_signal_set_empty(const unsigned long *set)
{
	size_t i;

	for (i = 0; i < UC_SIGNAL_SET_WORDS; i++)
		if (set[i])
			return false;

	return true;
}

#define uc_signal_set_foreach(set, signo) \
	for (int signo = 1; signo < UC_SYSTEM_SIGNAL_COUNT; signo++) \
		if (uc_signal_set_contains(set, signo))


#endif /* UCODE_PLATFORM_H */
