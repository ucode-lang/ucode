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

#include <assert.h>
#include <math.h>
#include <errno.h>
#include <limits.h>
#include <stddef.h>
#include <fcntl.h>
#include <unistd.h>
#include <sched.h>
#include <pthread.h>

#include "ucode/internal/vm.h" /* ISA: I_*, uc_vm_insn_t, __insns */
#include "ucode/internal/program.h"
#include "ucode/internal/chunk.h"
#include "ucode/internal/lib.h" /* uc_error_context_format() */
#include "ucode/internal/source.h" /* uc_source_callee_expr() */
#include "ucode/internal/platform.h"

/* maximum length of the value rendered into a "not a function" error message */
#define UC_VALUE_HINT_MAXLEN 64

#undef __insn
#define __insn(_name) #_name,

static const char *insn_names[__I_MAX] = {
	__insns
};

const int8_t uc_vm_insn_format[__I_MAX] = {
	[I_LOAD] = 4,
	[I_LOAD8] = 1,
	[I_LOAD16] = 2,
	[I_LOAD32] = 4,

	[I_LREXP] = 4,

	[I_LLOC] = 4,
	[I_LVAR] = 4,
	[I_LUPV] = 4,

	[I_CLFN] = 4,
	[I_ARFN] = 4,

	[I_SLOC] = 4,
	[I_SUPV] = 4,
	[I_SVAR] = 4,

	[I_ULOC] = 4,
	[I_UUPV] = 4,
	[I_UVAR] = 4,
	[I_UVAL] = 1,

	[I_NARR] = 4,
	[I_PARR] = 4,

	[I_NOBJ] = 4,
	[I_SOBJ] = 4,

	[I_JMP] = -4,
	[I_JMPZ] = -4,
	[I_JMPNT] = 4,

	[I_COPY] = 1,

	[I_CALL] = 4,

	[I_IMPORT] = 4,
	[I_EXPORT] = 4,
	[I_DYNLOAD] = 4,

	[I_STCALL] = 4
};

const char *exception_type_strings[] = {
	[EXCEPTION_SYNTAX] = "Syntax error",
	[EXCEPTION_RUNTIME] = "Runtime error",
	[EXCEPTION_TYPE] = "Type error",
	[EXCEPTION_REFERENCE] = "Reference error",
	[EXCEPTION_USER] = "Error",
	[EXCEPTION_EXIT] = "Exit"
};


static const char *
uc_vm_insn_to_name(uc_vm_insn_t insn)
{
	if (insn < 0 || insn >= __I_MAX)
		return "(unknown)";

	return insn_names[insn];
}

int8_t
uc_vm_insn_to_argtype(uc_vm_insn_t insn)
{
	return uc_vm_insn_argtype(insn);
}

static void
uc_vm_reset_stack(uc_vm_t *vm)
{
	while (vm->stack.count > 0) {
		vm->stack.count--;
		ucv_put(vm->stack.entries[vm->stack.count]);
		vm->stack.entries[vm->stack.count] = NULL;
	}
}

static uc_value_t *
uc_vm_callframe_pop(uc_vm_t *vm);

static void
uc_vm_close_upvals(uc_vm_t *vm, size_t slot);

static void
uc_vm_reset_callframes(uc_vm_t *vm, size_t depth)
{
	while (vm->callframes.count > depth)
		ucv_put(uc_vm_callframe_pop(vm));
}

static uc_value_t *
uc_vm_alloc_global_scope(uc_vm_t *vm)
{
	uc_value_t *scope, *arr;
	size_t i;

	scope = ucv_object_new(vm);

	/* build default require() search path */
	arr = ucv_array_new(vm);

	for (i = 0; i < vm->config->module_search_path.count; i++)
		ucv_array_push(arr, ucv_string_new(vm->config->module_search_path.entries[i]));

	/* register module related constants */
	ucv_object_add(scope, "REQUIRE_SEARCH_PATH", arr);
	ucv_object_add(scope, "modules", ucv_object_new(vm));

	/* register scope math constants */
	ucv_object_add(scope, "NaN", ucv_double_new(NAN));
	ucv_object_add(scope, "Infinity", ucv_double_new(INFINITY));

	/* register global property */
	ucv_object_add(scope, "global", ucv_get(scope));

	uc_vm_scope_set(vm, scope);

	return scope;
}

static void
uc_vm_output_exception(uc_vm_t *vm, uc_exception_t *ex);

typedef struct {
	uc_vm_t *vm;
	pthread_t thread;
	uc_signal_set_declare(handler_mask);
	uc_signal_set_declare(ignore_mask);
	uc_signal_set_declare(forward_mask);
} uc_signal_vm_t;

typedef struct {
	size_t capacity;
	uc_signal_vm_t vms[];
} uc_signal_registry_t;

static struct {
	int lock;
	int readers;
	uc_signal_registry_t *vms;
} uc_signal_registry;

static void uc_vm_signal_handler(int sig);

static size_t
uc_signal_registry_grow(size_t capacity)
{
	return capacity ? capacity * 2 : 4;
}

static uc_signal_registry_t *
uc_signal_registry_new(size_t capacity)
{
	uc_signal_registry_t *registry =
		xalloc(sizeof(*registry) + capacity * sizeof(uc_signal_vm_t));

	registry->capacity = capacity;

	return registry;
}

static uc_signal_registry_t *
uc_signal_registry_clone(uc_signal_registry_t *curr, size_t capacity)
{
	uc_signal_registry_t *next = uc_signal_registry_new(capacity);
	size_t i, j;

	if (curr) {
		for (i = 0; i < curr->capacity; i++) {
			/* vm, thread and the disposition masks are immutable
			 * while the registry lock is held. */
			memcpy(&next->vms[i], &curr->vms[i],
			       offsetof(uc_signal_vm_t, forward_mask));

			/* The signal handler may update forward markers concurrently. */
			for (j = 0; j < UC_SIGNAL_SET_WORDS; j++)
				next->vms[i].forward_mask[j] = __atomic_load_n(
					&curr->vms[i].forward_mask[j], __ATOMIC_SEQ_CST);
		}
	}

	return next;
}

static size_t
uc_signal_registry_vm_index(uc_signal_registry_t *registry, uc_vm_t *vm)
{
	size_t i;

	if (!registry)
		return SIZE_MAX;

	for (i = 0; i < registry->capacity; i++)
		if (registry->vms[i].vm == vm)
			return i;

	return SIZE_MAX;
}

static size_t
uc_signal_registry_free_index(uc_signal_registry_t *registry)
{
	size_t i;

	if (!registry)
		return SIZE_MAX;

	for (i = 0; i < registry->capacity; i++)
		if (registry->vms[i].vm == NULL)
			return i;

	return SIZE_MAX;
}

static size_t
uc_signal_registry_ensure_vm(uc_signal_registry_t *curr, uc_vm_t *vm,
                             uc_signal_registry_t **next)
{
	size_t capacity = curr ? curr->capacity : 4;
	size_t index = uc_signal_registry_vm_index(curr, vm);

	if (index == SIZE_MAX)
		index = uc_signal_registry_free_index(curr);

	if (index == SIZE_MAX) {
		if (!curr) {
			index = 0;
		}
		else {
			index = capacity;
			capacity = uc_signal_registry_grow(capacity);
		}
	}

	*next = uc_signal_registry_clone(curr, capacity);
	(*next)->vms[index].vm = vm;
	(*next)->vms[index].thread = pthread_self();

	return index;
}

static void
uc_signal_registry_clear_index(uc_signal_registry_t *registry, size_t index)
{
	memset(&registry->vms[index], 0, sizeof(uc_signal_vm_t));
}

static bool
uc_signal_registry_has_handler(uc_signal_registry_t *registry, int signo)
{
	size_t i;

	if (!registry)
		return false;

	for (i = 0; i < registry->capacity; i++)
		if (registry->vms[i].vm &&
		    uc_signal_set_contains(registry->vms[i].handler_mask, signo))
			return true;

	return false;
}

static void
uc_signal_lock(void)
{
	while (__atomic_exchange_n(&uc_signal_registry.lock, 1, __ATOMIC_ACQUIRE))
		sched_yield();
}

static void
uc_signal_unlock(void)
{
	__atomic_store_n(&uc_signal_registry.lock, 0, __ATOMIC_RELEASE);
}

static void
uc_signal_wait_readers(void)
{
	while (__atomic_load_n(&uc_signal_registry.readers, __ATOMIC_SEQ_CST) != 0)
		sched_yield();
}

static void
uc_signal_registry_publish(uc_signal_registry_t *curr,
                           uc_signal_registry_t *next)
{
	__atomic_store_n(&uc_signal_registry.vms, next, __ATOMIC_SEQ_CST);
	uc_signal_wait_readers();
	free(curr);
}

static bool
uc_signal_apply_disposition(uc_signal_registry_t *registry, int signo)
{
	struct sigaction sa = { 0 };
	bool has_handler = false, has_ignore = false;
	size_t i;

	for (i = 0; registry && i < registry->capacity; i++) {
		uc_vm_t *vm = registry->vms[i].vm;

		if (!vm)
			continue;

		if (uc_signal_set_contains(registry->vms[i].handler_mask, signo)) {
			has_handler = true;
			break;
		}

		if (uc_signal_set_contains(registry->vms[i].ignore_mask, signo))
			has_ignore = true;
	}

	if (has_handler)
		return true;

	/* Non-callable dispositions are coalesced process-wide state. Any VM
	 * requesting SIG_IGN makes it authoritative; SIG_DFL is the fallback
	 * when no ignore request remains. */
	if (has_ignore)
		sa.sa_handler = SIG_IGN;
	else
		sa.sa_handler = SIG_DFL;

	sa.sa_flags = SA_RESTART;
	sigemptyset(&sa.sa_mask);

	return sigaction(signo, &sa, NULL) == 0;
}

static bool
uc_signal_install_dispatcher(int sig)
{
	struct sigaction sa = { 0 };

	sa.sa_handler = uc_vm_signal_handler;
	sa.sa_flags = SA_RESTART;
	sigemptyset(&sa.sa_mask);

	return sigaction(sig, &sa, NULL) == 0;
}

/* sigaction() is process-wide. The dispatcher scans the VM slots and records
 * the coalesced "signal occurred" bit in each VM whose handler mask contains
 * the signal, waking each VM's self-pipe. It never runs ucode-level handlers
 * in signal context.
 *
 * A signal may be delivered to a thread that owns no VM. The originating
 * handler raises the signal in every subscribing VM and forwards the signal
 * with pthread_kill() to the other VM threads, so blocking system calls in
 * those threads are interrupted as well. The target handler sees the
 * per-slot forward marker and only wakes its thread; it does not raise the
 * signal again, which avoids duplicate callbacks. */
static void
uc_vm_signal_handler(int sig)
{
	int saved_errno = errno;
	uc_signal_registry_t *registry;
	pthread_t self = pthread_self();
	bool forwarded = false;
	size_t i, j;

	if (sig <= 0 || sig >= UC_SYSTEM_SIGNAL_COUNT)
		return;

	__atomic_add_fetch(&uc_signal_registry.readers, 1, __ATOMIC_SEQ_CST);
	registry = __atomic_load_n(&uc_signal_registry.vms, __ATOMIC_SEQ_CST);

	if (registry) {
		/* Detect and clear a forwarded wakeup for this thread. */
		for (i = 0; i < registry->capacity; i++) {
			uc_vm_t *vm = registry->vms[i].vm;
			uint64_t old;

			if (!vm || registry->vms[i].thread != self)
				continue;

			old = __atomic_fetch_and(
				&registry->vms[i].forward_mask[UC_SIGNAL_SET_WORD(sig)],
				~UC_SIGNAL_SET_BIT(sig), __ATOMIC_SEQ_CST);

			if (old & UC_SIGNAL_SET_BIT(sig))
				forwarded = true;
		}

		if (!forwarded) {
			/* Raise the signal in every VM subscribing to it. */
			for (i = 0; i < registry->capacity; i++) {
				uc_vm_t *vm = registry->vms[i].vm;

				if (vm && uc_signal_set_contains(registry->vms[i].handler_mask, sig))
					uc_vm_signal_raise(vm, sig);
			}

			/* Forward to every other VM thread, once per thread. */
			for (i = 0; i < registry->capacity; i++) {
				uc_vm_t *vm = registry->vms[i].vm;
				pthread_t target = registry->vms[i].thread;
				bool seen = false;

				if (!vm || target == self ||
				    !uc_signal_set_contains(registry->vms[i].handler_mask, sig))
					continue;

				for (j = 0; j < i; j++) {
					if (registry->vms[j].vm &&
					    registry->vms[j].thread == target &&
					    uc_signal_set_contains(registry->vms[j].handler_mask, sig)) {
						seen = true;
						break;
					}
				}

				if (seen)
					continue;

				for (j = 0; j < registry->capacity; j++) {
					uc_vm_t *v = registry->vms[j].vm;

					if (v && registry->vms[j].thread == target &&
					    uc_signal_set_contains(registry->vms[j].handler_mask, sig))
						__atomic_fetch_or(
							&registry->vms[j].forward_mask[UC_SIGNAL_SET_WORD(sig)],
							UC_SIGNAL_SET_BIT(sig), __ATOMIC_SEQ_CST);
				}

				pthread_kill(target, sig);
			}
		}
	}

	__atomic_sub_fetch(&uc_signal_registry.readers, 1, __ATOMIC_SEQ_CST);
	errno = saved_errno;
}

static bool
uc_vm_signal_subscribe(uc_vm_t *vm, int sig)
{
	uc_signal_registry_t *curr, *next;
	size_t index;

	uc_signal_lock();

	curr = __atomic_load_n(&uc_signal_registry.vms, __ATOMIC_SEQ_CST);

	if (!uc_signal_registry_has_handler(curr, sig) &&
	    !uc_signal_install_dispatcher(sig)) {
		uc_signal_unlock();
		return false;
	}

	index = uc_signal_registry_ensure_vm(curr, vm, &next);

	uc_signal_set_add(next->vms[index].handler_mask, sig);
	uc_signal_set_remove(next->vms[index].ignore_mask, sig);

	uc_signal_registry_publish(curr, next);

	uc_signal_unlock();

	return true;
}

static bool
uc_vm_signal_ignore_add(uc_vm_t *vm, int sig)
{
	uc_signal_registry_t *curr, *next;
	size_t index;

	uc_signal_lock();

	curr = __atomic_load_n(&uc_signal_registry.vms, __ATOMIC_SEQ_CST);

	index = uc_signal_registry_ensure_vm(curr, vm, &next);

	uc_signal_set_remove(next->vms[index].handler_mask, sig);
	uc_signal_set_add(next->vms[index].ignore_mask, sig);

	if (!uc_signal_registry_has_handler(next, sig) &&
	    !uc_signal_apply_disposition(next, sig)) {
		free(next);
		uc_signal_unlock();
		return false;
	}

	uc_signal_registry_publish(curr, next);

	uc_signal_unlock();

	return true;
}

static bool
uc_vm_signal_set_default(uc_vm_t *vm, int sig)
{
	uc_signal_registry_t *curr, *next;
	size_t index;

	uc_signal_lock();

	curr = __atomic_load_n(&uc_signal_registry.vms, __ATOMIC_SEQ_CST);

	index = uc_signal_registry_vm_index(curr, vm);

	if (index == SIZE_MAX) {
		if (!uc_signal_registry_has_handler(curr, sig))
			uc_signal_apply_disposition(curr, sig);

		uc_signal_unlock();
		return true;
	}

	next = uc_signal_registry_clone(curr, curr->capacity);

	uc_signal_set_remove(next->vms[index].handler_mask, sig);
	uc_signal_set_remove(next->vms[index].ignore_mask, sig);

	if (uc_signal_set_empty(next->vms[index].handler_mask) &&
	    uc_signal_set_empty(next->vms[index].ignore_mask))
		uc_signal_registry_clear_index(next, index);

	if (!uc_signal_registry_has_handler(next, sig) &&
	    !uc_signal_apply_disposition(next, sig)) {
		free(next);
		uc_signal_unlock();
		return false;
	}

	uc_signal_registry_publish(curr, next);

	uc_signal_unlock();

	return true;
}

static void
uc_vm_signal_remove_all(uc_vm_t *vm)
{
	uc_signal_set_declare(affected) = { 0 };
	uc_signal_registry_t *curr, *next;
	size_t index, i;

	uc_signal_lock();

	curr = __atomic_load_n(&uc_signal_registry.vms, __ATOMIC_SEQ_CST);

	index = uc_signal_registry_vm_index(curr, vm);

	if (index == SIZE_MAX) {
		uc_signal_unlock();
		return;
	}

	for (i = 0; i < UC_SIGNAL_SET_WORDS; i++)
		affected[i] = curr->vms[index].handler_mask[i] |
		              curr->vms[index].ignore_mask[i];

	next = uc_signal_registry_clone(curr, curr->capacity);
	uc_signal_registry_clear_index(next, index);

	uc_signal_registry_publish(curr, next);

	uc_signal_set_foreach(affected, sig)
		if (!uc_signal_registry_has_handler(next, sig))
			uc_signal_apply_disposition(next, sig);

	uc_signal_unlock();
}

uc_value_t *
uc_vm_signal_set_handler(uc_vm_t *vm, int sig, uc_value_t *handler)
{
	const char *str;
	bool ok = false;

	uc_vm_signal_handlers_ensure(vm);

	if (!vm->signal.handler)
		return NULL;

	if (ucv_is_callable(handler)) {
		if (!uc_vm_signal_subscribe(vm, sig))
			return NULL;

		ucv_array_set(vm->signal.handler, sig, ucv_get(handler));

		return ucv_get(handler);
	}

	if (ucv_type(handler) != UC_STRING)
		return NULL;

	str = ucv_string_get(handler);

	if (!strcmp(str, "ignore"))
		ok = uc_vm_signal_ignore_add(vm, sig);
	else if (!strcmp(str, "default"))
		ok = uc_vm_signal_set_default(vm, sig);

	if (!ok)
		return NULL;

	ucv_array_set(vm->signal.handler, sig, ucv_get(handler));

	return ucv_get(handler);
}

/* Actually wire up the self-pipe/handler array/sigaction template needed
 * for ucode-level signal() callbacks to work. Safe to call more than once
 * per VM; each VM has its own pipe and handler array. */
void
uc_vm_signal_handlers_ensure(uc_vm_t *vm)
{
	if (vm->signal.sigpipe[0] >= 0)
		return;

	if (pipe2(vm->signal.sigpipe, O_CLOEXEC | O_NONBLOCK) != 0) {
		vm->signal.sigpipe[0] = -1;
		vm->signal.sigpipe[1] = -1;
		return;
	}

	vm->signal.handler = ucv_array_new_length(vm, UC_SYSTEM_SIGNAL_COUNT);

	vm->signal.sa.sa_handler = uc_vm_signal_handler;
	vm->signal.sa.sa_flags = SA_RESTART;
	sigemptyset(&vm->signal.sa.sa_mask);
}

static void
uc_vm_signal_handlers_setup(uc_vm_t *vm)
{
	memset(&vm->signal, 0, sizeof(vm->signal));

	vm->signal.sigpipe[0] = -1;
	vm->signal.sigpipe[1] = -1;

	if (!vm->config->setup_signal_handlers)
		return;

	uc_vm_signal_handlers_ensure(vm);
}

static void
uc_vm_signal_handlers_reset(uc_vm_t *vm)
{
	size_t i;

	uc_vm_signal_remove_all(vm);

	for (i = 0; i < ARRAY_SIZE(vm->signal.sigpipe); i++) {
		if (vm->signal.sigpipe[i] > STDERR_FILENO)
			close(vm->signal.sigpipe[i]);

		vm->signal.sigpipe[i] = -1;
	}
}

void uc_vm_break_init(uc_vm_t *vm)
{
	vm->break_requested = false;
	vm->break_notifyfd[0] = -1;
	vm->break_notifyfd[1] = -1;

	if (pipe2(vm->break_notifyfd, O_CLOEXEC | O_NONBLOCK) == 0) {
		/* pipe created successfully */
	}
}

void uc_vm_break_cleanup(uc_vm_t *vm)
{
	for (size_t i = 0; i < ARRAY_SIZE(vm->break_notifyfd); i++) {
		if (vm->break_notifyfd[i] > STDERR_FILENO)
			close(vm->break_notifyfd[i]);
		vm->break_notifyfd[i] = -1;
	}
}

void uc_vm_init(uc_vm_t *vm, uc_parse_config_t *config)
{
	vm->exception.type = EXCEPTION_NONE;
	vm->exception.message = NULL;

	vm->config = config ? config : &uc_default_parse_config;

	vm->open_upvals = NULL;

	vm->values.prev = &vm->values;
	vm->values.next = &vm->values;

	vm->strbuf = NULL;

	vm->output = stdout;

	uc_vm_reset_stack(vm);

	uc_vm_alloc_global_scope(vm);

	uc_vm_exception_handler_set(vm, uc_vm_output_exception);

	uc_vm_trace_set(vm, 0);

	uc_vm_signal_handlers_setup(vm);

	uc_vm_break_init(vm);
}

void uc_vm_free(uc_vm_t *vm)
{
	uc_upvalref_t *ref;
	size_t i;

	uc_vm_signal_handlers_reset(vm);

	uc_vm_break_cleanup(vm);

	ucv_put(vm->exception.stacktrace);
	free(vm->exception.message);

	while (vm->open_upvals) {
		ref = vm->open_upvals->next;
		ucv_put(&vm->open_upvals->header);
		vm->open_upvals = ref;
	}

	/* Resource type prototypes are part of the VM value pool, so release the
	 * restype refs before the final GC; any references still held by
	 * GC-managed values are dropped by ucv_freeall() itself. */
	for (i = 0; i < vm->restypes.count; i++)
		ucv_put(vm->restypes.entries[i]->proto);

	uc_vm_reset_callframes(vm, 0);
	uc_vm_reset_stack(vm);
	uc_vector_clear(&vm->stack);
	uc_vector_clear(&vm->callframes);

	printbuf_free(vm->strbuf);

	ucv_freeall(vm);

	for (i = 0; i < vm->restypes.count; i++)
		free(vm->restypes.entries[i]);

	uc_vector_clear(&vm->restypes);

	for (i = 0; i < vm->breakpoints.count; i++)
		free(vm->breakpoints.entries[i]);

	uc_vector_clear(&vm->breakpoints);
}

static uc_chunk_t *
uc_vm_frame_chunk(uc_callframe_t *frame)
{
	return frame->closure ? &frame->closure->function->chunk : NULL;
}

static uc_program_t *
uc_vm_frame_program(uc_callframe_t *frame)
{
	return frame->closure ? frame->closure->function->program : NULL;
}

static uc_source_t *
uc_vm_frame_source(uc_callframe_t *frame)
{
	return frame->closure ? uc_program_function_source(frame->closure->function) : NULL;
}

static uc_callframe_t *
uc_vm_current_frame(uc_vm_t *vm)
{
	return uc_vector_last(&vm->callframes);
}

static uc_program_t *
uc_vm_current_program(uc_vm_t *vm)
{
	return uc_vm_frame_program(uc_vm_current_frame(vm));
}

static uc_vm_insn_t
uc_vm_decode_insn(uc_vm_t *vm, uc_callframe_t *frame, uc_chunk_t *chunk)
{
	uc_vm_insn_t insn;
	int8_t argtype;

#ifndef NDEBUG
	uint8_t *end = chunk->entries + chunk->count;
#endif

	assert(frame->ip < end);

	for (size_t i = 0; i < vm->breakpoints.count; i++) {
		uc_breakpoint_t *bk = vm->breakpoints.entries[i];

		if (bk != NULL && (bk->ip == NULL || bk->ip == frame->ip))
			bk->cb(vm, bk);
	}

	insn = frame->ip[0];
	frame->ip++;

	argtype = uc_vm_insn_argtype(insn);

	assert(frame->ip + abs(argtype) <= end);

	switch (argtype) {
	case 0:
		break;

	case -4:
		vm->arg.s32 = (
			frame->ip[0] * 0x1000000UL +
			frame->ip[1] * 0x10000UL +
			frame->ip[2] * 0x100UL +
			frame->ip[3]
		) - 0x7fffffff;
		frame->ip += 4;
		break;

	case 1:
		vm->arg.u8 = frame->ip[0];
		frame->ip++;
		break;

	case 2:
		vm->arg.u16 = (
			frame->ip[0] * 0x100 +
			frame->ip[1]
		);
		frame->ip += 2;
		break;

	case 4:
		vm->arg.u32 = (
			frame->ip[0] * 0x1000000UL +
			frame->ip[1] * 0x10000UL +
			frame->ip[2] * 0x100UL +
			frame->ip[3]
		);
		frame->ip += 4;
		break;

	default:
		fprintf(stderr, "Unhandled operand format: %" PRId8 "\n", argtype);
		abort();
	}

	return insn;
}


static char *
uc_vm_format_val(uc_vm_t *vm, uc_value_t *val)
{
	if (!vm->strbuf)
		vm->strbuf = xprintbuf_new();
	else
		printbuf_reset(vm->strbuf);

	ucv_to_stringbuf(NULL, vm->strbuf, val, true);

	if (printbuf_length(vm->strbuf) >= 64) {
		printbuf_memset(vm->strbuf, 60, '.', 3);
		printbuf_memset(vm->strbuf, 63, 0, 1);
	}

	return vm->strbuf->buf;
}

static void
uc_vm_frame_dump(uc_vm_t *vm, uc_callframe_t *frame)
{
	uc_chunk_t *chunk = uc_vm_frame_chunk(frame);
	uc_function_t *function;
	uc_closure_t *closure;
	uc_upvalref_t *ref;
	uc_value_t *v;
	size_t i;

	fprintf(stderr, "  [*] CALLFRAME[%zx]\n",
		frame - vm->callframes.entries);

	fprintf(stderr, "   |- stackframe %zu/%zu\n",
		frame->stackframe, vm->stack.count);

	fprintf(stderr, "   |- ctx %s\n",
		uc_vm_format_val(vm, frame->ctx));

	if (frame->tco)
		fprintf(stderr, "   |- tailcall (%u callframes omitted)\n",
			frame->tco);

	if (chunk) {
		closure = frame->closure;
		function = closure->function;

		fprintf(stderr, "   `- %zu upvalues\n",
			function->nupvals);

		for (i = 0; i < function->nupvals; i++) {
			ref = closure->upvals[i];
			v = uc_chunk_debug_get_variable(chunk, 0, i, true);

			fprintf(stderr, "     [%zu] <%p> %s ",
				i, (void *)ref, uc_vm_format_val(vm, v));

			if (!ref) {
				fprintf(stderr, "{unresolved}\n");
			}
			else if (ref->closed) {
				fprintf(stderr, "{closed} %s\n",
					uc_vm_format_val(vm, ref->value));
			}
			else {
				fprintf(stderr, "{open[%zu]} %s\n",
					ref->slot,
					uc_vm_format_val(vm, vm->stack.entries[ref->slot]));
			}

			ucv_put(v);
		}
	}
}

static uc_value_t *
uc_vm_resolve_upval(uc_vm_t *vm, uc_value_t *value)
{
	uc_upvalref_t *ref;
	uc_value_t *rv;

#ifdef __clang_analyzer__
	/* Clang static analyzer does not understand that ucv_type(NULL) can't
	 * possibly yield UC_UPVALUE. Nudge it. */
	if (value != NULL && ucv_type(value) == UC_UPVALUE)
#else
	if (ucv_type(value) == UC_UPVALUE)
#endif
	{
		ref = ucv_as_upvalue(value);

		if (ref->closed)
			rv = ucv_get(ref->value);
		else
			rv = ucv_get(vm->stack.entries[ref->slot]);

		ucv_put(value);

		return rv;
	}

	return value;
}

void
uc_vm_stack_push(uc_vm_t *vm, uc_value_t *value)
{
	uc_vector_push(&vm->stack, uc_vm_resolve_upval(vm, value));

	if (vm->trace) {
		fprintf(stderr, "  [+%zd] %s\n",
			vm->stack.count - 1,
			uc_vm_format_val(vm, vm->stack.entries[vm->stack.count - 1]));
	}
}

uc_value_t *
uc_vm_stack_pop(uc_vm_t *vm)
{
	uc_value_t *rv;

	vm->stack.count--;
	rv = vm->stack.entries[vm->stack.count];
	vm->stack.entries[vm->stack.count] = NULL;

	if (vm->trace) {
		fprintf(stderr, "  [-%zd] %s\n",
			vm->stack.count,
			uc_vm_format_val(vm, rv));
	}

	return rv;
}

uc_value_t *
uc_vm_stack_peek(uc_vm_t *vm, size_t offset)
{
	if (offset >= vm->stack.count)
		return NULL;

	return vm->stack.entries[vm->stack.count + (-1 - offset)];
}

static void
uc_vm_stack_drop(uc_vm_t *vm, size_t count)
{
	/* never drop more entries than the stack holds */
	if (count > vm->stack.count)
		count = vm->stack.count;

	while (count-- > 0)
		ucv_put(uc_vm_stack_pop(vm));
}

static void
uc_vm_stack_set(uc_vm_t *vm, size_t offset, uc_value_t *value)
{
	if (vm->trace) {
		fprintf(stderr, "  [!%zu] %s\n",
			offset,
			uc_vm_format_val(vm, value));
	}

	ucv_put(vm->stack.entries[offset]);
	vm->stack.entries[offset] = value;
}

static void
uc_vm_call_native(uc_vm_t *vm, uc_value_t *ctx, uc_cfunction_t *fptr, bool mcall, size_t nargs)
{
	uc_value_t *res = NULL;
	uc_callframe_t *frame;

	/* add new callframe */
	frame = uc_vector_push(&vm->callframes, {
		.stackframe = vm->stack.count - nargs - 1,
		.cfunction = fptr,
		.closure = NULL,
		.ctx = ctx,
		.mcall = mcall
	});

	if (vm->trace)
		uc_vm_frame_dump(vm, frame);

	res = fptr->cfn(vm, nargs);

	ucv_put(uc_vm_callframe_pop(vm));

	/* push return value */
	if (!vm->exception.type)
		uc_vm_stack_push(vm, res);
	else
		ucv_put(res);
}

/* The exports of the modules that a program links statically belong to the
 * closure of its entry function that runs them, and live as long as that
 * closure. An exported function holds the program, so exports that the program
 * owned itself would keep the program alive. */
static bool
uc_vm_closure_is_entry(uc_closure_t *closure)
{
	uc_function_t *function = closure->function;

	return function->program->functions.prev == &function->progref;
}

static void
uc_vm_run_begin(uc_closure_t *closure, bool keep)
{
	if (uc_vm_closure_is_entry(closure))
		uc_vector_push(&closure->function->program->runs, { .closure = closure, .keep = keep });
}

static void
uc_vm_run_end(uc_closure_t *closure)
{
	if (uc_vm_closure_is_entry(closure))
		uc_vector_pop(&closure->function->program->runs);
}

typedef char uc_vm_main_key_t[sizeof(UC_PROGRAM_MAIN_KEY) + sizeof("0x") + 2 * sizeof(void *)];

static const char *
uc_vm_main_key(uc_program_t *program, uc_vm_main_key_t key)
{
	snprintf(key, sizeof(uc_vm_main_key_t), UC_PROGRAM_MAIN_KEY "%p", (void *)program);

	return key;
}

/* The caller of uc_vm_execute() holds the program only. Keep the closure that
 * runs in the registry once it has module instances, so that a later execution
 * in this VM runs the same closure and finds them. */
static void
uc_vm_main_keep(uc_vm_t *vm, uc_program_t *program, uc_program_run_t *run)
{
	uc_vm_main_key_t key;

	if (!run->keep)
		return;

	run->keep = false;
	uc_vm_registry_set(vm, uc_vm_main_key(program, key), ucv_get(&run->closure->header));
}

static uc_modexports_t *
uc_vm_run_exports(uc_program_t *program, uc_program_run_t *run, bool create)
{
	uc_export_instance_t *instance;

	if (!run)
		return NULL;

	instance = uc_program_instance_get(program, run->closure, create);

	return instance ? &instance->exports : NULL;
}

/* Replaces the current call frame by an invocation frame for the given closure,
 * reusing the stack slots formerly occupied by the current frame.
 *
 * Since neither the call frame vector nor the value stack grow when invoking the
 * callee, this allows unbounded tail recursion.
 *
 * On entry, the stack holds the invoked function value and its arguments at the
 * top, optionally preceded by the receiver value of a method invocation. */
static void
uc_vm_frame_reinit(uc_vm_t *vm, uc_closure_t *closure, uc_value_t *ctx,
                   bool mcall, size_t nargs)
{
	size_t i, blocksrc, blockdst, blocklen, blockofs;
	uc_callframe_t *frame = uc_vm_current_frame(vm);
	uc_value_t *oldclosure, *oldctx, *val;

	/* the slot the invoking code expects the eventual return value at, which is
	 * the slot of the current frame's function value, or - for method calls - of
	 * the receiver value immediately below it */
	blockdst = frame->stackframe - (frame->mcall ? 1 : 0);

	/* number of stack slots occupied by the receiver, function and arguments */
	blocklen = nargs + 1 + (mcall ? 1 : 0);

	/* slot of the invoked function value, or of the receiver value preceding it */
	blocksrc = vm->stack.count - blocklen;

	/* the value block is relocated towards the start of the stack, so the slots
	 * it occupies are always read before being overwritten */
	blockofs = blocksrc - blockdst;

	/* close upvalues referring to the current frame's stack slots before overwriting them */
	uc_vm_close_upvals(vm, frame->stackframe);

	/* remember the value references owned by the current frame */
	oldclosure = frame->closure ? &frame->closure->header : NULL;
	oldctx = frame->ctx;

	/* move receiver, function value and arguments down into the slots of the frame
	 * being replaced, releasing the local variable, temporary and receiver values
	 * formerly held by them and clearing stale slots left above the new frame */
	for (i = blockdst; i < vm->stack.count; i++) {
		val = (i - blockdst < blocklen) ? vm->stack.entries[i + blockofs] : NULL;

		/* the slot holds a value owned by the current frame unless it is part of
		 * the value block being relocated */
		if (i < blocksrc)
			ucv_put(vm->stack.entries[i]);

		vm->stack.entries[i] = val;
	}

	vm->stack.count = blockdst + blocklen;

	/* reinitialize the call frame in place; the receiver value of a method call
	 * occupies the slot below the invoked function value. the tco counter records
	 * that this frame replaced the tail calling one, so stack traces can indicate
	 * the collapsed frames */
	if (frame->closure)
		uc_vm_run_end(frame->closure);

	uc_vm_run_begin(closure, false);

	frame->stackframe = blockdst + (mcall ? 1 : 0);
	frame->cfunction = NULL;
	frame->closure = closure;
	frame->ctx = ctx;
	frame->ip = closure->function->chunk.entries;
	frame->mcall = mcall;
	frame->strict = closure->function->strict;

	/* saturate rather than wrap, so the count stays a valid (if capped) number
	 * of omitted frames */
	if (frame->tco < 0xffff)
		frame->tco++;

	if (vm->trace)
		uc_vm_frame_dump(vm, frame);

	/* release the references formerly owned by the current frame */
	ucv_put(oldclosure);
	ucv_put(oldctx);
}

/* Returns the expression invoked by the call that the instruction the VM is
 * about to execute belongs to, or NULL if it cannot be determined. The result
 * is meant for error messages describing a failed call, and must be
 * released using free(). */
static char *
uc_vm_callee_expr(uc_vm_t *vm)
{
	uc_function_t *function;
	uc_callframe_t *frame;
	size_t insn;

	/* the topmost frame is the one performing the failing call; if it belongs
	 * to a native function, the call did not originate from source code */
	if (vm->callframes.count == 0)
		return NULL;

	frame = &vm->callframes.entries[vm->callframes.count - 1];

	if (!frame->closure)
		return NULL;

	function = frame->closure->function;
	insn = (frame->ip - uc_vm_frame_chunk(frame)->entries) - 1;

	/* a call instruction refers to the closing parenthesis of the arguments
	 * passed to it */
	return uc_source_callee_expr(uc_program_function_source(function),
	                             uc_program_function_srcpos(function, insn));
}

/* The arguments stay on the stack below their expansion, where the GC sees
 * them when a tostring method runs. `idx` counts from the last argument. */
static uc_value_t *
uc_vm_spread_arg(uc_vm_t *vm, size_t base, size_t nargs, size_t idx)
{
	return vm->stack.entries[base + nargs - 1 - idx];
}

static bool
uc_vm_spread_push(uc_vm_t *vm, size_t base, size_t nargs, size_t from, size_t spread)
{
	uc_value_t *arg;
	size_t j;
	char *s;

	for (j = from; j > spread + 1UL; j--)
		uc_vm_stack_push(vm, ucv_get(uc_vm_spread_arg(vm, base, nargs, j - 1)));

	arg = uc_vm_spread_arg(vm, base, nargs, spread);

	if (ucv_type(arg) != UC_ARRAY) {
		s = ucv_to_string(vm, arg);
		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "(%s) is not iterable", s);
		free(s);

		return false;
	}

	for (j = 0; j < ucv_array_length(arg); j++)
		uc_vm_stack_push(vm, ucv_get(ucv_array_get(arg, j)));

	return true;
}

static void
uc_vm_spread_finish(uc_vm_t *vm, size_t base, size_t nargs, size_t from)
{
	size_t i, count;

	for (i = from; i > 0; i--)
		uc_vm_stack_push(vm, ucv_get(uc_vm_spread_arg(vm, base, nargs, i - 1)));

	for (i = 0; i < nargs; i++)
		ucv_put(vm->stack.entries[base + i]);

	count = vm->stack.count - base - nargs;
	memmove(&vm->stack.entries[base], &vm->stack.entries[base + nargs],
	        count * sizeof(vm->stack.entries[0]));
	vm->stack.count = base + count;
}

static bool
uc_vm_call_function(uc_vm_t *vm, uc_value_t *ctx, uc_value_t *fno, bool mcall,
                   size_t argspec, bool tail)
{
	size_t i, stackoff, nargs = argspec & 0xffff;
	size_t nspreads = (argspec >> 16) & 0x7fff;
	uc_callframe_t *frame = NULL;
	uc_function_t *function;
	uc_closure_t *closure;
	uc_value_t *ellip;
	uint16_t slot, tmp;

	/* a tail invocation reuses the current frame, so it never grows the stack */
	if (!tail && vm->callframes.count >= 1000) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "Too much recursion");
		ucv_put(ctx);
		ucv_put(fno);

		return false;
	}

	stackoff = vm->stack.count - nargs - 1;

	/* argument list contains spread operations, we need to reshuffle the stack */
	if (nspreads > 0) {
		frame = uc_vm_current_frame(vm);

		/* for each spread value index ... */
		for (i = 0, slot = nargs; i < nspreads; i++) {
			/* decode stack depth value */
			tmp = frame->ip[0] * 0x100 + frame->ip[1];
			frame->ip += 2;

			if (tmp >= slot) {
				uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "spread index out of range");
				ucv_put(ctx);
				ucv_put(fno);

				return false;
			}

			if (!uc_vm_spread_push(vm, stackoff + 1, nargs, slot, tmp)) {
				ucv_put(ctx);
				ucv_put(fno);

				return false;
			}

			slot = tmp;
		}

		uc_vm_spread_finish(vm, stackoff + 1, nargs, slot);

		/* update arg count */
		nargs = vm->stack.count - stackoff - 1;
	}

	/* __call__ dispatch: if fno is not itself callable (not a closure or
	 * cfunction) but carries a __call__ metamethod somewhere in its prototype
	 * chain, invoke that method with the instance as `this`. The instance
	 * becomes the new ctx; the original ctx (if any) is discarded. The tail
	 * flag is preserved so `return foo()` still TCOs through the dispatch. */
	if (ucv_type(fno) != UC_CFUNCTION && ucv_type(fno) != UC_CLOSURE) {
		uc_value_t *meta = ucv_metamethod_lookup(fno, "__call__");

		if (ucv_is_callable(meta)) {
			ucv_put(ctx);

			/* the instance becomes `this` and is invoked in place of the
			 * __call__ method, so hand the reference to ctx over */
			ctx = fno;
			fno = ucv_get(meta);
		}
	}

	/* is a native function; such functions are always invoked in a fresh frame,
	 * even when requested as tail call, since the foreign code may rely on the
	 * stack layout of an ordinary invocation */
	if (ucv_type(fno) == UC_CFUNCTION) {
		uc_vm_call_native(vm, ctx, ucv_as_cfunction(fno), mcall, nargs);

		return true;
	}

	if (ucv_type(fno) != UC_CLOSURE) {
		/* name the invoked expression where it can be recovered from the source,
		 * and render the value it held as JSON, so that the message identifies
		 * both the offending expression and the value that was not a function;
		 * a NULL vm skips __tostring__ dispatch, so describing the value has no
		 * side effects */
		char *callee = uc_vm_callee_expr(vm);
		char *hint = ucv_to_jsonstring(NULL, fno);
		size_t hlen = strlen(hint);

		if (hlen > UC_VALUE_HINT_MAXLEN)
			memcpy(hint + UC_VALUE_HINT_MAXLEN - 3, "...", 4);

		if (callee)
			uc_vm_raise_exception(vm, EXCEPTION_TYPE, "`%s` is not a function, got %s instead", callee, hint);
		else
			uc_vm_raise_exception(vm, EXCEPTION_TYPE, "left-hand side is not a function, got %s instead", hint);

		free(callee);
		free(hint);
		ucv_put(ctx);
		ucv_put(fno);

		return false;
	}

	closure = ucv_as_closure(fno);
	function = closure->function;

	/* fewer arguments on stack than function expects => pad */
	if (nargs < function->nargs) {
		for (i = nargs; i < function->nargs; i++) {
			if (function->vararg && (i + 1) == function->nargs)
				uc_vm_stack_push(vm, ucv_array_new_length(vm, 0));
			else
				uc_vm_stack_push(vm, NULL);
		}
	}

	/* more arguments on stack than function expects... */
	else if (nargs > function->nargs - function->vararg) {
		/* is a vararg function => pass excess args as array */
		if (function->vararg) {
			ellip = ucv_array_new_length(vm, nargs - (function->nargs - 1));

			for (i = function->nargs; i <= nargs; i++)
				ucv_array_push(ellip, uc_vm_stack_peek(vm, nargs - i));

			for (i = function->nargs; i <= nargs; i++)
				uc_vm_stack_pop(vm);

			uc_vm_stack_push(vm, ellip);
		}

		/* static amount of args => drop excess values */
		else {
			for (i = function->nargs; i < nargs; i++)
				ucv_put(uc_vm_stack_pop(vm));
		}
	}

	/* tail call: reuse the current call frame instead of pushing a new one. The
	 * number of values above the invoked function may differ from the encoded
	 * argument count due to spread operations or excess argument handling */
	if (tail) {
		uc_vm_frame_reinit(vm, closure, ctx, mcall, vm->stack.count - stackoff - 1);

		return true;
	}

	frame = uc_vector_push(&vm->callframes, {
		.stackframe = stackoff,
		.cfunction = NULL,
		.closure = closure,
		.ctx = ctx,
		.ip = function->chunk.entries,
		.mcall = mcall,
		.strict = function->strict
	});

	uc_vm_run_begin(closure, false);

	if (vm->trace)
		uc_vm_frame_dump(vm, frame);

	return true;
}

static uc_source_t *last_source = NULL;
static size_t last_srcpos = 0;

static void
uc_dump_insn(uc_vm_t *vm, uint8_t *pos, uc_vm_insn_t insn)
{
	uc_callframe_t *frame = uc_vm_current_frame(vm);
	uc_chunk_t *chunk = uc_vm_frame_chunk(frame);
	uc_stringbuf_t *buf = NULL;
	uc_value_t *cnst = NULL;
	uc_source_t *source;
	int8_t argtype;
	size_t srcpos;

	srcpos = uc_program_function_srcpos(frame->closure->function, pos - chunk->entries);
	source = uc_vm_frame_source(frame);

	if (last_srcpos == 0 || last_source != source || srcpos != last_srcpos) {
		buf = xprintbuf_new();

		uc_source_context_format(buf, source, srcpos, true);
		fwrite(buf->buf, 1, printbuf_length(buf), stderr);
		printbuf_free(buf);

		last_source = source;
		last_srcpos = srcpos;
	}

	fprintf(stderr, "%08zx  %s", pos - chunk->entries,
		uc_vm_insn_to_name(insn));

	argtype = uc_vm_insn_to_argtype(insn);

	switch (argtype) {
	case 0:
		break;

	case -1:
		fprintf(stderr, " {%s%hhd}", vm->arg.s8 < 0 ? "" : "+", vm->arg.s8);
		break;

	case -2:
		fprintf(stderr, " {%c0x%hx}",
			vm->arg.s16 < 0 ? '-' : '+',
			(uint16_t)(vm->arg.s16 < 0 ? -vm->arg.s16 : vm->arg.s16));
		break;

	case -4:
		fprintf(stderr, " {%c0x%x}",
			vm->arg.s32 < 0 ? '-' : '+',
			(uint32_t)(vm->arg.s32 < 0 ? -vm->arg.s32 : vm->arg.s32));
		break;

	case 1:
		fprintf(stderr, " {%hhu}", vm->arg.u8);
		break;

	case 2:
		fprintf(stderr, " {0x%hx}", vm->arg.u16);
		break;

	case 4:
		fprintf(stderr, " {0x%x}", vm->arg.u32);
		break;

	default:
		fprintf(stderr, " (unknown operand format: %" PRId8 ")", argtype);
		break;
	}

	switch (insn) {
	case I_LOAD:
	case I_LVAR:
	case I_SVAR:
		cnst = uc_program_get_constant(uc_vm_frame_program(uc_vector_last(&vm->callframes)), vm->arg.u32);

		fprintf(stderr, "\t; %s",
			cnst ? uc_vm_format_val(vm, cnst) : "(?)");

		ucv_put(cnst);
		break;

	case I_LLOC:
	case I_LUPV:
	case I_SLOC:
	case I_SUPV:
		cnst = uc_chunk_debug_get_variable(chunk, pos - chunk->entries, vm->arg.u32, (insn == I_LUPV || insn == I_SUPV));

		fprintf(stderr, "\t; %s",
			cnst ? uc_vm_format_val(vm, cnst) : "(?)");

		ucv_put(cnst);
		break;

	case I_ULOC:
	case I_UUPV:
		cnst = uc_chunk_debug_get_variable(chunk, pos - chunk->entries, vm->arg.u32 & 0x00ffffff, (insn == I_UUPV));
		/* fall through */

	case I_UVAR:
		if (!cnst)
			cnst = uc_program_get_constant(uc_vm_frame_program(uc_vector_last(&vm->callframes)), vm->arg.u32 & 0x00ffffff);

		fprintf(stderr, "\t; %s (%s)",
			cnst ? uc_vm_format_val(vm, cnst) : "(?)",
			uc_vm_insn_to_name(vm->arg.u32 >> 24));

		ucv_put(cnst);
		break;

	case I_UVAL:
		fprintf(stderr, "\t; (%s)", uc_vm_insn_to_name(vm->arg.u8));
		break;

	case I_STCALL: {
		/* the operand packs the callee's uc_stdlib_functions[] slot in its
		 * upper half, the argument count in the lower one */
		const char *name = uc_stdlib_function_name_by_slot(vm->arg.u32 >> 16);

		fprintf(stderr, "\t; %s", name ? name : "(?)");
		break;
	}

	default:
		break;
	}

	fprintf(stderr, "\n");
}

static uc_value_t *
uc_vm_exception_tostring(uc_vm_t *vm, size_t nargs)
{
	uc_callframe_t *frame = uc_vm_current_frame(vm);
	uc_value_t *message = ucv_object_get(frame->ctx, "message", NULL);

	return message ? ucv_get(message) : ucv_string_new("Exception");
}

uc_value_t *
uc_vm_exception_object(uc_vm_t *vm)
{
	uc_exception_type_t type = vm->exception.type;
	const char *message = vm->exception.message;
	uc_value_t *stacktrace = vm->exception.stacktrace;
	uc_value_t *exception_prototype = uc_vm_registry_get(vm, "vm.exception.proto");
	uc_value_t *exo;

	if (exception_prototype == NULL) {
		exception_prototype = ucv_object_new(vm);

		ucv_object_add(exception_prototype, "tostring",
			ucv_cfunction_new("tostring", uc_vm_exception_tostring));

		uc_vm_registry_set(vm, "vm.exception.proto", exception_prototype);
	}

	exo = ucv_object_new(vm);

	ucv_object_add(exo, "type", ucv_string_new(exception_type_strings[type]));
	ucv_object_add(exo, "message", ucv_string_new(message));
	ucv_object_add(exo, "stacktrace", ucv_get(stacktrace));

	ucv_prototype_set(exo, ucv_get(exception_prototype));

	return exo;
}

static void
uc_vm_clear_exception(uc_vm_t *vm)
{
	vm->exception.type = EXCEPTION_NONE;

	ucv_put(vm->exception.stacktrace);
	vm->exception.stacktrace = NULL;

	free(vm->exception.message);
	vm->exception.message = NULL;
}

/* Well-known sentinel `uc_breakpoint_t.ip` value identifying the dedicated
 * "break on uncaught exception" system breakpoint (see debug.c's BK_UNCAUGHT).
 * It deliberately isn't a real bytecode address, so the ordinary
 * ip-matching breakpoint dispatch in uc_vm_decode_insn() - which walks
 * vm->breakpoints on every single instruction - never fires it by
 * accident; it is only ever invoked explicitly, from the exception label in
 * uc_vm_execute_chunk() below, at the one moment it actually applies. */
static uint8_t uc_breakpoint_uncaught_exception_storage;
uint8_t *const UC_BREAKPOINT_UNCAUGHT_EXCEPTION =
	&uc_breakpoint_uncaught_exception_storage;

/* An instruction that raised lies before the instruction pointer. A signal
 * handler raises `between` two instructions, in the range of the second. */
static uc_ehrange_t *
uc_vm_frame_ehrange(uc_callframe_t *frame, bool between)
{
	uc_chunk_t *chunk = uc_vm_frame_chunk(frame);
	size_t off = frame->ip - chunk->entries;
	size_t i;

	if (!between && off == 0)
		return NULL;

	if (!between)
		off--;

	for (i = 0; i < chunk->ehranges.count; i++)
		if (off >= chunk->ehranges.entries[i].from &&
		    off < chunk->ehranges.entries[i].to)
			return &chunk->ehranges.entries[i];

	return NULL;
}

/* Non-destructively predict whether uc_vm_handle_exception()'s real unwind
 * loop (below) would find a handler for the currently raised exception
 * anywhere between the current callframe and `caller` (the frame depth this
 * uc_vm_execute_chunk() invocation was entered at - the same boundary its
 * own unwind loop stops at). Mirrors that loop's exact stopping conditions
 * (a native callframe, or reaching `caller`) but only inspects state; nops
 * of the stack/exception state, jumping ip. Used to decide whether to break
 * into the debugger *before* unwinding starts, while the original throwing
 * frame - locals, exact position - is still fully intact, since once
 * uc_vm_handle_exception() starts really popping frames that's gone. */
static bool
uc_vm_exception_would_be_caught(uc_vm_t *vm, size_t caller, bool between)
{
	for (size_t i = vm->callframes.count; i > caller; i--, between = false) {
		uc_callframe_t *frame = &vm->callframes.entries[i - 1];

		if (!frame->closure)
			return false;

		if (uc_vm_frame_ehrange(frame, between))
			return true;
	}

	return false;
}

static bool
uc_vm_handle_exception(uc_vm_t *vm, bool between)
{
	uc_callframe_t *frame = NULL;
	uc_chunk_t *chunk = NULL;
	uc_ehrange_t *range;
	uc_value_t *exo;
	size_t slot;

	if (vm->callframes.count)
		frame = uc_vm_current_frame(vm);

	if (!frame || !frame->closure)
		return false;

	chunk = uc_vm_frame_chunk(frame);
	range = uc_vm_frame_ehrange(frame, between);

	if (!range)
		return false;

	/* a closure may hold a variable of the block that the unwind drops */
	slot = frame->stackframe + range->slot;
	uc_vm_close_upvals(vm, slot);

	while (vm->stack.count > slot)
		ucv_put(uc_vm_stack_pop(vm));

	/* prepare exception object and expose it to user handler code */
	exo = uc_vm_exception_object(vm);

	uc_vm_stack_push(vm, exo);

	/* reset exception information */
	uc_vm_clear_exception(vm);

	/* jump to exception handler */
	if (range->target >= chunk->count) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "jump target out of range");
		return false;
	}

	frame->ip = chunk->entries + range->target;

	return true;
}

/* Adds the line and byte column of the source position `off` to `object`, under
 * the keys `linekey` and `bytekey`. */
static void
uc_vm_stacktrace_add_position(uc_value_t *object, uc_source_t *source, size_t off,
                             const char *linekey, const char *bytekey)
{
	size_t pos = off;

	ucv_object_add(object, linekey, ucv_int64_new(uc_source_get_line(source, &pos)));
	ucv_object_add(object, bytekey, ucv_int64_new(pos));
}

/* Adds the bounds of the statement enclosing instruction `off` of `function`,
 * so that consumers rendering a stacktrace can highlight the whole statement
 * rather than only the failing position. */
static void
uc_vm_stacktrace_add_statement(uc_vm_t *vm, uc_value_t *entry, uc_function_t *function, size_t off)
{
	uc_source_t *source = uc_program_function_source(function);
	size_t startoff, endoff;
	uc_value_t *statement;

	if (!uc_program_function_stmt_bounds(function, off, &startoff, &endoff))
		return;

	statement = ucv_object_new(vm);

	uc_vm_stacktrace_add_position(statement, source, startoff, "line", "byte");
	uc_vm_stacktrace_add_position(statement, source, endoff, "endline", "endbyte");

	ucv_object_add(entry, "statement", statement);
}

static uc_value_t *
uc_vm_capture_stacktrace(uc_vm_t *vm, size_t i)
{
	uc_value_t *stacktrace, *entry, *last = NULL;
	uc_function_t *function;
	uc_callframe_t *frame;
	uc_source_t *source;
	size_t off, srcpos;
	char *name;

	stacktrace = ucv_array_new(vm);

	for (; i > 0; i--) {
		frame = &vm->callframes.entries[i - 1];
		entry = ucv_object_new(vm);

		if (frame->closure) {
			function = frame->closure->function;
			source = uc_program_function_source(function);

			off = (frame->ip - uc_vm_frame_chunk(frame)->entries) - 1;
			srcpos = uc_program_function_srcpos(function, off);

			ucv_object_add(entry, "filename", ucv_string_new(source->filename));
			uc_vm_stacktrace_add_position(entry, source, srcpos, "line", "byte");

			uc_vm_stacktrace_add_statement(vm, entry, function, off);
		}

		if (i > 1) {
			if (frame->closure) {
				if (frame->closure->function->name[0])
					name = frame->closure->function->name;
				else if (frame->closure->is_arrow)
					name = "[arrow function]";
				else
					name = "[anonymous function]";
			}
			else {
				name = frame->cfunction->name;
			}

			ucv_object_add(entry, "function", ucv_string_new(name));
		}

		/* record the number of call frames collapsed into this one by tail call
		 * optimization, so consumers can indicate the missing frames */
		if (frame->tco)
			ucv_object_add(entry, "tco", ucv_int64_new(frame->tco));

		if (!ucv_is_equal(last, entry)) {
			ucv_array_push(stacktrace, entry);
			last = entry;
		}
		else {
			ucv_put(entry);
		}
	}

	return stacktrace;
}

static uc_value_t *
uc_vm_get_error_context(uc_vm_t *vm)
{
	size_t offset, insn, i, byte, line, startoff = 0, endoff = 0;
	uc_value_t *stacktrace;
	uc_callframe_t *frame;
	uc_stringbuf_t *buf;
	uc_chunk_t *chunk;

	if (vm->callframes.count == 0)
		return NULL;

	/* skip to first non-native function call frame */
	for (i = vm->callframes.count; i > 1; i--)
		if (vm->callframes.entries[i - 1].closure)
			break;

	frame = &vm->callframes.entries[i - 1];

	if (!frame->closure)
		return NULL;

	chunk = uc_vm_frame_chunk(frame);
	insn = (frame->ip - chunk->entries) - 1;
	offset = uc_program_function_srcpos(frame->closure->function, insn);
	stacktrace = uc_vm_capture_stacktrace(vm, i);

	buf = ucv_stringbuf_new();

	byte = offset;
	line = uc_source_get_line(uc_program_function_source(frame->closure->function), &byte);

	if (line) {
		/* underline the statement the failing instruction belongs to, where one
		 * can be resolved, rather than only marking that instruction */
		uc_program_function_stmt_bounds(frame->closure->function, insn, &startoff, &endoff);

		uc_error_context_format(buf, uc_vm_frame_source(frame), stacktrace,
			startoff, endoff, offset);
	}
	else if (frame->ip != chunk->entries)
		ucv_stringbuf_printf(buf, "At instruction %zu", (frame->ip - chunk->entries) - 1);
	else
		ucv_stringbuf_append(buf, "At start of program");

	ucv_object_add(ucv_array_get(stacktrace, 0), "context", ucv_stringbuf_finish(buf));

	return stacktrace;
}

/* An exit ends every active invocation: it stays pending until the C
 * functions that go on after a failed uc_vm_call() returned. */
static bool
uc_vm_exit_pending(uc_vm_t *vm)
{
	return vm->exception.type == EXCEPTION_EXIT && vm->callframes.count > 0;
}

void __attribute__((format(printf, 3, 0)))
uc_vm_raise_exception(uc_vm_t *vm, uc_exception_type_t type, const char *fmt, ...)
{
	va_list ap;

	if (uc_vm_exit_pending(vm))
		return;

	vm->exception.type = type;

	free(vm->exception.message);

	va_start(ap, fmt);
	xvasprintf(&vm->exception.message, fmt, ap);
	va_end(ap);

	ucv_put(vm->exception.stacktrace);
	vm->exception.stacktrace = uc_vm_get_error_context(vm);
}

void
uc_vm_raise_exception_trace(uc_vm_t *vm, uc_exception_type_t type,
                            const char *message, uc_value_t *stacktrace)
{
	if (uc_vm_exit_pending(vm))
		return;

	vm->exception.type = type;

	free(vm->exception.message);
	vm->exception.message = xstrdup(message);

	ucv_get(stacktrace);
	ucv_put(vm->exception.stacktrace);
	vm->exception.stacktrace = stacktrace;
}

static bool
uc_vm_test_strict_equality(uc_value_t *v1, uc_value_t *v2, bool nan_equal)
{
	uc_type_t t1 = ucv_type(v1);
	uc_type_t t2 = ucv_type(v2);
	double d1, d2;

	if (t1 != t2)
		return false;

	switch (t1) {
	case UC_DOUBLE:
		d1 = ucv_as_double(v1)->dbl;
		d2 = ucv_as_double(v2)->dbl;

		if (isnan(d1) && isnan(d2))
			return nan_equal;

		return (d1 == d2);

	case UC_NULL:
	case UC_BOOLEAN:
	case UC_INTEGER:
	case UC_STRING:
		return ucv_is_equal(v1, v2);

	default:
		return (v1 == v2);
	}
}


static void
uc_vm_insn_load(uc_vm_t *vm, uc_vm_insn_t insn)
{
	switch (insn) {
	case I_LOAD:
		uc_vm_stack_push(vm, uc_program_get_constant(uc_vm_current_program(vm), vm->arg.u32));
		break;

	case I_LOAD8:
		uc_vm_stack_push(vm, ucv_uint64_new(vm->arg.u8));
		break;

	case I_LOAD16:
		uc_vm_stack_push(vm, ucv_uint64_new(vm->arg.u16));
		break;

	case I_LOAD32:
		uc_vm_stack_push(vm, ucv_uint64_new(vm->arg.u32));
		break;

	default:
		break;
	}
}

static void
uc_vm_insn_load_regexp(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *re, *jstr = uc_program_get_constant(uc_vm_current_program(vm), vm->arg.u32);
	unsigned int flags = 0;
	char *str, *err = NULL;

	if (ucv_type(jstr) != UC_STRING || ucv_string_length(jstr) < 2) {
		uc_vm_stack_push(vm, NULL);
		ucv_put(jstr);

		return;
	}

	str = ucv_string_get(jstr);

	/* the lexer encodes the flags byte at the enum uc_regexp_flags bit positions */
	flags = (unsigned char)*str;

	re = ucv_regexp_new_ex(++str, flags, &err);

	ucv_put(jstr);

	if (re)
		uc_vm_stack_push(vm, re);
	else
		uc_vm_raise_exception(vm, EXCEPTION_SYNTAX, "%s", err);

	free(err);
}

static void
uc_vm_insn_load_null(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_vm_stack_push(vm, NULL);
}

static void
uc_vm_insn_load_bool(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_vm_stack_push(vm, ucv_boolean_new(insn == I_LTRUE));
}

static void
uc_vm_insn_load_var(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *name, *val = NULL;
	uc_value_t *scope, *next;
	bool found;

	scope = vm->globals;
	name = uc_program_get_constant(uc_vm_current_program(vm), vm->arg.u32);

	while (ucv_type(name) == UC_STRING) {
		val = ucv_object_get(scope, ucv_string_get(name), &found);

		if (found)
			break;

		next = ucv_prototype_get(scope);

		if (!next) {
			if (uc_vm_is_strict(vm)) {
				uc_vm_raise_exception(vm, EXCEPTION_REFERENCE,
				                      "access to undeclared variable %s",
				                      ucv_string_get(name));
			}

			break;
		}

		scope = next;
	}

	ucv_put(name);

	uc_vm_stack_push(vm, ucv_get(val));
}

/* A metamethod or a tostring method of a key may collect garbage, so the
 * operands of a property operation stay on the stack while it runs. */
static void
uc_vm_insn_load_val(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *k = uc_vm_stack_peek(vm, 0);
	uc_value_t *v = uc_vm_stack_peek(vm, 1);
	uc_value_t *res = NULL;
	bool ok = false;

	switch (ucv_type(v)) {
	case UC_RESOURCE:
	case UC_OBJECT:
	case UC_ARRAY:
		/* aware read: dispatches __get__ on a missing key */
		res = ucv_key_get(vm, v, k);
		ok = true;
		break;

	default:
		uc_vm_raise_exception(vm, EXCEPTION_REFERENCE,
		                      "left-hand side expression is %s",
		                      v ? "not an array or object" : "null");

		break;
	}

	uc_vm_stack_drop(vm, 2);

	if (ok)
		uc_vm_stack_push(vm, res);
}

static void
uc_vm_insn_peek_val(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *k = uc_vm_stack_pop(vm);
	uc_value_t *v = uc_vm_stack_peek(vm, 0);

	switch (ucv_type(v)) {
	case UC_RESOURCE:
	case UC_OBJECT:
	case UC_ARRAY:
		/* aware read: dispatches __get__ on a missing key */
		uc_vm_stack_push(vm, ucv_key_get(vm, v, k));
		break;

	default:
		uc_vm_raise_exception(vm, EXCEPTION_REFERENCE,
								"left-hand side expression is %s",
								v ? "not an array or object" : "null");

		break;
	}

	ucv_put(k);
}

static void
uc_vm_insn_load_upval(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_callframe_t *frame = uc_vm_current_frame(vm);
	uc_upvalref_t *ref;

	if (vm->arg.u32 >= frame->closure->function->nupvals) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "upvalue index out of range");

		return;
	}

	ref = frame->closure->upvals[vm->arg.u32];

	if (ref->closed)
		uc_vm_stack_push(vm, ucv_get(ref->value));
	else
		uc_vm_stack_push(vm, ucv_get(vm->stack.entries[ref->slot]));
}

static void
uc_vm_insn_load_local(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_callframe_t *frame = uc_vm_current_frame(vm);

	if (frame->stackframe + vm->arg.u32 >= vm->stack.count) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "local slot out of range");

		return;
	}

	uc_vm_stack_push(vm, ucv_get(vm->stack.entries[frame->stackframe + vm->arg.u32]));
}

static uc_upvalref_t *
uc_vm_capture_upval(uc_vm_t *vm, size_t slot)
{
	uc_upvalref_t *curr = vm->open_upvals;
	uc_upvalref_t *prev = NULL;
	uc_upvalref_t *created;
	char *s;

	while (curr && curr->slot > slot) {
		prev = curr;
		curr = curr->next;
	}

	if (curr && curr->slot == slot) {
		if (vm->trace) {
			s = ucv_to_string(NULL, vm->stack.entries[slot]);
			fprintf(stderr, "  {+%zu} <%p> %s\n", slot, (void *)curr, s);
			free(s);
		}

		return curr;
	}

	created = (uc_upvalref_t *)ucv_upvalref_new(slot);
	created->next = curr;

	if (vm->trace) {
		s = ucv_to_string(NULL, vm->stack.entries[slot]);
		fprintf(stderr, "  {*%zu} <%p> %s\n", slot, (void *)created, s);
		free(s);
	}

	if (prev)
		prev->next = created;
	else
		vm->open_upvals = created;

	return created;
}

static void
uc_vm_close_upvals(uc_vm_t *vm, size_t slot)
{
	uc_upvalref_t *ref;

	while (vm->open_upvals && vm->open_upvals->slot >= slot) {
		ref = vm->open_upvals;
		ref->value = ucv_get(vm->stack.entries[ref->slot]);
		ref->closed = true;

		if (vm->trace) {
			fprintf(stderr, "  {!%zu} <%p> %s\n", ref->slot,
				(void *)ref,
				uc_vm_format_val(vm, ref->value));
		}

		vm->open_upvals = ref->next;
		ucv_put(&ref->header);
	}
}

static void
uc_vm_insn_load_closure(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_callframe_t *frame = uc_vm_current_frame(vm);
	uc_function_t *function = uc_program_function_load(uc_vm_current_program(vm), vm->arg.u32);
	uc_closure_t *closure = (uc_closure_t *)ucv_closure_new(vm, function, insn == I_ARFN);
	volatile int32_t uv;
	size_t i;

	uc_vm_stack_push(vm, &closure->header);

	if (function->module)
		return;

	for (i = 0; i < function->nupvals; i++) {
		uv = (
			frame->ip[0] * 0x1000000 +
			frame->ip[1] * 0x10000 +
			frame->ip[2] * 0x100 +
			frame->ip[3]
		) - 0x7fffffff;

		if (uv < 0)
			closure->upvals[i] = uc_vm_capture_upval(vm, frame->stackframe - (uv + 1));
		else
			closure->upvals[i] = frame->closure->upvals[uv];

		ucv_get(&closure->upvals[i]->header);

		frame->ip += 4;
	}
}

static bool
assert_mutable_value(uc_vm_t *vm, uc_value_t *val)
{
	if (ucv_is_constant(val)) {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE,
		                      "%s value is immutable",
		                      ucv_typename(val));

		return false;
	}

	return true;
}

static void
uc_vm_insn_store_var(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *name, *v = uc_vm_stack_pop(vm);
	uc_value_t *scope, *next;
	bool found;

	scope = vm->globals;
	name = uc_program_get_constant(uc_vm_current_program(vm), vm->arg.u32);

	while (ucv_type(name) == UC_STRING) {
		ucv_object_get(scope, ucv_string_get(name), &found);

		if (found)
			break;

		next = ucv_prototype_get(scope);

		if (!next) {
			if (uc_vm_is_strict(vm)) {
				uc_vm_raise_exception(vm, EXCEPTION_REFERENCE,
				                      "access to undeclared variable %s",
				                      ucv_string_get(name));
				ucv_put(name);
				ucv_put(v);

				return;
			}

			break;
		}

		scope = next;
	}

	if (scope && ucv_type(name) == UC_STRING) {
		if (!assert_mutable_value(vm, scope)) {
			ucv_put(name);
			ucv_put(v);

			return;
		}

		ucv_object_add(scope, ucv_string_get(name), ucv_get(v));
	}

	ucv_put(name);
	uc_vm_stack_push(vm, v);
}

static void
uc_vm_insn_store_val(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *v = uc_vm_stack_peek(vm, 0);
	uc_value_t *k = uc_vm_stack_peek(vm, 1);
	uc_value_t *o = uc_vm_stack_peek(vm, 2);
	uc_value_t *res = NULL;
	bool ok = false;

	switch (ucv_type(o)) {
	case UC_OBJECT:
	case UC_ARRAY:
	case UC_RESOURCE:
		ok = true;

		if (!assert_mutable_value(vm, o))
			break;

		/* ucv_key_set() retains the stored value on its own and returns a
		 * reference to it, which becomes the value of the assignment; for
		 * resources it dispatches a __set__ metamethod when present. In
		 * strict mode it raises a type error when a non-index property
		 * store on an array would otherwise be silently dropped. */
		res = ucv_key_set(vm, o, k, v);

		break;

	default:
		uc_vm_raise_exception(vm, EXCEPTION_TYPE,
		                      "attempt to set property on %s value",
		                      ucv_typename(o));
	}

	uc_vm_stack_drop(vm, 3);

	if (ok)
		uc_vm_stack_push(vm, res);
}

static void
uc_vm_insn_store_upval(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_callframe_t *frame = uc_vm_current_frame(vm);
	uc_upvalref_t *ref;
	uc_value_t *val;

	if (vm->arg.u32 >= frame->closure->function->nupvals) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "upvalue index out of range");

		return;
	}

	ref = frame->closure->upvals[vm->arg.u32];
	val = ucv_get(uc_vm_stack_peek(vm, 0));

	if (ref->closed) {
		ucv_put(ref->value);
		ref->value = val;
	}
	else {
		uc_vm_stack_set(vm, ref->slot, val);
	}
}

static void
uc_vm_insn_store_local(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_callframe_t *frame = uc_vm_current_frame(vm);
	uc_value_t *val;

	if (frame->stackframe + vm->arg.u32 >= vm->stack.count) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "local slot out of range");

		return;
	}

	val = ucv_get(uc_vm_stack_peek(vm, 0));

	uc_vm_stack_set(vm, frame->stackframe + vm->arg.u32, val);
}

static int64_t
int64(uc_value_t *nv, uint64_t *u64)
{
	int64_t n;

	n = ucv_int64_get(nv);
	*u64 = 0;

	if (errno == ERANGE) {
		n = INT64_MAX;
		*u64 = ucv_uint64_get(nv);
	}

	return n;
}

static uint64_t
abs64(int64_t n)
{
	if (n == INT64_MIN)
		return 0x8000000000000000ULL;

	if (n < 0)
		return -n;

	return n;
}

/* C leaves a shift by a negative count or by the width of the type undefined */
static unsigned int
shift_count(uint64_t count)
{
	return count % (sizeof(uint64_t) * CHAR_BIT);
}

/* The bit operators work on the 64 bit two's complement of a number: a
 * double out of range wraps modulo 2^64 */
static uint64_t
bit_pattern(uc_value_t *nv, bool *negative)
{
	int64_t n = ucv_int64_get(nv);
	double d;

	*negative = false;

	if (errno != ERANGE) {
		*negative = (n < 0);

		return (uint64_t)n;
	}

	if (ucv_type(nv) == UC_INTEGER)
		return ucv_uint64_get(nv);

	d = ucv_double_get(nv);

	if (!isfinite(d))
		return 0;

	*negative = (d < 0);
	d = fmod(d, ldexp(1.0, 64));

	return (d < 0) ? -(uint64_t)-d : (uint64_t)d;
}

static uc_value_t *
uc_vm_value_bitop(uc_vm_t *vm, uc_vm_insn_t operation, uc_value_t *value, uc_value_t *operand)
{
	uc_value_t *nv1, *nv2, *rv = NULL;
	uint64_t u1, u2;
	int64_t n1, n2;
	bool neg1, neg2;

	nv1 = ucv_to_number(value);
	nv2 = ucv_to_number(operand);

	u1 = bit_pattern(nv1, &neg1);
	u2 = bit_pattern(nv2, &neg2);
	n1 = (int64_t)u1;
	n2 = (int64_t)u2;

	if (neg1 || neg2) {
		switch (operation) {
		case I_LSHIFT:
			rv = ucv_int64_new((int64_t)((uint64_t)n1 << shift_count(n2)));
			break;

		case I_RSHIFT:
			rv = ucv_int64_new(n1 >> shift_count(n2));
			break;

		case I_BAND:
			rv = ucv_int64_new(n1 & n2);
			break;

		case I_BXOR:
			rv = ucv_int64_new(n1 ^ n2);
			break;

		case I_BOR:
			rv = ucv_int64_new(n1 | n2);
			break;

		default:
			break;
		}
	}
	else {
		switch (operation) {
		case I_LSHIFT:
			rv = ucv_uint64_new(u1 << shift_count(u2));
			break;

		case I_RSHIFT:
			rv = ucv_uint64_new(u1 >> shift_count(u2));
			break;

		case I_BAND:
			rv = ucv_uint64_new(u1 & u2);
			break;

		case I_BXOR:
			rv = ucv_uint64_new(u1 ^ u2);
			break;

		case I_BOR:
			rv = ucv_uint64_new(u1 | u2);
			break;

		default:
			break;
		}
	}

	ucv_put(nv1);
	ucv_put(nv2);

	return rv;
}

static uc_value_t *
uc_vm_string_concat(uc_vm_t *vm, uc_value_t *v1, uc_value_t *v2)
{
	char buf[sizeof(void *)], *s1, *s2, *str;
	uc_value_t *ustr;
	uc_stringbuf_t *sbuf;
	size_t l1, l2;

	/* optimize cases for string+string concat... */
	if (ucv_type(v1) == UC_STRING && ucv_type(v2) == UC_STRING) {
		s1 = ucv_string_get(v1);
		s2 = ucv_string_get(v2);
		l1 = ucv_string_length(v1);
		l2 = ucv_string_length(v2);

		/* ... result fits into a tagged pointer */
		if (l1 + l2 + 1 < sizeof(buf)) {
			memcpy(&buf[0], s1, l1);
			memcpy(&buf[l1], s2, l2);

			return ucv_string_new_length(buf, l1 + l2);
		}
		else {
			ustr = ucv_string_alloc(&str, l1 + l2);
			memcpy(&str[0], s1, l1);
			memcpy(&str[l1], s2, l2);

			return ustr;
		}
	}

	sbuf = ucv_stringbuf_new();

	ucv_to_stringbuf(vm, sbuf, v1, false);
	ucv_to_stringbuf(vm, sbuf, v2, false);

	return ucv_stringbuf_finish(sbuf);
}

static uint64_t
upow64(uint64_t base, uint64_t exponent)
{
	uint64_t result = 1;

	while (exponent) {
		if (exponent & 1)
			result *= base;

		exponent >>= 1;
		base *= base;
	}

	return result;
}

/* Computes with two integers that the pointers hold. Returns false for what
 * uc_vm_value_arith() must handle: other operations, a product that does not
 * fit and a division by zero. */
static inline bool
uc_vm_small_integer_arith(uc_vm_insn_t operation, uc_value_t *value, uc_value_t *operand,
                          uc_value_t **res)
{
	int64_t n1 = ucv_small_integer_get(value);
	int64_t n2 = ucv_small_integer_get(operand);
	int64_t n;

	switch (operation) {
	case I_ADD:
	case I_PLUS:
		n = n1 + n2;
		break;

	case I_SUB:
	case I_MINUS:
		n = n1 - n2;
		break;

	case I_MUL:
		if (__builtin_mul_overflow(n1, n2, &n))
			return false;

		break;

	case I_DIV:
		if (n2 == 0)
			return false;

		n = n1 / n2;
		break;

	case I_MOD:
		if (n2 == 0)
			return false;

		n = n1 % n2;
		break;

	default:
		return false;
	}

	*res = (n < 0) ? ucv_int64_new(n) : ucv_uint64_new(n);

	return true;
}

/* Compares two integers that the pointers hold, for the relational and the
 * equality operations */
static inline bool
uc_vm_small_integer_compare(uc_vm_insn_t operation, uc_value_t *v1, uc_value_t *v2)
{
	int64_t n1 = ucv_small_integer_get(v1);
	int64_t n2 = ucv_small_integer_get(v2);

	switch (operation) {
	case I_LT:  return n1 < n2;
	case I_LE:  return n1 <= n2;
	case I_GT:  return n1 > n2;
	case I_GE:  return n1 >= n2;
	case I_EQ:
	case I_EQS: return n1 == n2;
	default:    return n1 != n2;
	}
}

/* ucv_is_truish(), without a call for null and the booleans, which most
 * conditions test */
static inline bool
uc_vm_value_truish(uc_value_t *v)
{
	if (v == NULL)
		return false;

	if (((uintptr_t)v & 3) == UC_BOOLEAN)
		return ((uintptr_t)v >> 2) & 1;

	return ucv_is_truish(v);
}

static uc_value_t *
uc_vm_value_arith(uc_vm_t *vm, uc_vm_insn_t operation, uc_value_t *value, uc_value_t *operand)
{
	uc_value_t *nv1, *nv2, *rv = NULL;
	uint64_t u1, u2;
	int64_t n1, n2;
	double d1, d2;

	if (ucv_is_small_integer(value) && ucv_is_small_integer(operand) &&
	    uc_vm_small_integer_arith(operation, value, operand, &rv))
		return rv;

	if (operation == I_LSHIFT || operation == I_RSHIFT ||
	    operation == I_BAND || operation == I_BXOR || operation == I_BOR)
		return uc_vm_value_bitop(vm, operation, value, operand);

	if (operation == I_ADD && (ucv_type(value) == UC_STRING || ucv_type(operand) == UC_STRING))
		return uc_vm_string_concat(vm, value, operand);

	nv1 = ucv_to_number(value);
	nv2 = ucv_to_number(operand);

	/* any operation involving NaN results in NaN */
	if (!nv1 || !nv2) {
		ucv_put(nv1);
		ucv_put(nv2);

		return ucv_double_new(NAN);
	}
	if (ucv_type(nv1) == UC_DOUBLE || ucv_type(nv2) == UC_DOUBLE) {
		d1 = ucv_double_get(nv1);
		d2 = ucv_double_get(nv2);

		switch (operation) {
		case I_ADD:
		case I_PLUS:
			rv = ucv_double_new(d1 + d2);
			break;

		case I_SUB:
		case I_MINUS:
			rv = ucv_double_new(d1 - d2);
			break;

		case I_MUL:
			rv = ucv_double_new(d1 * d2);
			break;

		case I_DIV:
			if (d2 == 0.0)
				rv = ucv_double_new(d1 / d2);
			else if (isnan(d2))
				rv = ucv_double_new(NAN);
			else if (!isfinite(d2))
				rv = ucv_double_new(isfinite(d1) ? 0.0 : NAN);
			else
				rv = ucv_double_new(d1 / d2);

			break;

		case I_MOD:
			rv = ucv_double_new(fmod(d1, d2));
			break;

		case I_EXP:
			rv = ucv_double_new(pow(d1, d2));
			break;

		default:
			uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
			                      "undefined arithmetic operation %d",
			                      operation);
			break;
		}
	}
	else {
		n1 = int64(nv1, &u1);
		n2 = int64(nv2, &u2);

		switch (operation) {
		case I_ADD:
		case I_PLUS:
			if (n1 < 0 || n2 < 0) {
				if (u1)
					rv = ucv_uint64_new(u1 - abs64(n2));
				else if (u2)
					rv = ucv_uint64_new(u2 - abs64(n1));
				else
					rv = ucv_int64_new(n1 + n2);
			}
			else {
				if (!u1) u1 = (uint64_t)n1;
				if (!u2) u2 = (uint64_t)n2;

				rv = ucv_uint64_new(u1 + u2);
			}

			break;

		case I_SUB:
		case I_MINUS:
			if (n1 < 0 && n2 < 0) {
				if (n1 > n2)
					rv = ucv_uint64_new(abs64(n2) - abs64(n1));
				else
					rv = ucv_int64_new(n1 - n2);
			}
			else if (n1 >= 0 && n2 >= 0) {
				if (!u1) u1 = (uint64_t)n1;
				if (!u2) u2 = (uint64_t)n2;

				if (u2 > u1)
					rv = ucv_int64_new(-(u2 - u1));
				else
					rv = ucv_uint64_new(u1 - u2);
			}
			else if (n1 >= 0) {
				if (!u1) u1 = (uint64_t)n1;

				rv = ucv_uint64_new(u1 + abs64(n2));
			}
			else {
				rv = ucv_int64_new(n1 - n2);
			}

			break;

		case I_MUL:
			if (n1 < 0 && n2 < 0) {
				rv = ucv_uint64_new(abs64(n1) * abs64(n2));
			}
			else if (n1 >= 0 && n2 >= 0) {
				if (!u1) u1 = (uint64_t)n1;
				if (!u2) u2 = (uint64_t)n2;

				rv = ucv_uint64_new(u1 * u2);
			}
			else {
				rv = ucv_int64_new(n1 * n2);
			}

			break;

		case I_DIV:
			if (n2 == 0) {
				if (n1 == 0 && !u1)
					rv = ucv_double_new(NAN);
				else
					rv = ucv_double_new((n1 < 0) ? -INFINITY : INFINITY);
			}
			else if (n1 == INT64_MIN && n2 == -1) {
				/* the mathematical result 2^63 only fits into uint64_t;
				 * the signed division would trap with SIGFPE */
				rv = ucv_uint64_new((uint64_t)INT64_MAX + 1);
			}
			else if (n1 < 0 || n2 < 0) {
				rv = ucv_int64_new(n1 / n2);
			}
			else {
				if (!u1) u1 = (uint64_t)n1;
				if (!u2) u2 = (uint64_t)n2;

				rv = ucv_uint64_new(u1 / u2);
			}

			break;

		case I_MOD:
			if (n2 == 0) {
				rv = ucv_double_new(NAN);
			}
			else if (n1 == INT64_MIN && n2 == -1) {
				/* the signed modulo would trap with SIGFPE */
				rv = ucv_int64_new(0);
			}
			else if (n1 < 0 || n2 < 0) {
				rv = ucv_int64_new(n1 % n2);
			}
			else {
				if (!u1) u1 = (uint64_t)n1;
				if (!u2) u2 = (uint64_t)n2;

				rv = ucv_uint64_new(u1 % u2);
			}

			break;

		case I_EXP:
			if (n1 < 0 || n2 < 0) {
				/* the result is negative iff the base is negative and the
				 * exponent is odd */
				if (n2 < 0)
					rv = ucv_double_new(((n1 < 0 && (n2 & 1)) ? -1.0 : 1.0) /
						(double)upow64(abs64(n1), abs64(n2)));
				else if (n2 & 1)
					rv = ucv_int64_new((int64_t)-upow64(abs64(n1), abs64(n2)));
				else
					rv = ucv_uint64_new(upow64(abs64(n1), abs64(n2)));
			}
			else {
				if (!u1) u1 = (uint64_t)n1;
				if (!u2) u2 = (uint64_t)n2;

				rv = ucv_uint64_new(upow64(u1, u2));
			}

			break;

		default:
			uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
			                      "undefined arithmetic operation %d",
			                      operation);
			break;
		}
	}

	ucv_put(nv1);
	ucv_put(nv2);

	return rv;
}

static void
uc_vm_insn_update_var(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *name, *val = NULL, *inc = uc_vm_stack_pop(vm);
	uc_value_t *scope, *next;
	bool found;

	scope = vm->globals;
	name = uc_program_get_constant(uc_vm_current_program(vm), vm->arg.u32 & 0x00FFFFFF);

	assert(ucv_type(name) == UC_STRING);

	while (true) {
		val = ucv_object_get(scope, ucv_string_get(name), &found);

		if (found)
			break;

		next = ucv_prototype_get(scope);

		if (!next) {
			if (uc_vm_is_strict(vm)) {
				uc_vm_raise_exception(vm, EXCEPTION_REFERENCE,
				                      "access to undeclared variable %s",
				                      ucv_string_get(name));
				ucv_put(name);
				ucv_put(inc);

				return;
			}

			break;
		}

		scope = next;
	}

	if (!assert_mutable_value(vm, scope)) {
		ucv_put(name);
		ucv_put(inc);

		return;
	}

	/* a tostring method of an operand can take the scope out of the chain
	 * of the globals and collect garbage */
	uc_vm_stack_push(vm, ucv_get(scope));

	/* the push resolves an upvalue reference that the scope holds for the
	 * export of a module */
	uc_vm_stack_push(vm, ucv_get(val));

	val = uc_vm_value_arith(vm, vm->arg.u32 >> 24, uc_vm_stack_peek(vm, 0), inc);

	/* an aborted arithmetic operation must not overwrite the variable */
	if (vm->exception.type == EXCEPTION_NONE)
		ucv_object_add(scope, ucv_string_get(name), ucv_get(val));
	ucv_put(uc_vm_stack_pop(vm));
	ucv_put(uc_vm_stack_pop(vm));
	uc_vm_stack_push(vm, val);

	ucv_put(name);
	ucv_put(inc);
}

static void
uc_vm_insn_update_val(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *inc = uc_vm_stack_peek(vm, 0);
	uc_value_t *k = uc_vm_stack_peek(vm, 1);
	uc_value_t *v = uc_vm_stack_peek(vm, 2);
	uc_value_t *val, *nv, *res = NULL;
	uc_vm_insn_t op;
	bool ok = false;

	switch (ucv_type(v)) {
	case UC_OBJECT:
	case UC_ARRAY:
	case UC_RESOURCE:
		ok = true;

		if (!assert_mutable_value(vm, v))
			break;

		/* a metamethod of the property or a tostring method of an operand
		 * runs on the current stack, clobbers vm->arg and may collect
		 * garbage, so remember the operation and keep the old value
		 * reachable until the new one is stored */
		op = vm->arg.u8;
		val = ucv_key_get(vm, v, k);
		uc_vm_stack_push(vm, val);

		nv = uc_vm_value_arith(vm, op, val, inc);

		/* an aborted read leaves nothing to store; the exception it raised is
		 * left to propagate instead of overwriting the property */
		res = vm->exception.type != EXCEPTION_NONE ? NULL : ucv_key_set(vm, v, k, nv);

		/* the store keeps a reference of its own; the result is the value of
		 * the update expression, null if storing failed */
		ucv_put(nv);
		ucv_put(uc_vm_stack_pop(vm));

		break;

	default:
		uc_vm_raise_exception(vm, EXCEPTION_REFERENCE,
		                      "left-hand side expression is %s",
		                      v ? "not an array or object" : "null");

		break;
	}

	uc_vm_stack_drop(vm, 3);

	if (ok)
		uc_vm_stack_push(vm, res);
}

static void
uc_vm_insn_update_upval(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_callframe_t *frame = uc_vm_current_frame(vm);
	size_t slot = vm->arg.u32 & 0x00FFFFFF;
	uc_upvalref_t *ref;
	uc_value_t *inc;
	uc_value_t *val;

	if (slot >= frame->closure->function->nupvals) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "upvalue index out of range");

		return;
	}

	ref = frame->closure->upvals[slot];
	inc = uc_vm_stack_pop(vm);

	if (ref->closed)
		val = ref->value;
	else
		val = vm->stack.entries[ref->slot];

	val = uc_vm_value_arith(vm, vm->arg.u32 >> 24, val, inc);

	uc_vm_stack_push(vm, val);

	ucv_put(inc);

	/* an aborted arithmetic operation must not overwrite the upvalue */
	if (vm->exception.type == EXCEPTION_NONE) {
		if (ref->closed) {
			ucv_put(ref->value);
			ref->value = ucv_get(uc_vm_stack_peek(vm, 0));
		}
		else {
			uc_vm_stack_set(vm, ref->slot, ucv_get(uc_vm_stack_peek(vm, 0)));
		}
	}
}

static void
uc_vm_insn_update_local(uc_vm_t *vm, uc_vm_insn_t insn)
{
	/* a tostring method of an operand can move the call frames */
	size_t slot = uc_vm_current_frame(vm)->stackframe + (vm->arg.u32 & 0x00FFFFFF);
	uc_value_t *inc;
	uc_value_t *val;

	if (slot >= vm->stack.count) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "local slot out of range");

		return;
	}

	inc = uc_vm_stack_pop(vm);

	val = uc_vm_value_arith(vm, vm->arg.u32 >> 24, vm->stack.entries[slot], inc);

	uc_vm_stack_push(vm, val);

	ucv_put(inc);

	/* an aborted arithmetic operation must not overwrite the local */
	if (vm->exception.type == EXCEPTION_NONE)
		uc_vm_stack_set(vm, slot, ucv_get(uc_vm_stack_peek(vm, 0)));
}

static void
uc_vm_insn_narr(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *arr = ucv_array_new_length(vm, vm->arg.u32);

	uc_vm_stack_push(vm, arr);
}

static void
uc_vm_insn_parr(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *arr = uc_vm_stack_peek(vm, vm->arg.u32);
	size_t idx;

	for (idx = 0; idx < vm->arg.u32; idx++)
		ucv_array_push(arr, uc_vm_stack_peek(vm, vm->arg.u32 - idx - 1));

	for (idx = 0; idx < vm->arg.u32; idx++)
		uc_vm_stack_pop(vm);

	//uc_vm_shrink(state, vm->arg.u32);
}

static void
uc_vm_insn_marr(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *src = uc_vm_stack_pop(vm);
	uc_value_t *dst = uc_vm_stack_peek(vm, 0);
	size_t i;
	char *s;

	if (ucv_type(src) != UC_ARRAY) {
		s = ucv_to_string(vm, src);
		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "(%s) is not iterable", s);
		ucv_put(src);
		free(s);

		return;
	}

	for (i = 0; i < ucv_array_length(src); i++)
		ucv_array_push(dst, ucv_get(ucv_array_get(src, i)));

	ucv_put(src);
}

static void
uc_vm_insn_nobj(uc_vm_t *vm, uc_vm_insn_t insn)
{
	size_t nkeys = vm->arg.u32 / 2;
	uc_value_t *obj = ucv_object_new_size(vm, nkeys);

	uc_vm_stack_push(vm, obj);
}

/* Invoke a standard library function without pushing a call frame.
 *
 * The arguments occupy the top `nargs` stack entries, which is exactly the
 * layout uc_fn_arg() expects, so the callee can be entered as an ordinary C
 * function; it restores the stack to the argument boundary itself when it
 * calls back into managed code.
 *
 * The callee is addressed by its slot in the order-frozen
 * uc_stdlib_functions[] table rather than by name, so a shadowing `slice`,
 * `type` or `die` in the runtime namespace cannot affect the call.
 *
 * Since no frame is involved, an exception raised by the callee reports the
 * position of this instruction in the calling chunk, not of a synthetic one. */
static void
uc_vm_insn_stcall(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_cfn_ptr_t fptr = uc_stdlib_function_by_slot(vm->arg.u32 >> 16);
	size_t nargs = vm->arg.u32 & 0xffff;
	size_t keep = vm->stack.count - nargs;
	uc_value_t *res = NULL;

	if (!fptr) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
		                      "unknown standard library slot %zu", vm->arg.u32 >> 16);
	}
	else {
		res = fptr(vm, nargs);
	}

	/* a callee reads the arguments with uc_fn_arg() but does not consume them -
	 * ordinary calls consume them through the callframe pop - so drop them here,
	 * along with anything the callee left above them */
	while (vm->stack.count > keep)
		ucv_put(uc_vm_stack_pop(vm));

	/* as in uc_vm_call_native(), a result is only kept when no exception fired */
	if (vm->exception.type)
		ucv_put(res);
	else
		uc_vm_stack_push(vm, res);
}

static void
uc_vm_insn_sobj(uc_vm_t *vm, uc_vm_insn_t insn)
{
	/* a tostring method of a key runs instructions, which replace vm->arg */
	size_t count = vm->arg.u32;
	uc_value_t *obj = uc_vm_stack_peek(vm, count);
	size_t idx;

	/* object literals create own keys, a __set__ metamethod of the object under
	 * construction must not intercept the keys it is built from */
	for (idx = 0; idx < count; idx += 2)
		ucv_put(ucv_key_rawset(vm, obj,
			uc_vm_stack_peek(vm, count - idx - 1),
			uc_vm_stack_peek(vm, count - idx - 2)));

	uc_vm_stack_drop(vm, count);
}

static void
uc_vm_insn_mobj(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *src = uc_vm_stack_pop(vm);
	uc_value_t *dst = uc_vm_stack_peek(vm, 0);
	size_t i;
	char *s;

	switch (ucv_type(src)) {
	case UC_OBJECT:
		; /* a label can only be part of a statement and a declaration is not a statement */
		ucv_object_foreach_uv(src, key, val) {
			if (!ucv_object_is_dict(src) && ucv_type(key) != UC_STRING)
				continue;

			/* rawset() stores dict keys by value and converts a dict key to a
			 * string when spreading into a regular object; a null dict key is
			 * not accepted as a regular object property key, convert it first */
			if (key == NULL && !ucv_object_is_dict(dst)) {
				uc_value_t *k = ucv_string_new("null");

				ucv_put(ucv_key_rawset(vm, dst, k, val));
				ucv_put(k);
			}
			else {
				ucv_put(ucv_key_rawset(vm, dst, key, val));
			}
		}

		ucv_put(src);
		break;

	case UC_ARRAY:
		for (i = 0; i < ucv_array_length(src); i++) {
			if (ucv_object_is_dict(dst)) {
				uc_value_t *key = ucv_int64_new((int64_t)i);

				ucv_put(ucv_key_rawset(vm, dst, key, ucv_array_get(src, i)));
				ucv_put(key);
			}
			else {
				xasprintf(&s, "%zu", i);
				ucv_object_add(dst, s, ucv_get(ucv_array_get(src, i)));
				free(s);
			}
		}

		ucv_put(src);
		break;

	default:
		s = ucv_to_string(vm, src);
		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "Value (%s) is not iterable", s);
		free(s);
		ucv_put(src);

		break;
	}
}

static void
uc_vm_insn_arith(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *r2 = uc_vm_stack_pop(vm);
	uc_value_t *r1 = uc_vm_stack_pop(vm);
	uc_value_t *rv;

	rv = uc_vm_value_arith(vm, insn, r1, r2);

	ucv_put(r1);
	ucv_put(r2);

	uc_vm_stack_push(vm, rv);
}

static void
uc_vm_insn_plus_minus(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *v = uc_vm_stack_pop(vm), *nv;
	bool is_sub = (insn == I_MINUS);
	int64_t n;
	double d;

	if (ucv_type(v) == UC_STRING) {
		nv = uc_number_parse(ucv_string_get(v), NULL);

		if (nv) {
			ucv_put(v);
			v = nv;
		}
	}

	switch (ucv_type(v)) {
	case UC_INTEGER:
		n = ucv_int64_get(v);

		/* numeric value is in range 9223372036854775808..18446744073709551615 */
		if (errno == ERANGE) {
			if (is_sub)
				/* make negation of large numeric value result in smallest negative value */
				uc_vm_stack_push(vm, ucv_int64_new(INT64_MIN));
			else
				/* for positive number coercion return value as-is */
				uc_vm_stack_push(vm, ucv_get(v));
		}

		/* numeric value is in range -9223372036854775808..9223372036854775807 */
		else {
			if (is_sub) {
				if (n == INT64_MIN)
					/* make negation of minimum value result in maximum signed positive value */
					uc_vm_stack_push(vm, ucv_int64_new(INT64_MAX));
				else
					/* for all other values flip the sign */
					uc_vm_stack_push(vm, ucv_int64_new(-n));
			}
			else {
				/* for positive number coercion return value as-is */
				uc_vm_stack_push(vm, ucv_get(v));
			}
		}

		break;

	case UC_DOUBLE:
		d = ucv_double_get(v);
		uc_vm_stack_push(vm, ucv_double_new(is_sub ? -d : d));
		break;

	case UC_BOOLEAN:
		n = (int64_t)ucv_boolean_get(v);
		uc_vm_stack_push(vm, ucv_int64_new(is_sub ? -n : n));
		break;

	case UC_NULL:
		uc_vm_stack_push(vm, ucv_int64_new(0));
		break;

	default:
		uc_vm_stack_push(vm, ucv_double_new(NAN));
	}

	ucv_put(v);
}

static void
uc_vm_insn_bitop(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *r2 = uc_vm_stack_pop(vm);
	uc_value_t *r1 = uc_vm_stack_pop(vm);
	uc_value_t *rv;

	rv = uc_vm_value_bitop(vm, insn, r1, r2);

	ucv_put(r1);
	ucv_put(r2);

	uc_vm_stack_push(vm, rv);
}

static void
uc_vm_insn_complement(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *v = uc_vm_stack_pop(vm);
	uc_value_t *nv;
	bool negative;
	uint64_t u;

	nv = ucv_to_number(v);
	u = ~bit_pattern(nv, &negative);

	if (negative)
		uc_vm_stack_push(vm, ucv_int64_new((int64_t)u));
	else
		uc_vm_stack_push(vm, ucv_uint64_new(u));

	ucv_put(nv);
	ucv_put(v);
}

static bool
uc_vm_value_compare(uc_vm_insn_t operation, uc_value_t *v1, uc_value_t *v2)
{
	if (ucv_is_small_integer(v1) && ucv_is_small_integer(v2))
		return uc_vm_small_integer_compare(operation, v1, v2);

	return ucv_compare(operation, v1, v2, NULL);
}

static void
uc_vm_insn_rel(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *r2 = uc_vm_stack_pop(vm);
	uc_value_t *r1 = uc_vm_stack_pop(vm);

	bool res = uc_vm_value_compare(insn, r1, r2);

	ucv_put(r1);
	ucv_put(r2);

	uc_vm_stack_push(vm, ucv_boolean_new(res));
}

/* Test whether `key` names a property of `scope` or of anything in its
 * prototype chain, the way a property read resolves it - but without
 * dispatching __get__, so a purely virtual property stays hidden. */
static bool
uc_vm_key_exists(uc_value_t *scope, uc_value_t *key)
{
	uc_value_t *o;
	bool found = false;

	for (o = scope; o != NULL && !found; o = ucv_prototype_get(o)) {
		if (ucv_type(o) != UC_OBJECT)
			continue;

		if (ucv_object_is_dict(o)) {
			/* dict keys are values, match them by value-key semantics */
			ucv_object_lookup(o, key, &found);
		}
		else if (ucv_type(key) == UC_STRING) {
			/* regular object keys are strings, anything else cannot match */
			ucv_object_lookup_bytes(o, ucv_string_get(key),
			                        ucv_string_length(key), &found);
		}
	}

	return found;
}

static void
uc_vm_insn_in(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *r2 = uc_vm_stack_pop(vm);
	uc_value_t *r1 = uc_vm_stack_pop(vm);
	uc_value_t *item;
	size_t arrlen, arridx;
	bool found = false;

	switch (ucv_type(r2)) {
	case UC_ARRAY:
		/* value membership: is r1 one of the array elements? */
		for (arridx = 0, arrlen = ucv_array_length(r2);
		     arridx < arrlen; arridx++) {
			item = ucv_array_get(r2, arridx);

			if (uc_vm_test_strict_equality(r1, item, true)) {
				found = true;
				break;
			}
		}

		/* arrays can carry a prototype providing the tested key as well */
		if (!found)
			found = uc_vm_key_exists(r2, r1);

		break;

	case UC_OBJECT:
		found = uc_vm_key_exists(r2, r1);

		break;

	default:
		found = false;
	}

	ucv_put(r1);
	ucv_put(r2);

	uc_vm_stack_push(vm, ucv_boolean_new(found));
}

static bool
uc_vm_value_equality(uc_vm_insn_t operation, uc_value_t *v1, uc_value_t *v2)
{
	bool equal;

	if (ucv_is_small_integer(v1) && ucv_is_small_integer(v2))
		return uc_vm_small_integer_compare(operation, v1, v2);

	equal = uc_vm_test_strict_equality(v1, v2, false);

	return (operation == I_EQS) ? equal : !equal;
}

static void
uc_vm_insn_equality(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *r2 = uc_vm_stack_pop(vm);
	uc_value_t *r1 = uc_vm_stack_pop(vm);
	bool equal = uc_vm_value_equality(insn, r1, r2);

	ucv_put(r1);
	ucv_put(r2);

	uc_vm_stack_push(vm, ucv_boolean_new(equal));
}

static void
uc_vm_insn_not(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *r1 = uc_vm_stack_pop(vm);

	uc_vm_stack_push(vm, ucv_boolean_new(!ucv_is_truish(r1)));
	ucv_put(r1);
}

static void
uc_vm_insn_jmp(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_callframe_t *frame = uc_vm_current_frame(vm);
	uc_chunk_t *chunk = uc_vm_frame_chunk(frame);
	int32_t addr = vm->arg.s32;

	/* ip already has been incremented */
	addr -= 5;

	if (frame->ip + addr < chunk->entries ||
	    frame->ip + addr >= chunk->entries + chunk->count) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "jump target out of range");
		return;
	}

	frame->ip += addr;
}

static void
uc_vm_insn_jmpz(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_callframe_t *frame = uc_vm_current_frame(vm);
	uc_chunk_t *chunk = uc_vm_frame_chunk(frame);
	int32_t addr = vm->arg.s32;
	uc_value_t *v;

	/* ip already has been incremented */
	addr -= 5;

	if (frame->ip + addr < chunk->entries ||
	    frame->ip + addr >= chunk->entries + chunk->count) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "jump target out of range");
		return;
	}

	v = uc_vm_stack_pop(vm);

	if (!uc_vm_value_truish(v))
		frame->ip += addr;

	ucv_put(v);
}

static void
uc_vm_insn_jmpnt(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_callframe_t *frame = uc_vm_current_frame(vm);
	uc_chunk_t *chunk = uc_vm_frame_chunk(frame);
	int16_t addr = (vm->arg.u32 & 0xffff) - 0x7fff;
	uint16_t types = (vm->arg.u32 >> 16) & 0x1fff;
	uint8_t depth = (vm->arg.u32 >> 29) & 0x7;
	uc_value_t *v = uc_vm_stack_peek(vm, 0);
	size_t i;

	/* ip already has been incremented */
	addr -= 5;

	if (frame->ip + addr < chunk->entries ||
	    frame->ip + addr >= chunk->entries + chunk->count) {
		uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "jump target out of range");
		return;
	}

	if (!(types & (1u << ucv_type(v)))) {
		for (i = 0; i <= depth; i++)
			ucv_put(uc_vm_stack_pop(vm));

		uc_vm_stack_push(vm, NULL);
		frame->ip += addr;
	}
}


static void
uc_vm_object_iterator_free(void *ud)
{
	uc_object_iterator_finish(ud);
}

static uc_resource_type_t uc_vm_object_iterator_type = {
	.name = "object iterator",
	.free = uc_vm_object_iterator_free
};

static bool
uc_vm_object_iterator_next(uc_vm_t *vm, uc_vm_insn_t insn,
                           uc_value_t *k, uc_value_t *v)
{
	uc_resource_t *res = ucv_as_resource(k);
	uc_object_t *obj = ucv_as_object(v);
	uc_object_iterator_t *iter;
	uc_value_t *key, *val;
	char *str;
	bool has_next;

	if (!res) {
		/* object is empty */
		if (!obj->count)
			return false;

		res = xalloc(sizeof(*res) + sizeof(uc_object_iterator_t));
		res->header.type = UC_RESOURCE;
		res->header.refcount = 1;
		res->type = &uc_vm_object_iterator_type;

		res->data = (char *)res + sizeof(*res);
		iter = uc_object_iterator_init(res->data, v);
	}
	else if (ucv_type(k) == UC_RESOURCE &&
	         res->type == &uc_vm_object_iterator_type && res->data != NULL) {

		iter = res->data;
	}
	else {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "Invalid object iterator");

		return false;
	}

	/* no next key: dicts yield their value keys, regular objects their
	 * string keys only */
	if (ucv_object_is_dict(v))
		has_next = uc_object_iterator_next(iter, &key, &val);
	else
		has_next = uc_object_iterator_next_string(iter, &key, &str, &val);

	if (!has_next) {
		if (!k)
			ucv_put(&res->header);

		return false;
	}

	uc_vm_stack_push(vm, ucv_get(key));

	if (insn == I_NEXTKV)
		uc_vm_stack_push(vm, ucv_get(val));

	uc_vm_stack_push(vm, &res->header);
	ucv_put(v);

	return true;
}

static bool
uc_vm_array_iterator_next(uc_vm_t *vm, uc_vm_insn_t insn,
                          uc_value_t *k, uc_value_t *v)
{
	uint64_t n;

	if (!k) {
		/* array is empty */
		if (!ucv_array_length(v))
			return false;

		k = ucv_resource_new(NULL, NULL);
		n = 0;
	}
	else if (ucv_type(k) == UC_RESOURCE) {
		n = (uintptr_t)ucv_resource_data(k, NULL);
	}
	else {
		uc_vm_raise_exception(vm, EXCEPTION_TYPE, "Invalid array iterator");

		return false;
	}

	/* no next index */
	if (n >= ucv_array_length(v))
		return false;

	if (insn == I_NEXTKV)
		uc_vm_stack_push(vm, ucv_uint64_new(n));

	uc_vm_stack_push(vm, ucv_get(ucv_array_get(v, n)));

	uc_vm_stack_push(vm, k);
	ucv_put(v);

	ucv_as_resource(k)->data = (void *)(uintptr_t)(n + 1);

	return true;
}

static void
uc_vm_insn_next(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *k = uc_vm_stack_pop(vm);
	uc_value_t *v = uc_vm_stack_pop(vm);

	switch (ucv_type(v)) {
	case UC_OBJECT:
		if (uc_vm_object_iterator_next(vm, insn, k, v))
			return;

		break;

	case UC_ARRAY:
		if (uc_vm_array_iterator_next(vm, insn, k, v))
			return;

		break;

	default:
		break;
	}

	uc_vm_stack_push(vm, NULL);
	uc_vm_stack_push(vm, NULL);

	if (insn == I_NEXTKV)
		uc_vm_stack_push(vm, NULL);

	ucv_put(k);
	ucv_put(v);
}

static void
uc_vm_insn_close_upval(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_vm_close_upvals(vm, vm->stack.count - 1);
	ucv_put(uc_vm_stack_pop(vm));
}

static void
uc_vm_insn_call(uc_vm_t *vm)
{
	bool mcall = (vm->arg.u32 & 0x80000000);
	size_t nargs = (vm->arg.u32 & 0xffff);
	size_t nspreads = (vm->arg.u32 >> 16) & 0x7fff;
	uint8_t *ip = uc_vm_current_frame(vm)->ip + 2 * nspreads;
	uc_value_t *fno = uc_vm_stack_peek(vm, nargs);
	uc_value_t *ctx = NULL;
	bool tail;

	if (!ucv_is_arrowfn(fno))
		ctx = mcall ? uc_vm_stack_peek(vm, nargs + 1) : NULL;
	else if (vm->callframes.count > 0)
		ctx = uc_vm_current_frame(vm)->ctx;

	/* a tail call is indicated by a 0x00 marker that the compiler emits
	 * immediately after the enclosing I_RETURN. ip points just past the call's
	 * operand span, so ip[0] is the I_RETURN and ip[1] the marker. Neither VM
	 * executes the marker: older VMs return before reaching it, and this VM
	 * jumps to the callee at the call site. */
	tail = (ip[0] == I_RETURN) && (ip[1] == 0x00);

	uc_vm_call_function(vm, ucv_get(ctx), ucv_get(fno), mcall, vm->arg.u32, tail);
}

static void
uc_vm_insn_print(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *v = uc_vm_stack_pop(vm);
	char *p;

	switch (ucv_type(v)) {
	case UC_OBJECT:
	case UC_ARRAY:
		p = ucv_to_jsonstring(vm, v);
		fwrite(p, 1, strlen(p), vm->output);
		free(p);
		break;

	case UC_STRING:
		fwrite(ucv_string_get(v), 1, ucv_string_length(v), vm->output);
		break;

	case UC_NULL:
		break;

	default:
		p = ucv_to_string(vm, v);
		fwrite(p, 1, strlen(p), vm->output);
		free(p);
	}

	ucv_put(v);
}

static void
uc_vm_insn_delete(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *k = uc_vm_stack_peek(vm, 0);
	uc_value_t *v = uc_vm_stack_peek(vm, 1);
	uc_value_t *res = NULL;
	bool ok = false;

	switch (ucv_type(v)) {
	case UC_OBJECT:
	case UC_ARRAY:
	case UC_RESOURCE:
		ok = true;

		if (!assert_mutable_value(vm, v))
			break;

		/* ucv_key_delete() removes own object keys directly and consults the
		 * __delete__ metamethod for keys the value has no own storage for.
		 * Arrays and resources have no own-key storage at all, so there the
		 * metamethod is the only way to handle a key; without one it raises
		 * the same reference error the default case below reports */
		res = ucv_boolean_new(ucv_key_delete(vm, v, k));

		break;

	default:
		uc_vm_raise_exception(vm, EXCEPTION_REFERENCE,
		                      "left-hand side expression is %s",
		                      v ? "not an object" : "null");

		break;
	}

	uc_vm_stack_drop(vm, 2);

	if (ok)
		uc_vm_stack_push(vm, res);
}

/* a closure that runs again holds the binding of its previous run */
static void
uc_vm_import_bind(uc_closure_t *closure, size_t slot, uc_upvalref_t *ref)
{
	if (closure->upvals[slot])
		ucv_put(&closure->upvals[slot]->header);

	closure->upvals[slot] = ref;
}

static void
uc_vm_insn_import(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_callframe_t *frame = uc_vm_current_frame(vm);
	uc_program_t *prog = uc_vm_current_program(vm);
	uc_modexports_t *exports = uc_vm_run_exports(prog, uc_vector_last(&prog->runs), false);
	size_t count = exports ? exports->count : 0;
	size_t from = vm->arg.u32 & 0xffff;
	uint16_t to = vm->arg.u32 >> 16;
	uc_value_t *name, *modobj;
	uint32_t cidx;

	/* is a wildcard import * from ... */
	if (to == 0xffff) {
		to = from;
		modobj = ucv_object_new(vm);

		/* instruction is followed by u16 containing the offset of the
		 * first module export and `from` times u32 values containing
		 * the constant indexes of the names */
		from = frame->ip[0] * 0x100 + frame->ip[1];

		/* read all name operands, also those of a missing export */
		for (frame->ip += 2; to > 0; from++, to--) {
			cidx = (
				frame->ip[0] * 0x1000000UL +
				frame->ip[1] * 0x10000UL +
				frame->ip[2] * 0x100UL +
				frame->ip[3]
			);

			frame->ip += 4;

			if (from >= count || !exports->entries[from])
				continue;

			name = uc_program_get_constant(uc_vm_current_program(vm), cidx);

			if (ucv_type(name) == UC_STRING)
				ucv_object_add(modobj, ucv_string_get(name),
					ucv_get(&exports->entries[from]->header));

			ucv_put(name);
		}

		ucv_set_constant(modobj, true);

		uc_vm_stack_push(vm, modobj);
	}

	/* module export available, patch into upvalue */
	else if (from < count && exports->entries[from]) {
		ucv_get(&exports->entries[from]->header);
		uc_vm_import_bind(frame->closure, to, exports->entries[from]);
	}

	/* module export missing, e.g. due to premature return in module,
	 * patch up dummy upvalue ref with `null` value */
	else {
		uc_vm_import_bind(frame->closure, to, (uc_upvalref_t *)ucv_upvalref_new(0));
		frame->closure->upvals[to]->closed = true;
	}
}

static void
uc_vm_insn_export(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_callframe_t *frame = uc_vm_current_frame(vm);
	uc_program_t *prog = uc_vm_current_program(vm);
	uc_program_run_t *run = uc_vector_last(&prog->runs);
	uc_modexports_t *exports = uc_vm_run_exports(prog, run, true);
	uc_upvalref_t *ref;

	if (!exports)
		return;

	uc_vm_main_keep(vm, prog, run);

	/* A later run of the closure runs the module bodies again. Its imports
	 * resolve to the instances of the first run, which stay in place. */
	if (run->cursor++ < exports->count)
		return;

	ref = uc_vm_capture_upval(vm, frame->stackframe + vm->arg.u32);

	uc_vector_push(exports, ref);
	ucv_get(&ref->header);
}

static void
uc_vm_insn_dynload(uc_vm_t *vm, uc_vm_insn_t insn)
{
	uc_value_t *name, *export, *modscope, *modobj;
	uint16_t count = vm->arg.u32 & 0xffff;
	uint16_t to = vm->arg.u32 >> 16;
	uc_callframe_t *frame;
	uint32_t cidx;
	bool found;

	/* Attempt to load module. Will raise exception on error */
	name = uc_vm_stack_pop(vm);
	modscope = uc_require_library(vm, name, true);

	/* the two cases for which uc_require_library() gives null and raises
	 * nothing, as require() needs it */
	if (!modscope && vm->exception.type == EXCEPTION_NONE) {
		if (ucv_type(name) != UC_STRING)
			uc_vm_raise_exception(vm, EXCEPTION_TYPE,
			                      "Passed module name is not a string");
		else
			uc_vm_raise_exception(vm, EXCEPTION_RUNTIME,
			                      "Module '%s' is null", ucv_string_get(name));
	}

	ucv_put(name);

	if (!modscope || vm->exception.type != EXCEPTION_NONE) {
		ucv_put(modscope);

		return;
	}

	if (vm->exception.type != EXCEPTION_NONE) {
		ucv_put(modscope);

		return;
	}

	/* If count is zero, we're doing a wildcard import. Shallow copy module
	 * object, mark it constant and patch into the target upvalue. */
	if (count == 0) {
		modobj = ucv_object_new(vm);

		ucv_object_foreach_uv(modscope, key, val)
			if (ucv_type(key) == UC_STRING)
				ucv_object_set(modobj, ucv_get(key), ucv_get(val));

		ucv_set_constant(modobj, true);

		uc_vm_stack_push(vm, modobj);
	}

	/* ... otherwise we're importing a specific list of names */
	else {
		frame = uc_vm_current_frame(vm);

		/* Instruction is followed by `count` times u32 values containing
		 * the import name constant indexes */
		while (count > 0) {
			cidx = (
				frame->ip[0] * 0x1000000UL +
				frame->ip[1] * 0x10000UL +
				frame->ip[2] * 0x100UL +
				frame->ip[3]
			);

			frame->ip += 4;

			name = uc_program_get_constant(uc_vm_current_program(vm), cidx);
			export = ucv_object_get(modscope, ucv_string_get(name), &found);

			if (!found) {
				uc_vm_raise_exception(vm, EXCEPTION_REFERENCE,
				                      "Module does not export %s",
				                      ucv_string_get(name));

				ucv_put(name);
				ucv_put(modscope);

				return;
			}

			ucv_put(name);

			uc_vm_import_bind(frame->closure, to, (uc_upvalref_t *)ucv_upvalref_new(0));
			frame->closure->upvals[to]->closed = true;
			frame->closure->upvals[to]->value = ucv_get(export);

			count--;
			to++;
		}
	}

	ucv_put(modscope);
}

static void
uc_vm_gc_step(uc_vm_t *vm)
{
	size_t curr_count = 0, prev_count = 0;
	uc_weakref_t *ref;

	if (!(vm->gc_flags & UC_GC_ENABLED))
		return;

	if (vm->alloc_refs >= vm->gc_interval) {
		if (vm->trace) {
			for (ref = vm->values.next; ref != &vm->values; ref = ref->next)
				prev_count++;

			ucv_gc(vm);

			for (ref = vm->values.next; ref != &vm->values; ref = ref->next)
				curr_count++;

			fprintf(stderr, "! GC reclaimed %zu object(s)\n", prev_count - curr_count);
		}
		else {
			ucv_gc(vm);
		}
	}
}

static uc_value_t *
uc_vm_callframe_pop(uc_vm_t *vm)
{
	uc_callframe_t *frame = uc_vm_current_frame(vm);
	uc_value_t *retval;

	/* close upvalues */
	uc_vm_close_upvals(vm, frame->stackframe);

	if (vm->stack.count > frame->stackframe)
		retval = uc_vm_stack_pop(vm);
	else
		retval = NULL;

	/* reset function stack frame */
	while (vm->stack.count > frame->stackframe)
		ucv_put(uc_vm_stack_pop(vm));

	/* for method calls, release context as well */
	if (frame->mcall)
		ucv_put(uc_vm_stack_pop(vm));

	/* release function */
	if (frame->closure) {
		uc_vm_run_end(frame->closure);
		ucv_put(&frame->closure->header);
	}

	if (frame->cfunction)
		ucv_put(&frame->cfunction->header);

	/* release context */
	ucv_put(frame->ctx);

	vm->callframes.count--;

	return retval;
}

static void
uc_vm_output_exception(uc_vm_t *vm, uc_exception_t *ex)
{
	uc_value_t *ctx;

	if (ex->type == EXCEPTION_USER)
		fprintf(stderr, "%s\n", ex->message);
	else
		fprintf(stderr, "%s: %s\n",
			    exception_type_strings[ex->type] ? exception_type_strings[ex->type] : "Error",
			    ex->message);

	ctx = ucv_object_get(ucv_array_get(ex->stacktrace, 0), "context", NULL);

	if (ctx)
		fprintf(stderr, "%s\n", ucv_string_get(ctx));

	fprintf(stderr, "\n");
}


uc_exception_type_t
uc_vm_signal_dispatch(uc_vm_t *vm)
{
	uc_exception_type_t ex = EXCEPTION_NONE;
	uc_value_t *handler;
	uint64_t bits, mask, pending[ARRAY_SIZE(vm->signal.raised)];
	size_t i, j;
	char drain[64];
	int sig, rv, saved_errno;

	/* Check whether the signal self-pipe was actually set up, rather than
	 * re-checking config->setup_signal_handlers directly: the pipe may
	 * have been lazily initialized on demand via
	 * uc_vm_signal_handlers_ensure() after the fact (see lib/debug.c),
	 * independent of what the original config requested. */
	if (vm->signal.sigpipe[0] < 0)
		return EXCEPTION_NONE;

	/* Drain the wakeup pipe. The raised bitmap is the authoritative state. */
	saved_errno = errno;
	do {
		rv = read(vm->signal.sigpipe[0], drain, sizeof(drain));
	} while (rv > 0 || (rv == -1 && errno == EINTR));
	errno = saved_errno;

	for (i = 0; i < ARRAY_SIZE(pending); i++)
		pending[i] = __atomic_exchange_n(&vm->signal.raised[i], 0, __ATOMIC_SEQ_CST);

	for (i = 0; i < ARRAY_SIZE(pending) && ex == EXCEPTION_NONE; i++) {
		bits = pending[i];

		for (j = 0; j < 64; j++) {
			sig = i * 64 + j + 1;

			if (sig >= UC_SYSTEM_SIGNAL_COUNT)
				break;

			mask = UC_SIGNAL_SET_BIT(sig);

			if (!(bits & mask))
				continue;

			bits &= ~mask;

			handler = ucv_array_get(vm->signal.handler, sig);

			if (ucv_is_callable(handler)) {
				uc_vm_stack_push(vm, ucv_get(handler));
				uc_vm_stack_push(vm, ucv_int64_new(sig));

				ex = uc_vm_call(vm, false, 1);

				if (ex == EXCEPTION_NONE)
					ucv_put(uc_vm_stack_pop(vm));

				if (ex != EXCEPTION_NONE)
					break;
			}
		}

		pending[i] = bits;
	}

	/* A further handler call would drop the exception, so a later dispatch
	 * runs the handlers of the remaining signals. */
	if (ex != EXCEPTION_NONE) {
		for (i = 0; i < ARRAY_SIZE(pending); i++)
			if (pending[i])
				__atomic_fetch_or(&vm->signal.raised[i], pending[i], __ATOMIC_SEQ_CST);
	}

	return ex;
}

static uc_vm_status_t
uc_vm_exception_type_to_status(uc_vm_t *vm)
{
	switch (vm->exception.type) {
	case EXCEPTION_NONE:   return STATUS_OK;
	case EXCEPTION_EXIT:   return STATUS_EXIT;
	case EXCEPTION_SYNTAX: return ERROR_COMPILE;
	default:               return ERROR_RUNTIME;
	}
}

static inline bool
uc_vm_signal_pending(uc_vm_t *vm)
{
	for (size_t i = 0; i < ARRAY_SIZE(vm->signal.raised); i++)
		if (vm->signal.raised[i])
			return true;

	return false;
}

static uc_vm_status_t
uc_vm_execute_chunk(uc_vm_t *vm)
{
	uc_callframe_t *frame = NULL;
	uc_chunk_t *chunk = NULL;
	size_t caller = vm->callframes.count - 1;
	bool between = false;
	uc_value_t *retval;
	uc_vm_insn_t insn;
	uint8_t *ip;

	while (vm->callframes.count > caller) {
		frame = &vm->callframes.entries[vm->callframes.count - 1];
		chunk = uc_vm_frame_chunk(frame);

		if (!chunk)
			break;

		if (vm->trace) {
			ip = frame->ip;
			insn = uc_vm_decode_insn(vm, frame, chunk);
			uc_dump_insn(vm, ip, insn);
		}
		else {
			insn = uc_vm_decode_insn(vm, frame, chunk);
		}

		switch (insn) {
		case I_LOAD:
		case I_LOAD8:
		case I_LOAD16:
		case I_LOAD32:
			uc_vm_insn_load(vm, insn);
			break;

		case I_LREXP:
			uc_vm_insn_load_regexp(vm, insn);
			break;

		case I_LNULL:
			uc_vm_insn_load_null(vm, insn);
			break;

		case I_LTRUE:
		case I_LFALSE:
			uc_vm_insn_load_bool(vm, insn);
			break;

		case I_LTHIS:
			uc_vm_stack_push(vm, ucv_get(frame->ctx));
			break;

		case I_LVAR:
			uc_vm_insn_load_var(vm, insn);
			break;

		case I_LVAL:
			uc_vm_insn_load_val(vm, insn);
			break;

		case I_PVAL:
			uc_vm_insn_peek_val(vm, insn);
			break;

		case I_LUPV:
			uc_vm_insn_load_upval(vm, insn);
			break;

		case I_LLOC:
			uc_vm_insn_load_local(vm, insn);
			break;

		case I_CLFN:
		case I_ARFN:
			uc_vm_insn_load_closure(vm, insn);
			break;

		case I_NARR:
			uc_vm_insn_narr(vm, insn);
			break;

		case I_PARR:
			uc_vm_insn_parr(vm, insn);
			break;

		case I_MARR:
			uc_vm_insn_marr(vm, insn);
			break;

		case I_NOBJ:
			uc_vm_insn_nobj(vm, insn);
			break;

		case I_SOBJ:
			uc_vm_insn_sobj(vm, insn);
			break;

		case I_MOBJ:
			uc_vm_insn_mobj(vm, insn);
			break;

		case I_STCALL:
			uc_vm_insn_stcall(vm, insn);
			break;

		case I_SVAR:
			uc_vm_insn_store_var(vm, insn);
			break;

		case I_SVAL:
			uc_vm_insn_store_val(vm, insn);
			break;

		case I_SUPV:
			uc_vm_insn_store_upval(vm, insn);
			break;

		case I_SLOC:
			uc_vm_insn_store_local(vm, insn);
			break;

		case I_UVAR:
			uc_vm_insn_update_var(vm, insn);
			break;

		case I_UVAL:
			uc_vm_insn_update_val(vm, insn);
			break;

		case I_UUPV:
			uc_vm_insn_update_upval(vm, insn);
			break;

		case I_ULOC:
			uc_vm_insn_update_local(vm, insn);
			break;

		case I_ADD:
		case I_SUB:
		case I_MUL:
		case I_DIV:
		case I_MOD:
		case I_EXP:
			uc_vm_insn_arith(vm, insn);
			break;

		case I_PLUS:
		case I_MINUS:
			uc_vm_insn_plus_minus(vm, insn);
			break;

		case I_LSHIFT:
		case I_RSHIFT:
		case I_BAND:
		case I_BXOR:
		case I_BOR:
			uc_vm_insn_bitop(vm, insn);
			break;

		case I_COMPL:
			uc_vm_insn_complement(vm, insn);
			break;

		case I_EQS:
		case I_NES:
			uc_vm_insn_equality(vm, insn);
			break;

		case I_EQ:
		case I_NE:
		case I_LT:
		case I_LE:
		case I_GT:
		case I_GE:
			uc_vm_insn_rel(vm, insn);
			break;

		case I_IN:
			uc_vm_insn_in(vm, insn);
			break;

		case I_NOT:
			uc_vm_insn_not(vm, insn);
			break;

		case I_JMP:
			uc_vm_insn_jmp(vm, insn);
			break;

		case I_JMPZ:
			uc_vm_insn_jmpz(vm, insn);
			break;

		case I_JMPNT:
			uc_vm_insn_jmpnt(vm, insn);
			break;

		case I_NEXTK:
		case I_NEXTKV:
			uc_vm_insn_next(vm, insn);
			break;

		case I_COPY:
			uc_vm_stack_push(vm, ucv_get(uc_vm_stack_peek(vm, vm->arg.u8)));
			break;

		case I_POP:
			ucv_put(uc_vm_stack_pop(vm));
			uc_vm_gc_step(vm);
			break;

		case I_CUPV:
			uc_vm_insn_close_upval(vm, insn);
			break;

		case I_CALL:
			uc_vm_insn_call(vm);

			if (vm->callframes.count == 0)
				return uc_vm_exception_type_to_status(vm);

			/* frame and chunk are re-derived from the (now callee) top callframe
			 * at the top of the loop; nothing between here and there reads them. */
			break;

		case I_RETURN:
			retval = uc_vm_callframe_pop(vm);

			uc_vm_stack_push(vm, retval);

			if (vm->callframes.count == 0)
				return STATUS_OK;
			break;

		case I_PRINT:
			uc_vm_insn_print(vm, insn);
			break;

		case I_DELETE:
			uc_vm_insn_delete(vm, insn);
			break;

		case I_IMPORT:
			uc_vm_insn_import(vm, insn);
			break;

		case I_EXPORT:
			uc_vm_insn_export(vm, insn);
			break;

		case I_DYNLOAD:
			uc_vm_insn_dynload(vm, insn);
			break;

		default:
			uc_vm_raise_exception(vm, EXCEPTION_RUNTIME, "unknown opcode %d", insn);
			break;
		}

exception:
		/* previous instruction raised exception */
		if (vm->exception.type != EXCEPTION_NONE) {
			/* VM termination was requested */
			if (vm->exception.type == EXCEPTION_EXIT) {
				uc_vm_reset_callframes(vm, caller);

				return STATUS_EXIT;
			}

			/* If a debugger has armed the dedicated "break on uncaught
			 * exception" system breakpoint and nothing between here and
			 * this invocation's original call depth would actually handle
			 * this exception, give it a chance to inspect the fully intact
			 * stack *before* uc_vm_handle_exception()'s loop below starts
			 * popping frames - once that happens, the original throwing
			 * frame's locals and exact position are gone for good. */
			if (!uc_vm_exception_would_be_caught(vm, caller, between)) {
				for (size_t i = 0; i < vm->breakpoints.count; i++) {
					uc_breakpoint_t *bk = vm->breakpoints.entries[i];

					if (bk != NULL && bk->ip == UC_BREAKPOINT_UNCAUGHT_EXCEPTION) {
						bk->cb(vm, bk);

						/* "quit" was issued from within the breakpoint's
						 * CLI session */
						if (vm->exception.type == EXCEPTION_EXIT) {
							uc_vm_reset_callframes(vm, caller);

							return STATUS_EXIT;
						}

						break;
					}
				}
			}

			/* walk up callframes until something handles the exception or the original caller is reached */
			while (!uc_vm_handle_exception(vm, between)) {
				/* no further callframe, report unhandled exception and terminate */
				if (vm->callframes.count == 0)
					return ERROR_RUNTIME;

				/* if VM returned into native function, don't bubble up */
				if (!vm->callframes.entries[vm->callframes.count - 1].closure)
					return ERROR_RUNTIME;

				/* no exception handler in current function, pop callframe */
				ucv_put(uc_vm_callframe_pop(vm));

				/* do not bubble past original call depth */
				if (vm->callframes.count <= caller)
					return ERROR_RUNTIME;

				between = false;
			}

			between = false;
		}

		/* the compiler emits the exports of a module as one block, do not run
		 * signal handlers inside of it, as an exception raised by one would
		 * leave a part of the module instance behind */
		if (insn == I_EXPORT && frame->ip[0] == I_EXPORT)
			continue;

		/* a handler that raises needs a frame of this invocation to unwind;
		 * after the last RETURN the caller dispatches the signal */
		if (vm->callframes.count <= caller)
			break;

		/* run handler for signal(s) delivered during previous instruction */
		if (uc_vm_signal_pending(vm) &&
		    uc_vm_signal_dispatch(vm) != EXCEPTION_NONE) {
			between = true;

			goto exception;
		}

		/* check for break request */
		if (vm->break_requested) {
			vm->break_requested = false;
			return STATUS_BREAK;
		}
	}

	return STATUS_OK;
}

/* The handlers of signals run between two instructions of a frame. A call
 * that returns to a C host leaves no frame behind, so the handlers of the
 * signals of its last instructions run here, in place of its result. */
static uc_exception_type_t
uc_vm_signal_dispatch_host(uc_vm_t *vm)
{
	uc_exception_type_t ex;

	if (vm->callframes.count > 0 || vm->exception.type != EXCEPTION_NONE)
		return vm->exception.type;

	ex = uc_vm_signal_dispatch(vm);

	if (ex != EXCEPTION_NONE)
		ucv_put(uc_vm_stack_pop(vm));

	return ex;
}

uc_vm_status_t
uc_vm_execute(uc_vm_t *vm, uc_program_t *program, uc_value_t **retval)
{
	uc_vm_main_key_t key;
	uc_value_t *kept = uc_vm_registry_get(vm, uc_vm_main_key(program, key));
	uc_closure_t *closure = ucv_as_closure(kept ? ucv_get(kept) : uc_program_main(vm, program));
	uc_function_t *fn = closure->function;
	uc_vm_status_t status;
	uc_callframe_t *frame;
	uc_stringbuf_t *buf;
	uc_value_t *val;

	uc_vm_clear_exception(vm);

	frame = uc_vector_push(&vm->callframes, {
		.closure = closure,
		.stackframe = 0,
		.ip = fn->chunk.entries,
		.strict = fn->strict
	});

	uc_vm_run_begin(closure, !kept);

	if (vm->trace) {
		buf = xprintbuf_new();

		uc_source_context_format(buf, uc_vm_frame_source(frame), 0, true);

		fwrite(buf->buf, 1, printbuf_length(buf), stderr);
		printbuf_free(buf);

		uc_vm_frame_dump(vm, frame);
	}

	//uc_vm_stack_push(vm, closure->header.jso);
	uc_vm_stack_push(vm, NULL);

	status = uc_vm_execute_chunk(vm);

	if (status == STATUS_OK && uc_vm_signal_dispatch_host(vm) != EXCEPTION_NONE)
		status = uc_vm_exception_type_to_status(vm);

	switch (status) {
	case STATUS_OK:
		val = uc_vm_stack_pop(vm);

		if (retval)
			*retval = val;
		else
			ucv_put(val);

		break;

	case STATUS_EXIT:
		if (retval)
			*retval = ucv_int64_new(vm->arg.s32);

		break;

	case STATUS_BREAK:
		/* Break requested - exit gracefully without error */
		if (retval)
			*retval = NULL;

		break;

	default:
		if (vm->exhandler)
			vm->exhandler(vm, &vm->exception);

		if (retval)
			*retval = NULL;

		break;
	}

	return status;
}

uc_exception_type_t
uc_vm_call(uc_vm_t *vm, bool mcall, size_t nargs)
{
	size_t depth = vm->callframes.count;
	size_t argc = nargs & 0xffff;
	uc_value_t *ctx, *fno;

	if (uc_vm_exit_pending(vm))
		goto drop;

	ctx = mcall ? ucv_get(uc_vm_stack_peek(vm, argc + 1)) : NULL;
	fno = ucv_get(uc_vm_stack_peek(vm, argc));

	uc_vm_clear_exception(vm);

	if (!uc_vm_call_function(vm, ctx, fno, mcall, argc, false))
		goto drop;

	/* only a closure leaves a new frame behind, a C function that __call__
	 * resolves to already ran */
	if (vm->callframes.count > depth)
		uc_vm_execute_chunk(vm);

	return uc_vm_signal_dispatch_host(vm);

drop:
	/* the release of the call frame drops the callee, its arguments and the
	 * receiver of a method call after a call that failed; a call that fails
	 * without a frame drops them here, so that each caller finds the same
	 * stack */
	uc_vm_stack_drop(vm, argc + 1 + (mcall ? 1 : 0));

	return vm->exception.type;
}

uc_value_t *
uc_vm_scope_get(uc_vm_t *vm)
{
	return vm->globals;
}

void
uc_vm_scope_set(uc_vm_t *vm, uc_value_t *ctx)
{
	ucv_put(vm->globals);
	vm->globals = ctx;
}

uc_value_t *
uc_vm_invoke(uc_vm_t *vm, const char *fname, size_t nargs, ...)
{
	uc_exception_type_t ex;
	uc_value_t *fno, *arg;
	va_list ap;
	size_t i;

	fno = ucv_property_get(vm->globals, fname);

	if (!ucv_is_callable(fno))
		return NULL;

	uc_vm_stack_push(vm, ucv_get(fno));

	va_start(ap, nargs);

	for (i = 0; i < nargs; i++) {
		arg = va_arg(ap, uc_value_t *);
		uc_vm_stack_push(vm, ucv_get(arg));
	}

	va_end(ap);

	ex = uc_vm_call(vm, false, nargs);

	if (ex) {
		if (vm->exhandler)
			vm->exhandler(vm, &vm->exception);

		return NULL;
	}

	return uc_vm_stack_pop(vm);
}

uc_exception_handler_t *
uc_vm_exception_handler_get(uc_vm_t *vm)
{
	return vm->exhandler;
}

void
uc_vm_exception_handler_set(uc_vm_t *vm, uc_exception_handler_t *exhandler)
{
	vm->exhandler = exhandler;
}

uint32_t
uc_vm_trace_get(uc_vm_t *vm)
{
	return vm->trace;
}

void
uc_vm_trace_set(uc_vm_t *vm, uint32_t level)
{
	vm->trace = level;
}

bool
uc_vm_registry_exists(uc_vm_t *vm, const char *key)
{
	bool exists;

	ucv_object_get(vm->registry, key, &exists);

	return exists;
}

uc_value_t *
uc_vm_registry_get(uc_vm_t *vm, const char *key)
{
	return ucv_object_get(vm->registry, key, NULL);
}

void
uc_vm_registry_set(uc_vm_t *vm, const char *key, uc_value_t *value)
{
	if (!vm->registry)
		vm->registry = ucv_object_new(vm);

	ucv_object_add(vm->registry, key, value);
}

bool
uc_vm_registry_delete(uc_vm_t *vm, const char *key)
{
	return ucv_object_delete(vm->registry, key);
}

bool
uc_vm_gc_start(uc_vm_t *vm, uint16_t interval)
{
	bool changed = false;

	if (vm->gc_interval != interval) {
		vm->gc_interval = interval;
		changed = true;
	}

	if (!(vm->gc_flags & UC_GC_ENABLED)) {
		vm->gc_flags |= UC_GC_ENABLED;
		changed = true;
	}

	return changed;
}

bool
uc_vm_gc_stop(uc_vm_t *vm)
{
	if (!(vm->gc_flags & UC_GC_ENABLED))
		return false;

	vm->gc_flags &= ~UC_GC_ENABLED;

	return true;
}

void
uc_vm_signal_raise(uc_vm_t *vm, int signo)
{
	uint8_t signum = signo;

	if (signo <= 0 || signo >= UC_SYSTEM_SIGNAL_COUNT)
		return;

	__atomic_fetch_or(&vm->signal.raised[UC_SIGNAL_SET_WORD(signo)],
	                  UC_SIGNAL_SET_BIT(signo), __ATOMIC_SEQ_CST);

	if (vm->signal.sigpipe[1] >= 0 &&
	    write(vm->signal.sigpipe[1], &signum, sizeof(signum)) == -1) {}
}

int
uc_vm_signal_notifyfd(uc_vm_t *vm)
{
	return vm->signal.sigpipe[0];
}

bool
uc_vm_break_requested(uc_vm_t *vm)
{
	return vm->break_requested;
}

void
uc_vm_break_request(uc_vm_t *vm)
{
	vm->break_requested = true;

	if (vm->break_notifyfd[1] >= 0) {
		char c = 'B';
		if (write(vm->break_notifyfd[1], &c, 1) == -1) {}
	}
}

int
uc_vm_break_notifyfd(uc_vm_t *vm)
{
	return vm->break_notifyfd[0];
}

uc_vm_status_t
uc_vm_resume(uc_vm_t *vm)
{
	uc_vm_status_t status = uc_vm_execute_chunk(vm);

	switch (status) {
	case STATUS_OK:
	case STATUS_EXIT:
	case STATUS_BREAK:
		break;

	default:
		if (vm->exhandler)
			vm->exhandler(vm, &vm->exception);

		break;
	}

	return status;
}
