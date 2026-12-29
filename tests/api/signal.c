#include <stdio.h>
#include <stdlib.h>

#include "ucode/lib.h"
#include "ucode/vm.h"

#define check(cond) do {												\
	if (!(cond)) {														\
		fprintf(stderr, "%s:%d: %s\n", __func__, __LINE__, #cond);		\
		exit(1);														\
	}																	\
} while (0)

static int calls;
static int last;

/* The handlers of all pending signals are called in ascending order. */
static uc_value_t *
handler(uc_vm_t *vm, size_t nargs)
{
	int sig = ucv_int64_get(uc_fn_arg(0));

	check(sig > last);
	last = sig;
	calls++;

	return NULL;
}

static void
set_single_signal(void)
{
	uc_signal_set_declare(set) = { 0 };
	int sig, other;

	for (sig = 1; sig < UC_SYSTEM_SIGNAL_COUNT; sig++) {
		uc_signal_set_add(set, sig);

		for (other = 1; other < UC_SYSTEM_SIGNAL_COUNT; other++)
			check(uc_signal_set_contains(set, other) == (other == sig));

		uc_signal_set_remove(set, sig);
		check(uc_signal_set_empty(set));
	}
}

static void
dispatch_single_signal(uc_vm_t *vm)
{
	int sig;

	for (sig = 1; sig < UC_SYSTEM_SIGNAL_COUNT; sig++) {
		calls = last = 0;
		uc_vm_signal_raise(vm, sig);
		check(uc_vm_signal_dispatch(vm) == EXCEPTION_NONE);
		check(calls == 1 && last == sig);
	}
}

static void
dispatch_all_signals(uc_vm_t *vm)
{
	int sig;

	calls = last = 0;

	for (sig = 1; sig < UC_SYSTEM_SIGNAL_COUNT; sig++)
		uc_vm_signal_raise(vm, sig);

	check(uc_vm_signal_dispatch(vm) == EXCEPTION_NONE);
	check(calls == UC_SYSTEM_SIGNAL_COUNT - 1);
}

int
main(void)
{
	uc_vm_t vm = { 0 };
	int sig;

	uc_vm_init(&vm, NULL);
	uc_vm_signal_handlers_ensure(&vm);

	for (sig = 1; sig < UC_SYSTEM_SIGNAL_COUNT; sig++)
		ucv_array_set(vm.signal.handler, sig,
			ucv_cfunction_new("handler", handler));

	set_single_signal();
	dispatch_single_signal(&vm);
	dispatch_all_signals(&vm);

	uc_vm_free(&vm);

	return 0;
}
