/*
 * Multi-thread signal dispatching stress test.
 *
 * Several threads each own a ucode VM and subscribe a SIGUSR1 handler. A
 * foreign thread without a VM receives signals as well. Every delivery must
 * reach every subscribing VM exactly once, including when the signal is
 * delivered to a thread that owns a VM or to the foreign thread, and blocking
 * sleep() calls in the VM threads must be interrupted by forwarded signals.
 *
 * A separate thread repeatedly creates and frees VMs that request SIG_IGN,
 * stressing registry publication and removal while signals are in flight.
 */

#include <errno.h>
#include <pthread.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#include "ucode/compiler.h"
#include "ucode/lib.h"
#include "ucode/source.h"
#include "ucode/types.h"
#include "ucode/vm.h"

#define WORKER_COUNT 4
#define ROUND_COUNT  30
#define CHURN_COUNT  200
#define SLEEP_MS     3000
#define WAIT_MS      1500

struct worker {
	pthread_t thread;
	uc_vm_t vm;
	atomic_int count;
	atomic_int ready;
	atomic_int stop;
};

static struct worker workers[WORKER_COUNT];
static pthread_t foreign_thread;
static pthread_t churn_thread;
static atomic_int foreign_stop;
static atomic_int churn_stop;

static const char *worker_code =
	"{%\n"
	"signal('USR1', () => { bump(); });\n"
	"%}\n";

static const char *churn_code =
	"{%\n"
	"signal('USR1', 'ignore');\n"
	"%}\n";

static uc_value_t *
bump(uc_vm_t *vm, size_t nargs)
{
	int i;

	for (i = 0; i < WORKER_COUNT; i++) {
		if (&workers[i].vm == vm) {
			atomic_fetch_add(&workers[i].count, 1);
			return ucv_int64_new(atomic_load(&workers[i].count));
		}
	}

	return ucv_int64_new(0);
}

static uc_parse_config_t
make_config(void)
{
	uc_parse_config_t config = {
		.lstrip_blocks = true,
		.trim_blocks = true,
		.strict_declarations = false,
		.setup_signal_handlers = true
	};

	return config;
}

static uc_program_t *
compile_program(uc_parse_config_t *config, const char *code)
{
	uc_source_t *source;
	uc_program_t *program;
	char *error = NULL;
	char *buf = strdup(code);

	if (!buf)
		return NULL;

	source = uc_source_new_buffer("signal-stress", buf, strlen(buf));
	program = uc_compile(config, source, &error);
	uc_source_put(source);

	if (!program) {
		fprintf(stderr, "signal stress: compile error: %s\n",
			error ? error : "unknown error");
		free(error);
	}

	return program;
}

static void *
foreign_main(void *arg)
{
	(void)arg;

	while (!atomic_load(&foreign_stop))
		pause();

	return NULL;
}

static void *
worker_main(void *arg)
{
	struct worker *worker = arg;
	uc_parse_config_t config = make_config();
	uc_program_t *program;
	uc_vm_status_t status;
	uc_exception_type_t ex;
	uc_value_t *duration;

	uc_vm_init(&worker->vm, &config);
	uc_stdlib_load(uc_vm_scope_get(&worker->vm));
	uc_function_register(uc_vm_scope_get(&worker->vm), "bump", bump);

	program = compile_program(&config, worker_code);

	if (!program) {
		uc_vm_free(&worker->vm);
		return NULL;
	}

	status = uc_vm_execute(&worker->vm, program, NULL);
	uc_program_put(program);

	if (status != STATUS_OK) {
		fprintf(stderr, "signal stress: worker setup failed\n");
		uc_vm_free(&worker->vm);
		return NULL;
	}

	while (!atomic_load(&worker->stop)) {
		atomic_store(&worker->ready, 1);

		duration = ucv_int64_new(SLEEP_MS);
		uc_vm_invoke(&worker->vm, "sleep", 1, duration);
		ucv_put(duration);

		atomic_store(&worker->ready, 0);

		ex = uc_vm_signal_dispatch(&worker->vm);

		if (ex != EXCEPTION_NONE) {
			fprintf(stderr, "signal stress: handler raised an exception\n");
			break;
		}
	}

	uc_vm_free(&worker->vm);

	return NULL;
}

static void *
churn_main(void *arg)
{
	uc_parse_config_t config;
	uc_program_t *program;
	uc_vm_t vm;
	int i;

	(void)arg;

	for (i = 0; i < CHURN_COUNT && !atomic_load(&churn_stop); i++) {
		config = make_config();
		memset(&vm, 0, sizeof(vm));

		uc_vm_init(&vm, &config);
		uc_stdlib_load(uc_vm_scope_get(&vm));

		program = compile_program(&config, churn_code);

		if (program) {
			uc_vm_execute(&vm, program, NULL);
			uc_program_put(program);
		}

		uc_vm_free(&vm);
	}

	return NULL;
}

static int64_t
now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);

	return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static bool
wait_ready(int timeout_ms)
{
	int64_t deadline = now_ms() + timeout_ms;
	int i;

	while (now_ms() < deadline) {
		for (i = 0; i < WORKER_COUNT; i++)
			if (!atomic_load(&workers[i].ready))
				break;

		if (i == WORKER_COUNT)
			return true;

		usleep(1000);
	}

	return false;
}

static bool
wait_counts(int target, int timeout_ms)
{
	int64_t deadline = now_ms() + timeout_ms;
	int i;

	while (now_ms() < deadline) {
		for (i = 0; i < WORKER_COUNT; i++)
			if (atomic_load(&workers[i].count) < target)
				break;

		if (i == WORKER_COUNT) {
			for (i = 0; i < WORKER_COUNT; i++)
				if (atomic_load(&workers[i].count) != target)
					return false;

			return true;
		}

		usleep(1000);
	}

	return false;
}

int main(void)
{
	int round, i;
	int expected = ROUND_COUNT * 2;

	for (i = 0; i < WORKER_COUNT; i++) {
		atomic_init(&workers[i].count, 0);
		atomic_init(&workers[i].ready, 0);
		atomic_init(&workers[i].stop, 0);

		if (pthread_create(&workers[i].thread, NULL, worker_main,
		                   &workers[i]) != 0) {
			fprintf(stderr, "signal stress: pthread_create failed: %s\n",
				strerror(errno));
			return 1;
		}
	}

	if (!wait_ready(5000)) {
		fprintf(stderr, "signal stress: workers did not become ready\n");
		return 1;
	}

	if (pthread_create(&foreign_thread, NULL, foreign_main, NULL) != 0) {
		fprintf(stderr, "signal stress: pthread_create failed: %s\n",
			strerror(errno));
		return 1;
	}

	if (pthread_create(&churn_thread, NULL, churn_main, NULL) != 0) {
		fprintf(stderr, "signal stress: pthread_create failed: %s\n",
			strerror(errno));
		return 1;
	}

	for (round = 0; round < ROUND_COUNT; round++) {
		if (!wait_ready(WAIT_MS)) {
			fprintf(stderr, "signal stress: workers not ready for round %d\n",
				round);
			return 1;
		}

		/* Give the workers time to actually enter sleep(). */
		usleep(100000);

		/* Delivered to a thread without a VM: must be forwarded to all VMs. */
		pthread_kill(foreign_thread, SIGUSR1);

		if (!wait_counts(2 * round + 1, WAIT_MS)) {
			fprintf(stderr, "signal stress: foreign delivery failed in round %d\n",
				round);
			return 1;
		}

		if (!wait_ready(WAIT_MS)) {
			fprintf(stderr, "signal stress: workers not ready for round %d\n",
				round);
			return 1;
		}

		/* Give the workers time to actually enter sleep(). */
		usleep(100000);

		/* Delivered to a thread owning a VM: must wake the other VMs too. */
		pthread_kill(workers[round % WORKER_COUNT].thread, SIGUSR1);

		if (!wait_counts(2 * round + 2, WAIT_MS)) {
			fprintf(stderr, "signal stress: VM delivery failed in round %d\n",
				round);
			return 1;
		}
	}

	atomic_store(&churn_stop, 1);

	for (i = 0; i < WORKER_COUNT; i++)
		atomic_store(&workers[i].stop, 1);

	for (i = 0; i < WORKER_COUNT; i++)
		pthread_join(workers[i].thread, NULL);

	atomic_store(&foreign_stop, 1);
	pthread_cancel(foreign_thread);
	pthread_join(foreign_thread, NULL);

	pthread_join(churn_thread, NULL);

	for (i = 0; i < WORKER_COUNT; i++) {
		if (atomic_load(&workers[i].count) != expected) {
			fprintf(stderr,
				"signal stress: worker %d received %d callbacks, expected %d\n",
				i, atomic_load(&workers[i].count), expected);
			return 1;
		}
	}

	printf("signal stress: %d workers, %d deliveries, %d callbacks each\n",
	       WORKER_COUNT, expected, expected);

	return 0;
}
