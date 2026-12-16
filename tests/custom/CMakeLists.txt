ADD_TEST(
	NAME custom
	COMMAND $<TARGET_FILE:ucode> -L $<TARGET_FILE_DIR:fs_lib>/*.so -S run_tests.uc
	WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
)

IF(BUILD_SANITIZERS)
	# The interpreter and the modules carry the sanitizers themselves here, so
	# the test cases are run with the instrumented interpreter instead of under
	# valgrind.  An error makes the test case process fail right away.
	SET_PROPERTY(TEST custom APPEND PROPERTY ENVIRONMENT
		"UCODE_BIN=$<TARGET_FILE:ucode>"
		"UCODE_LIB=${CMAKE_BINARY_DIR}"
		"ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:print_stacktrace=1"
		"UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1"
	)
ELSE()
	SET_PROPERTY(TEST custom APPEND PROPERTY ENVIRONMENT
		"UCODE_BIN=valgrind --quiet --leak-check=full --child-silent-after-fork=yes --suppressions=${CMAKE_CURRENT_SOURCE_DIR}/valgrind.supp $<TARGET_FILE:ucode>"
		"UCODE_LIB=${CMAKE_BINARY_DIR}"
	)
ENDIF()

# A sanitizer instrumented core alone is of little use for the modules, which
# is why an instrumented build above instrumented every target and needs no
# separate instrumented interpreter.
IF(CMAKE_C_COMPILER_ID STREQUAL "Clang" AND NOT BUILD_SANITIZERS)
	ADD_TEST(
		NAME custom-san
		COMMAND $<TARGET_FILE:ucode> -L $<TARGET_FILE_DIR:fs_lib>/*.so -S run_tests.uc
		WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
	)

	SET_PROPERTY(TEST custom-san APPEND PROPERTY ENVIRONMENT
		"UCODE_BIN=$<TARGET_FILE:ucode-san>"
		"UCODE_LIB=${CMAKE_BINARY_DIR}"
	)
ENDIF()

# Debugger Tests
ADD_TEST(
	NAME debugger
	COMMAND $<TARGET_FILE:ucode> -L $<TARGET_FILE_DIR:fs_lib>/*.so -S 99_debugger/run_debugger_tests.uc
	WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
)

IF(BUILD_SANITIZERS)
	SET_PROPERTY(TEST debugger APPEND PROPERTY ENVIRONMENT
		"UCODE_BIN=$<TARGET_FILE:ucode>"
		"UCODE_LIB=${CMAKE_BINARY_DIR}"
		"ASAN_OPTIONS=detect_leaks=1:halt_on_error=1:print_stacktrace=1"
		"UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1"
	)
ELSE()
	SET_PROPERTY(TEST debugger APPEND PROPERTY ENVIRONMENT
		"UCODE_BIN=valgrind --quiet --leak-check=full $<TARGET_FILE:ucode>"
		"UCODE_LIB=${CMAKE_BINARY_DIR}"
	)
ENDIF()

IF(CMAKE_C_COMPILER_ID STREQUAL "Clang" AND NOT BUILD_SANITIZERS)
	ADD_TEST(
		NAME debugger-san
		COMMAND $<TARGET_FILE:ucode> -L $<TARGET_FILE_DIR:fs_lib>/*.so -S 99_debugger/run_debugger_tests.uc
		WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
	)

	SET_PROPERTY(TEST debugger-san APPEND PROPERTY ENVIRONMENT
		"UCODE_BIN=$<TARGET_FILE:ucode-san>"
		"UCODE_LIB=${CMAKE_BINARY_DIR}"
	)
ENDIF()
