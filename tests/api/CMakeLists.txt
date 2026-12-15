ADD_EXECUTABLE(test-object-api object.c)
TARGET_LINK_LIBRARIES(test-object-api libucode)
ADD_TEST(
	NAME api
	COMMAND valgrind --quiet --leak-check=full --error-exitcode=1 $<TARGET_FILE:test-object-api>
)
