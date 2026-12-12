ADD_EXECUTABLE(test-object-api object.c)
TARGET_LINK_LIBRARIES(test-object-api libucode)
ADD_TEST(
	NAME api
	COMMAND valgrind --quiet --leak-check=full --error-exitcode=1 $<TARGET_FILE:test-object-api>
)

ADD_EXECUTABLE(test-stringbuf-api stringbuf.c)
TARGET_LINK_LIBRARIES(test-stringbuf-api libucode)
ADD_TEST(
	NAME api-stringbuf
	COMMAND valgrind --quiet --leak-check=full --error-exitcode=1 $<TARGET_FILE:test-stringbuf-api>
)
