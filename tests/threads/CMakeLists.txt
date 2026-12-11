FIND_PACKAGE(Threads REQUIRED)

ADD_EXECUTABLE(signal-stress signal_stress.c)
TARGET_LINK_LIBRARIES(signal-stress libucode Threads::Threads)

ADD_TEST(NAME signal-stress COMMAND $<TARGET_FILE:signal-stress>)
