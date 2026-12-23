find_package(Check REQUIRED)
find_package(Threads REQUIRED)
include_directories(${Check_INCLUDE_DIRS})

# compile as static libraries since libcheck.a is also static
add_library(test_accessor STATIC test_accessor.c)
target_link_libraries(test_accessor vmi_shared ${Check_LIBRARIES})

add_library(test_cache STATIC test_cache.c)
target_link_libraries(test_cache vmi_shared ${Check_LIBRARIES})

add_library(test_getvapages STATIC test_getvapages.c)
target_link_libraries(test_getvapages vmi_shared ${Check_LIBRARIES})

add_library(test_init STATIC test_init.c)
target_link_libraries(test_init vmi_shared ${Check_LIBRARIES})

add_library(test_peparse STATIC test_peparse.c)
target_link_libraries(test_peparse vmi_shared ${Check_LIBRARIES})

add_library(test_print STATIC test_print.c)
target_include_directories(test_print PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
target_link_libraries(test_print vmi_shared ${Check_LIBRARIES})

add_library(test_read STATIC test_read.c)
target_link_libraries(test_read vmi_shared ${Check_LIBRARIES})

add_library(test_translate STATIC test_translate.c)
target_link_libraries(test_translate vmi_shared ${Check_LIBRARIES})

add_library(test_util STATIC test_util.c)
target_include_directories(test_util PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
target_link_libraries(test_util vmi_shared ${Check_LIBRARIES})

add_library(test_write STATIC test_write.c)
target_include_directories(test_write PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
target_link_libraries(test_write vmi_shared ${Check_LIBRARIES})

add_executable(check_libvmi check_runner.c)
target_compile_options(check_libvmi PRIVATE ${Check_CFLAGS})
# link with threads: workaround link issue
# https://github.com/libcheck/check/issues/48)
target_link_libraries(check_libvmi vmi_shared ${Check_LIBRARIES} ${CMAKE_THREAD_LIBS_INIT})
# output in current directory
set_target_properties(check_libvmi
    PROPERTIES RUNTIME_OUTPUT_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR})

target_link_libraries(check_libvmi test_accessor)
target_link_libraries(check_libvmi test_cache)
target_link_libraries(check_libvmi test_getvapages)
target_link_libraries(check_libvmi test_init)
target_link_libraries(check_libvmi test_peparse)
target_link_libraries(check_libvmi test_print)
target_link_libraries(check_libvmi test_read)
target_link_libraries(check_libvmi test_translate)
target_link_libraries(check_libvmi test_util)
target_link_libraries(check_libvmi test_write test_helpers)

# offline unit test runner (no root or live VM required)
add_library(test_helpers STATIC test_helpers.c)
target_include_directories(test_helpers PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
target_link_libraries(test_helpers vmi_shared ${Check_LIBRARIES} ${GLIB_LIBRARIES})

add_library(test_events STATIC test_events.c)
target_include_directories(test_events PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
target_link_libraries(test_events vmi_shared ${Check_LIBRARIES} ${GLIB_LIBRARIES})

add_library(test_json_profiles STATIC test_json_profiles.c)
target_include_directories(test_json_profiles PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR} ${JSON-C_INCLUDE_DIRS})
target_link_libraries(test_json_profiles vmi_shared ${Check_LIBRARIES} ${GLIB_LIBRARIES} ${JSON-C_LIBRARIES})

add_library(test_arch_pagetables STATIC test_arch_pagetables.c)
target_include_directories(test_arch_pagetables PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
target_link_libraries(test_arch_pagetables vmi_shared ${Check_LIBRARIES} ${GLIB_LIBRARIES})

add_library(test_linux_offline STATIC test_linux_offline.c)
target_include_directories(test_linux_offline PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
target_link_libraries(test_linux_offline vmi_shared ${Check_LIBRARIES} ${GLIB_LIBRARIES})

add_library(test_windows_offline STATIC test_windows_offline.c)
target_include_directories(test_windows_offline PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
target_link_libraries(test_windows_offline vmi_shared ${Check_LIBRARIES} ${GLIB_LIBRARIES})

add_library(test_xen_events_unit STATIC test_xen_events_unit.c)
target_include_directories(test_xen_events_unit PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
target_link_libraries(test_xen_events_unit vmi_shared ${Check_LIBRARIES} ${GLIB_LIBRARIES})

add_library(test_core_extra STATIC test_core_extra.c)
target_include_directories(test_core_extra PRIVATE ${CMAKE_SOURCE_DIR} ${CMAKE_BINARY_DIR})
target_link_libraries(test_core_extra vmi_shared ${Check_LIBRARIES} ${GLIB_LIBRARIES})

add_executable(check_libvmi_unit check_unit_runner.c)
target_compile_options(check_libvmi_unit PRIVATE ${Check_CFLAGS})
target_link_libraries(check_libvmi_unit
    vmi_shared
    ${Check_LIBRARIES}
    ${CMAKE_THREAD_LIBS_INIT}
    test_print
    test_util
    test_write
    test_helpers
    test_events
    test_json_profiles
    test_arch_pagetables
    test_linux_offline
    test_windows_offline
    test_xen_events_unit
    test_core_extra)

# tests
add_test(NAME test_libvmi
    COMMAND check_libvmi)
add_test(NAME unit_libvmi
    COMMAND check_libvmi_unit)

# add "check" target, to keep autotools compatibility
# Note: "check" is already used by CMake as a Utility target,
# we cannot use it
add_custom_target(
    check_integration
    COMMAND make test
    COMMAND vmi-process-list $ENV{LIBVMI_CHECK_TESTVM}
    COMMAND vmi-module-list $ENV{LIBVMI_CHECK_TESTVM}
    DEPENDS check_libvmi vmi-process-list vmi-module-list
    VERBATIM
    WORKING_DIRECTORY ${CMAKE_BINARY_DIR}
)
