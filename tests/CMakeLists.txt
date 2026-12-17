#
# Source files should be just ASCII
#
find_program(FIND find)
find_program(GREP grep)
if(FIND AND GREP)
  add_test(
      NAME just_ascii
      COMMAND sh -c "\
${FIND} include src tests tools benchmarks \\( -name '*.h' -o -name '*.txt' -o -name '*.cpp' \\) -type f -exec ${GREP} -lP '[^\\x00-\\x7F]' '{}' + | ${GREP} -q . && exit 1 || exit 0"
      WORKING_DIRECTORY "${PROJECT_SOURCE_DIR}"
  )
endif()

add_subdirectory(wpt)

set(ADA_TEST_INCLUDE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/../)
if(MSVC)
  add_compile_options("/Zi" "/EHsc" "/GR")
  add_compile_options("$<$<C_COMPILER_ID:MSVC>:/utf-8>")
  add_compile_options("$<$<CXX_COMPILER_ID:MSVC>:/utf-8>")
endif()

if(ADA_LOGGING)
  add_compile_definitions(ADA_LOGGING=1)
endif()

if(ADA_INCLUDE_URL_PATTERN)
  add_compile_definitions(ADA_INCLUDE_URL_PATTERN=1)
else()
  add_compile_definitions(ADA_INCLUDE_URL_PATTERN=0)
endif()

if(ADA_NEON_SAFE_ZERO_CHECK)
  add_compile_definitions(ADA_NEON_SAFE_ZERO_CHECK=1)
else()
  add_compile_definitions(ADA_NEON_SAFE_ZERO_CHECK=0)
endif()

if(ADA_TESTING)
  add_compile_definitions(ADA_TESTING=1)
endif()

include(${PROJECT_SOURCE_DIR}/cmake/add-cpp-test.cmake)
link_libraries(ada)

add_cpp_test(basic_fuzzer)
add_cpp_test(max_length_fuzzer)

if(MSVC AND BUILD_SHARED_LIBS)
  # Copy the ada dll into the directory
  add_custom_command(TARGET basic_fuzzer PRE_BUILD        # Adds a pre-build event
    COMMAND ${CMAKE_COMMAND} -E copy_if_different  # which executes "cmake -E copy_if_different..."
        "$<TARGET_FILE:ada>"      # <--this is in-file
        "$<TARGET_FILE_DIR:basic_fuzzer>")                 # <--this is out-file path
endif()

# Some users (e.g., Node.js) build ada with exceptions disabled. Only checks
# that the library compiles.
if(NOT MSVC)
  add_library(ada_no_exceptions OBJECT ${PROJECT_SOURCE_DIR}/src/ada.cpp)
  target_include_directories(ada_no_exceptions PRIVATE ${PROJECT_SOURCE_DIR}/src)
  # The std::regex provider needs exceptions.
  target_compile_options(ada_no_exceptions PRIVATE -fno-exceptions -UADA_USE_UNSAFE_STD_REGEX_PROVIDER)
endif()

macro(add_gtest_test exe cpp)
  add_executable(${exe} ${cpp})
  target_link_libraries(${exe} PRIVATE simdjson GTest::gtest_main)
  # Use PRE_TEST discovery mode for cross-compilation where the test binary
  # cannot be executed at build time (e.g., LoongArch via QEMU).
  # Use POST_BUILD (default) for native builds to avoid DLL/PATH issues on Windows.
  if(CMAKE_CROSSCOMPILING)
    set(GTEST_DISCOVERY_MODE PRE_TEST)
  else()
    set(GTEST_DISCOVERY_MODE POST_BUILD)
  endif()
  gtest_discover_tests(${exe}
    DISCOVERY_MODE ${GTEST_DISCOVERY_MODE}
    PROPERTIES TEST_DISCOVERY_TIMEOUT 600
  )
  set_source_files_properties(${cpp} PROPERTIES SKIP_LINTING ON)
endmacro()

if(MSVC AND BUILD_SHARED_LIBS)
  message(STATUS "For some tests we use Google Test and it fails when building a DLL.")
  message(STATUS "Thus the tests are disabled. Sorry.")
else()
  include(GoogleTest)
  add_gtest_test(wpt_url_tests wpt_url_tests.cpp)
  if(ADA_INCLUDE_URL_PATTERN)
  add_gtest_test(wpt_urlpattern_tests wpt_urlpattern_tests.cpp)
  add_gtest_test(url_pattern_list_tests url_pattern_list_tests.cpp)
  endif()
  add_gtest_test(url_components url_components.cpp)
  add_gtest_test(basic_tests basic_tests.cpp)
  add_gtest_test(ipv4_fast_path_tests ipv4_fast_path_tests.cpp)
  add_gtest_test(from_file_tests from_file_tests.cpp)
  add_gtest_test(ada_c ada_c.cpp)
  add_gtest_test(ada_c_allocation_failure ada_c_allocation_failure.cpp)
  add_gtest_test(url_search_params url_search_params.cpp)
  add_gtest_test(max_input_length max_input_length.cpp)

  if("${CMAKE_CXX_COMPILER_ID}" STREQUAL "GNU")
    if (CMAKE_CXX_COMPILER_VERSION VERSION_LESS 9)
      target_link_libraries(wpt_url_tests PUBLIC stdc++fs)
      target_link_libraries(wpt_urlpattern_tests PUBLIC stdc++fs)
      target_link_libraries(url_components PUBLIC stdc++fs)
      target_link_libraries(url_search_params PUBLIC stdc++fs)
    endif()
  endif()

  if(MSVC OR MINGW)
    target_compile_definitions(wpt_url_tests PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_definitions(wpt_urlpattern_tests PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_definitions(url_components PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_definitions(basic_fuzzer PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_definitions(from_file_tests PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_definitions(basic_tests PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_definitions(url_search_params PRIVATE _CRT_SECURE_NO_WARNINGS)
  endif()
endif()
