// Checks that the C API reports allocation failures through its return values
// instead of letting std::bad_alloc escape into C code.
//
// This test replaces the global operator new, so it lives in its own
// executable to keep the replacement away from every other test.
#include <cstdlib>
#include <new>
#include <string>
#include <string_view>

#include "gtest/gtest.h"
extern "C" {
#include "ada_c.h"
}

// These tests cannot run everywhere:
// - MemorySanitizer defines operator new itself, so that replacing it fails to
//   link.
// - The debug iterators of the Microsoft STL allocate in functions that are
//   noexcept, such as the move constructor of std::string. A failure there
//   terminates the process, whatever ada does.
// - Without exceptions, allocation failures cannot be reported.
#if defined(__has_feature)
#if __has_feature(memory_sanitizer)
#define ADA_SKIP_ALLOCATION_FAILURE_TESTS 1
#endif
#endif
#if defined(_ITERATOR_DEBUG_LEVEL) && _ITERATOR_DEBUG_LEVEL > 0
#define ADA_SKIP_ALLOCATION_FAILURE_TESTS 1
#endif
#if !defined(__cpp_exceptions) && !defined(__EXCEPTIONS) && !defined(_CPPUNWIND)
#define ADA_SKIP_ALLOCATION_FAILURE_TESTS 1
#endif

#ifdef ADA_SKIP_ALLOCATION_FAILURE_TESTS

TEST(ada_c_allocation_failure, skipped) {
  GTEST_SKIP() << "operator new cannot be made to fail in this configuration";
}

#else

namespace {
bool fail_allocations = false;
// How many allocations still succeed once fail_allocations is set.
size_t allocations_left = 0;
bool allocation_failed = false;

// While an instance is alive, operator new throws std::bad_alloc after the
// given number of successful calls. Do not call gtest assertions inside its
// scope: they allocate too.
class out_of_memory_scope {
 public:
  explicit out_of_memory_scope(size_t successful_allocations = 0) {
    allocations_left = successful_allocations;
    allocation_failed = false;
    fail_allocations = true;
  }
  ~out_of_memory_scope() { fail_allocations = false; }
  out_of_memory_scope(const out_of_memory_scope&) = delete;
  out_of_memory_scope& operator=(const out_of_memory_scope&) = delete;
};
}  // namespace

// Every non-aligned form of operator new and delete is replaced, so that all
// of them consistently use malloc and free (sanitizers check that they match).
void* operator new(std::size_t size) {
  if (fail_allocations) {
    if (allocations_left == 0) {
      allocation_failed = true;
      throw std::bad_alloc();
    }
    allocations_left--;
  }
  if (void* p = std::malloc(size == 0 ? 1 : size)) {
    return p;
  }
  throw std::bad_alloc();
}

void* operator new(std::size_t size, const std::nothrow_t&) noexcept {
  try {
    return operator new(size);
  } catch (...) {
    return nullptr;
  }
}

void* operator new[](std::size_t size) { return operator new(size); }
void* operator new[](std::size_t size, const std::nothrow_t&) noexcept {
  return operator new(size, std::nothrow);
}

void operator delete(void* p) noexcept { std::free(p); }
void operator delete[](void* p) noexcept { std::free(p); }
void operator delete(void* p, std::size_t) noexcept { std::free(p); }
void operator delete[](void* p, std::size_t) noexcept { std::free(p); }
void operator delete(void* p, const std::nothrow_t&) noexcept { std::free(p); }
void operator delete[](void* p, const std::nothrow_t&) noexcept {
  std::free(p);
}

TEST(ada_c_allocation_failure, parse) {
  std::string_view input = "https://example.com/path";
  ada_url url;
  ada_url with_base;
  {
    out_of_memory_scope oom;
    url = ada_parse(input.data(), input.size());
    with_base = ada_parse_with_base("/x", 2, input.data(), input.size());
    // ada_can_parse may not need to allocate at all, so either answer is
    // fine: it only has to return instead of throwing.
    (void)ada_can_parse(input.data(), input.size());
    (void)ada_can_parse_with_base("/x", 2, input.data(), input.size());
  }
  ASSERT_EQ(url, nullptr);
  ASSERT_EQ(with_base, nullptr);
}

TEST(ada_c_allocation_failure, copy_and_origin) {
  std::string_view input = "https://example.com/path";
  ada_url url = ada_parse(input.data(), input.size());
  ASSERT_TRUE(ada_is_valid(url));

  ada_url copy;
  ada_owned_string origin;
  {
    out_of_memory_scope oom;
    copy = ada_copy(url);
    origin = ada_get_origin(url);
  }
  ASSERT_EQ(copy, nullptr);
  ASSERT_EQ(origin.data, nullptr);
  ASSERT_EQ(origin.length, 0);

  // Read-only calls do not change the URL.
  ASSERT_TRUE(ada_is_valid(url));
  ada_free(url);
}

TEST(ada_c_allocation_failure, idna) {
  std::string_view input = "stra\u00dfe.de";
  ada_owned_string ascii;
  ada_owned_string unicode;
  {
    out_of_memory_scope oom;
    ascii = ada_idna_to_ascii(input.data(), input.size());
    unicode = ada_idna_to_unicode(input.data(), input.size());
  }
  ASSERT_EQ(ascii.data, nullptr);
  ASSERT_EQ(unicode.data, nullptr);
  ada_free_owned_string(ascii);
  ada_free_owned_string(unicode);
}

// A setter that fails partway may leave the URL half-updated, so the handle is
// marked invalid instead. It must still be safe to use and to free.
TEST(ada_c_allocation_failure, setter_invalidates_url) {
  std::string_view input = "https://example.com/path";
  // Long enough that the URL's internal buffer has to grow.
  std::string long_path(4096, 'a');
  ada_url url = ada_parse(input.data(), input.size());
  ASSERT_TRUE(ada_is_valid(url));

  bool set;
  {
    out_of_memory_scope oom;
    set = ada_set_pathname(url, long_path.data(), long_path.size());
  }
  ASSERT_FALSE(set);
  ASSERT_FALSE(ada_is_valid(url));
  ASSERT_EQ(ada_get_href(url).data, nullptr);
  ASSERT_FALSE(ada_set_href(url, input.data(), input.size()));
  ada_free(url);
}

TEST(ada_c_allocation_failure, search_params) {
  std::string_view input = "a=1&b=2";
  std::string long_value(4096, 'v');
  ada_url_search_params parsed;
  ada_url_search_params params =
      ada_parse_search_params(input.data(), input.size());
  ASSERT_EQ(ada_search_params_size(params), 2);

  ada_strings all;
  ada_url_search_params_keys_iter keys;
  ada_owned_string serialized;
  {
    out_of_memory_scope oom;
    parsed = ada_parse_search_params(input.data(), input.size());
    all = ada_search_params_get_all(params, "a", 1);
    keys = ada_search_params_get_keys(params);
    serialized = ada_search_params_to_string(params);
    ada_search_params_append(params, "c", 1, long_value.data(),
                             long_value.size());
  }
  ASSERT_EQ(parsed, nullptr);
  ASSERT_EQ(all, nullptr);
  ASSERT_EQ(ada_strings_size(all), 0);
  ASSERT_EQ(keys, nullptr);
  ASSERT_FALSE(ada_search_params_keys_iter_has_next(keys));
  ASSERT_EQ(serialized.data, nullptr);
  // The failed append invalidated the params, which now behave as empty.
  ASSERT_EQ(ada_search_params_size(params), 0);
  ada_free_search_params(params);
}

// Runs the operation again and again, failing its first allocation, then its
// second one, and so on until it succeeds. The operation gets a fresh handle
// each time. After a failure, the handle must be safe to use and to free.
// Returns the number of allocations that were made to fail.
template <typename Operation>
size_t fail_each_allocation_url(std::string_view input, Operation operation) {
  for (size_t n = 0;; n++) {
    ada_url url = ada_parse(input.data(), input.size());
    {
      out_of_memory_scope oom(n);
      operation(url);
    }
    const bool failed = allocation_failed;
    if (ada_is_valid(url)) {
      // Whatever happened, a valid URL must be consistent.
      ada_string href = ada_get_href(url);
      EXPECT_TRUE(ada_can_parse(href.data, href.length));
    } else {
      EXPECT_TRUE(failed);
      EXPECT_EQ(ada_get_href(url).data, nullptr);
      EXPECT_EQ(ada_get_pathname(url).data, nullptr);
    }
    ada_free(url);
    if (!failed) {
      return n;
    }
  }
}

template <typename Operation>
size_t fail_each_allocation_params(std::string_view input,
                                   Operation operation) {
  for (size_t n = 0;; n++) {
    ada_url_search_params params =
        ada_parse_search_params(input.data(), input.size());
    {
      out_of_memory_scope oom(n);
      operation(params);
    }
    const bool failed = allocation_failed;
    if (!failed) {
      EXPECT_GT(ada_search_params_size(params), 0);
    }
    ada_free_search_params(params);
    if (!failed) {
      return n;
    }
  }
}

TEST(ada_c_allocation_failure, each_allocation_parse) {
  // Long enough to defeat the small string optimization, with a host that
  // needs IDNA processing and a path that needs normalization.
  const std::string input =
      "https://us er:p ass@stra\xc3\x9f"
      "e.example:8080/a/../" +
      std::string(256, 'p') + " ?q=\xc3\xa9#h h";
  size_t failures = 0;
  for (size_t n = 0;; n++) {
    ada_url url;
    ada_url with_base;
    {
      out_of_memory_scope oom(n);
      url = ada_parse(input.data(), input.size());
    }
    const bool failed = allocation_failed;
    {
      out_of_memory_scope oom(n);
      with_base = ada_parse_with_base("../x y", 6, input.data(), input.size());
    }
    const bool base_failed = allocation_failed;
    {
      out_of_memory_scope oom(n);
      (void)ada_can_parse(input.data(), input.size());
      (void)ada_can_parse_with_base("../x y", 6, input.data(), input.size());
    }
    const bool can_parse_failed = allocation_failed;
    ASSERT_EQ(url == nullptr, failed);
    ASSERT_EQ(with_base == nullptr, base_failed);
    ada_free(url);
    ada_free(with_base);
    if (!failed && !base_failed && !can_parse_failed) {
      break;
    }
    failures++;
  }
  ASSERT_GT(failures, 1);
}

TEST(ada_c_allocation_failure, each_allocation_copy) {
  const std::string input = "https://example.com/" + std::string(256, 'p');
  size_t failures = fail_each_allocation_url(input, [](ada_url url) {
    ada_url copy = ada_copy(url);
    if ((copy == nullptr) != allocation_failed) {
      std::abort();
    }
    ada_free(copy);
  });
  // The handle, then the buffer of the URL.
  ASSERT_GE(failures, 2);

  // Copying a failed parse gives a failed parse.
  ada_url invalid = ada_parse("not a url", 9);
  ada_url copy = ada_copy(invalid);
  ASSERT_NE(copy, nullptr);
  ASSERT_FALSE(ada_is_valid(copy));
  ada_free(copy);
  ada_free(invalid);
}

TEST(ada_c_allocation_failure, each_allocation_url_setters) {
  const std::string input =
      "https://user:pass@example.com:8080/" + std::string(64, 'p') + "?q#h";
  const std::string path = "/a b/../" + std::string(512, 'a');
  const std::string host =
      "stra\xc3\x9f"
      "e." +
      std::string(60, 'b') + ".example";
  const std::string href = "https://" + host + path;
  using setter = bool (*)(ada_url, const char*, size_t);
  const auto check = [&input](setter set, const std::string& value) {
    return fail_each_allocation_url(input, [set, &value](ada_url url) {
      set(url, value.data(), value.size());
    });
  };
  EXPECT_GT(check(ada_set_href, href), 0);
  EXPECT_GT(check(ada_set_host, host), 0);
  EXPECT_GT(check(ada_set_hostname, host), 0);
  EXPECT_GT(check(ada_set_username, path), 0);
  EXPECT_GT(check(ada_set_password, path), 0);
  EXPECT_GT(check(ada_set_pathname, path), 0);
  check(ada_set_protocol, "wss");
  check(ada_set_port, "12345");

  using void_setter = void (*)(ada_url, const char*, size_t);
  const auto check_void = [&input](void_setter set, const std::string& value) {
    return fail_each_allocation_url(input, [set, &value](ada_url url) {
      set(url, value.data(), value.size());
    });
  };
  EXPECT_GT(check_void(ada_set_search, path), 0);
  EXPECT_GT(check_void(ada_set_hash, path), 0);

  fail_each_allocation_url(input, [](ada_url url) {
    ada_clear_port(url);
    ada_clear_search(url);
    ada_clear_hash(url);
  });
}

TEST(ada_c_allocation_failure, each_allocation_search_params) {
  const std::string value(128, 'v');
  const std::string input = "a=" + value + "&b=" + value + "&a=" + value;
  const std::string replacement = "x=" + value + "&y=" + value;

  // Resetting copies its input, clears the existing pairs, then adds the new
  // ones: allocations can fail before and after the params are modified.
  EXPECT_GT(
      fail_each_allocation_params(
          input,
          [&replacement](ada_url_search_params params) {
            ada_search_params_reset(params, replacement.data(),
                                    replacement.size());
            if (allocation_failed && ada_search_params_size(params) != 0) {
              std::abort();
            }
          }),
      2);
  EXPECT_GT(fail_each_allocation_params(
                input,
                [&value](ada_url_search_params params) {
                  ada_search_params_append(params, value.data(), value.size(),
                                           value.data(), value.size());
                }),
            1);
  const std::string longer(1024, 'w');
  EXPECT_GT(fail_each_allocation_params(
                input,
                [&longer](ada_url_search_params params) {
                  ada_search_params_set(params, "a", 1, longer.data(),
                                        longer.size());
                }),
            0);
  EXPECT_GT(fail_each_allocation_params(
                input,
                [](ada_url_search_params params) {
                  ada_free_strings(ada_search_params_get_all(params, "a", 1));
                  ada_free_search_params_keys_iter(
                      ada_search_params_get_keys(params));
                  ada_free_search_params_values_iter(
                      ada_search_params_get_values(params));
                  ada_free_search_params_entries_iter(
                      ada_search_params_get_entries(params));
                  ada_free_owned_string(ada_search_params_to_string(params));
                }),
            4);

  // Enough pairs for the sort to ask for a temporary buffer. The standard
  // library falls back to sorting in place when it cannot have one.
  std::string many;
  for (char c = 'z'; c >= 'a'; c--) {
    many += std::string(1, c) + "=1&";
  }
  fail_each_allocation_params(many, [](ada_url_search_params params) {
    ada_search_params_sort(params);
  });
}

#endif  // ADA_SKIP_ALLOCATION_FAILURE_TESTS
