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

namespace {
bool fail_allocations = false;

// While an instance is alive, every call to operator new throws
// std::bad_alloc. Do not call gtest assertions inside its scope: they
// allocate too.
class out_of_memory_scope {
 public:
  out_of_memory_scope() { fail_allocations = true; }
  ~out_of_memory_scope() { fail_allocations = false; }
  out_of_memory_scope(const out_of_memory_scope&) = delete;
  out_of_memory_scope& operator=(const out_of_memory_scope&) = delete;
};
}  // namespace

// Every non-aligned form of operator new and delete is replaced, so that all
// of them consistently use malloc and free (sanitizers check that they match).
void* operator new(std::size_t size) {
  if (fail_allocations) {
    throw std::bad_alloc();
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
