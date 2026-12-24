// NOLINTBEGIN(bugprone-suspicious-stringview-data-usage)
#include "ada/url_aggregator-inl.h"
#include "ada/url_search_params-inl.h"

// A C++ exception must never escape a function of the C API: a C caller cannot
// catch it, so the process would terminate. Every function below is noexcept.
// Those that can throw (in practice, std::bad_alloc) catch the exception and
// report failure through their return value instead, e.g. a NULL handle, a
// NULL ada_owned_string or false. Since handles can therefore be NULL, every
// function treats a NULL handle like an invalid one.
//
// Ada must also build with exceptions disabled (e.g., -fno-exceptions), where
// try and catch do not compile. In that mode nothing can be caught, and a
// failed allocation terminates the process. These macros are undefined at the
// end of this file.
#if defined(__cpp_exceptions) || defined(__EXCEPTIONS) || defined(_CPPUNWIND)
#define ADA_C_TRY try
#define ADA_C_CATCH_ALL catch (...)
#else
#define ADA_C_TRY if (true)
#define ADA_C_CATCH_ALL else
#endif

ada::result<ada::url_aggregator>& get_instance(void* result) noexcept {
  return *(ada::result<ada::url_aggregator>*)result;
}

namespace {

// Returns nullptr if the handle is NULL or holds a failed parse.
ada::url_aggregator* get_url(void* result) noexcept {
  if (result == nullptr) {
    return nullptr;
  }
  ada::result<ada::url_aggregator>& r = get_instance(result);
  return r ? &*r : nullptr;
}

// Returns nullptr if the handle is NULL or invalid.
ada::url_search_params* get_search_params(void* result) noexcept {
  if (result == nullptr) {
    return nullptr;
  }
  auto& r = *(ada::result<ada::url_search_params>*)result;
  return r ? &*r : nullptr;
}

// A mutation that throws partway through may leave the object inconsistent
// (url_aggregator, for example, stores offsets into its buffer). Instead of
// handing that object back to the caller, mark the handle invalid: it is still
// safe to use and to free, and behaves like a failed parse.
template <typename T>
void invalidate(void* result) noexcept {
  *(ada::result<T>*)result = tl::unexpected(ada::errors::type_error);
}

}  // namespace

extern "C" {
typedef void* ada_url;
typedef void* ada_url_search_params;
typedef void* ada_strings;
typedef void* ada_url_search_params_keys_iter;
typedef void* ada_url_search_params_values_iter;
typedef void* ada_url_search_params_entries_iter;

struct ada_string {
  const char* data;
  size_t length;
};

struct ada_owned_string {
  const char* data;
  size_t length;
};

struct ada_string_pair {
  ada_string key;
  ada_string value;
};

ada_string ada_string_create(const char* data, size_t length) noexcept {
  ada_string out{};
  out.data = data;
  out.length = length;
  return out;
}

}  // extern "C"

namespace {

// Calls a string getter of the URL. The getters do not allocate, but they use
// bounds-checked functions such as std::string_view::substr.
template <typename Getter>
ada_string get_string(ada_url result, Getter getter) noexcept {
  const ada::url_aggregator* r = get_url(result);
  if (!r) {
    return ada_string_create(nullptr, 0);
  }
  ADA_C_TRY {
    std::string_view out = getter(*r);
    return ada_string_create(out.data(), out.length());
  }
  ADA_C_CATCH_ALL { return ada_string_create(nullptr, 0); }
}

}  // namespace

extern "C" {

struct ada_url_components {
  /*
   * By using 32-bit integers, we implicitly assume that the URL string
   * cannot exceed 4 GB.
   *
   * https://user:pass@example.com:1234/foo/bar?baz#quux
   *       |     |    |          | ^^^^|       |   |
   *       |     |    |          | |   |       |   `----- hash_start
   *       |     |    |          | |   |       `--------- search_start
   *       |     |    |          | |   `----------------- pathname_start
   *       |     |    |          | `--------------------- port
   *       |     |    |          `----------------------- host_end
   *       |     |    `---------------------------------- host_start
   *       |     `--------------------------------------- username_end
   *       `--------------------------------------------- protocol_end
   */
  uint32_t protocol_end;
  /**
   * Username end is not `omitted` by default (-1) to make username and password
   * getters less costly to implement.
   */
  uint32_t username_end;
  uint32_t host_start;
  uint32_t host_end;
  uint32_t port;
  uint32_t pathname_start;
  uint32_t search_start;
  uint32_t hash_start;
};

ada_url ada_parse(const char* input, size_t length) noexcept {
  ADA_C_TRY {
    return new ada::result<ada::url_aggregator>(
        ada::parse<ada::url_aggregator>(std::string_view(input, length)));
  }
  ADA_C_CATCH_ALL { return nullptr; }
}

ada_url ada_parse_with_base(const char* input, size_t input_length,
                            const char* base, size_t base_length) noexcept {
  ADA_C_TRY {
    auto base_out =
        ada::parse<ada::url_aggregator>(std::string_view(base, base_length));

    if (!base_out) {
      return new ada::result<ada::url_aggregator>(base_out);
    }

    return new ada::result<ada::url_aggregator>(ada::parse<ada::url_aggregator>(
        std::string_view(input, input_length), &base_out.value()));
  }
  ADA_C_CATCH_ALL { return nullptr; }
}

bool ada_can_parse(const char* input, size_t length) noexcept {
  ADA_C_TRY { return ada::can_parse(std::string_view(input, length)); }
  ADA_C_CATCH_ALL { return false; }
}

bool ada_can_parse_with_base(const char* input, size_t input_length,
                             const char* base, size_t base_length) noexcept {
  ADA_C_TRY {
    std::string_view base_view(base, base_length);
    return ada::can_parse(std::string_view(input, input_length), &base_view);
  }
  ADA_C_CATCH_ALL { return false; }
}

void ada_free(ada_url result) noexcept {
  auto* r = (ada::result<ada::url_aggregator>*)result;
  delete r;
}

ada_url ada_copy(ada_url input) noexcept {
  if (input == nullptr) {
    return nullptr;
  }
  ADA_C_TRY {
    ada::result<ada::url_aggregator>& r = get_instance(input);
    if (!r) {
      return new ada::result<ada::url_aggregator>(tl::unexpected(r.error()));
    }
    // Construct the copy in place: the copy constructor of tl::expected copies
    // the value in a noexcept function, so a failure could not be caught here.
    return new ada::result<ada::url_aggregator>(tl::in_place, *r);
  }
  ADA_C_CATCH_ALL { return nullptr; }
}

bool ada_is_valid(ada_url result) noexcept {
  return get_url(result) != nullptr;
}

// caller must free the result with ada_free_owned_string
ada_owned_string ada_get_origin(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  ada_owned_string owned{};
  if (!r) {
    owned.data = nullptr;
    owned.length = 0;
    return owned;
  }
  ADA_C_TRY {
    std::string out = r->get_origin();
    owned.length = out.size();
    // +1 for a trailing NUL. length does not include it. (#1307)
    owned.data = new char[owned.length + 1];
    memcpy((void*)owned.data, out.data(), owned.length);
    const_cast<char*>(owned.data)[owned.length] = '\0';
  }
  ADA_C_CATCH_ALL { return ada_owned_string{nullptr, 0}; }
  return owned;
}

void ada_free_owned_string(ada_owned_string owned) noexcept {
  delete[] owned.data;
}

ada_string ada_get_href(ada_url result) noexcept {
  return get_string(
      result, [](const ada::url_aggregator& url) { return url.get_href(); });
}

ada_string ada_get_username(ada_url result) noexcept {
  return get_string(result, [](const ada::url_aggregator& url) {
    return url.get_username();
  });
}

ada_string ada_get_password(ada_url result) noexcept {
  return get_string(result, [](const ada::url_aggregator& url) {
    return url.get_password();
  });
}

ada_string ada_get_port(ada_url result) noexcept {
  return get_string(
      result, [](const ada::url_aggregator& url) { return url.get_port(); });
}

ada_string ada_get_hash(ada_url result) noexcept {
  return get_string(
      result, [](const ada::url_aggregator& url) { return url.get_hash(); });
}

ada_string ada_get_host(ada_url result) noexcept {
  return get_string(
      result, [](const ada::url_aggregator& url) { return url.get_host(); });
}

ada_string ada_get_hostname(ada_url result) noexcept {
  return get_string(result, [](const ada::url_aggregator& url) {
    return url.get_hostname();
  });
}

ada_string ada_get_pathname(ada_url result) noexcept {
  return get_string(result, [](const ada::url_aggregator& url) {
    return url.get_pathname();
  });
}

ada_string ada_get_search(ada_url result) noexcept {
  return get_string(
      result, [](const ada::url_aggregator& url) { return url.get_search(); });
}

ada_string ada_get_protocol(ada_url result) noexcept {
  return get_string(result, [](const ada::url_aggregator& url) {
    return url.get_protocol();
  });
}

uint8_t ada_get_host_type(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return 0;
  }
  return r->host_type;
}

uint8_t ada_get_scheme_type(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return 0;
  }
  return r->type;
}

bool ada_set_href(ada_url result, const char* input, size_t length) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  ADA_C_TRY { return r->set_href(std::string_view(input, length)); }
  ADA_C_CATCH_ALL {
    invalidate<ada::url_aggregator>(result);
    return false;
  }
}

bool ada_set_host(ada_url result, const char* input, size_t length) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  ADA_C_TRY { return r->set_host(std::string_view(input, length)); }
  ADA_C_CATCH_ALL {
    invalidate<ada::url_aggregator>(result);
    return false;
  }
}

bool ada_set_hostname(ada_url result, const char* input,
                      size_t length) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  ADA_C_TRY { return r->set_hostname(std::string_view(input, length)); }
  ADA_C_CATCH_ALL {
    invalidate<ada::url_aggregator>(result);
    return false;
  }
}

bool ada_set_protocol(ada_url result, const char* input,
                      size_t length) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  ADA_C_TRY { return r->set_protocol(std::string_view(input, length)); }
  ADA_C_CATCH_ALL {
    invalidate<ada::url_aggregator>(result);
    return false;
  }
}

bool ada_set_username(ada_url result, const char* input,
                      size_t length) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  ADA_C_TRY { return r->set_username(std::string_view(input, length)); }
  ADA_C_CATCH_ALL {
    invalidate<ada::url_aggregator>(result);
    return false;
  }
}

bool ada_set_password(ada_url result, const char* input,
                      size_t length) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  ADA_C_TRY { return r->set_password(std::string_view(input, length)); }
  ADA_C_CATCH_ALL {
    invalidate<ada::url_aggregator>(result);
    return false;
  }
}

bool ada_set_port(ada_url result, const char* input, size_t length) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  ADA_C_TRY { return r->set_port(std::string_view(input, length)); }
  ADA_C_CATCH_ALL {
    invalidate<ada::url_aggregator>(result);
    return false;
  }
}

bool ada_set_pathname(ada_url result, const char* input,
                      size_t length) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  ADA_C_TRY { return r->set_pathname(std::string_view(input, length)); }
  ADA_C_CATCH_ALL {
    invalidate<ada::url_aggregator>(result);
    return false;
  }
}

/**
 * Update the search/query of the URL.
 *
 * If a URL has `?` as the search value, passing empty string to this function
 * does not remove the attribute. If you need to remove it, please use
 * `ada_clear_search` method.
 */
void ada_set_search(ada_url result, const char* input, size_t length) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return;
  }
  ADA_C_TRY { r->set_search(std::string_view(input, length)); }
  ADA_C_CATCH_ALL { invalidate<ada::url_aggregator>(result); }
}

/**
 * Update the hash/fragment of the URL.
 *
 * If a URL has `#` as the hash value, passing empty string to this function
 * does not remove the attribute. If you need to remove it, please use
 * `ada_clear_hash` method.
 */
void ada_set_hash(ada_url result, const char* input, size_t length) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return;
  }
  ADA_C_TRY { r->set_hash(std::string_view(input, length)); }
  ADA_C_CATCH_ALL { invalidate<ada::url_aggregator>(result); }
}

void ada_clear_port(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return;
  }
  ADA_C_TRY { r->clear_port(); }
  ADA_C_CATCH_ALL { invalidate<ada::url_aggregator>(result); }
}

/**
 * Removes the hash of the URL.
 *
 * Despite `ada_set_hash` method, this function allows the complete
 * removal of the hash attribute, even if it has a value of `#`.
 */
void ada_clear_hash(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return;
  }
  ADA_C_TRY { r->clear_hash(); }
  ADA_C_CATCH_ALL { invalidate<ada::url_aggregator>(result); }
}

/**
 * Removes the search of the URL.
 *
 * Despite `ada_set_search` method, this function allows the complete
 * removal of the search attribute, even if it has a value of `?`.
 */
void ada_clear_search(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return;
  }
  ADA_C_TRY { r->clear_search(); }
  ADA_C_CATCH_ALL { invalidate<ada::url_aggregator>(result); }
}

bool ada_has_credentials(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  return r->has_credentials();
}

bool ada_has_empty_hostname(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  return r->has_empty_hostname();
}

bool ada_has_hostname(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  return r->has_hostname();
}

bool ada_has_non_empty_username(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  return r->has_non_empty_username();
}

bool ada_has_non_empty_password(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  return r->has_non_empty_password();
}

bool ada_has_port(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  return r->has_port();
}

bool ada_has_password(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  return r->has_password();
}

bool ada_has_hash(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  return r->has_hash();
}

bool ada_has_search(ada_url result) noexcept {
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return false;
  }
  return r->has_search();
}

// returns a pointer to the internal url_aggregator::url_components
const ada_url_components* ada_get_components(ada_url result) noexcept {
  static_assert(sizeof(ada_url_components) == sizeof(ada::url_components));
  ada::url_aggregator* r = get_url(result);
  if (!r) {
    return nullptr;
  }
  return reinterpret_cast<const ada_url_components*>(&r->get_components());
}

ada_owned_string ada_idna_to_unicode(const char* input,
                                     size_t length) noexcept {
  ADA_C_TRY {
    std::string out = ada::idna::to_unicode(std::string_view(input, length));
    ada_owned_string owned{};
    owned.length = out.length();
    owned.data = new char[owned.length + 1];
    memcpy((void*)owned.data, out.data(), owned.length);
    const_cast<char*>(owned.data)[owned.length] = '\0';
    return owned;
  }
  ADA_C_CATCH_ALL { return ada_owned_string{nullptr, 0}; }
}

ada_owned_string ada_idna_to_ascii(const char* input, size_t length) noexcept {
  ADA_C_TRY {
    std::string out = ada::idna::to_ascii(std::string_view(input, length));
    ada_owned_string owned{};
    owned.length = out.size();
    owned.data = new char[owned.length + 1];
    memcpy((void*)owned.data, out.data(), owned.length);
    const_cast<char*>(owned.data)[owned.length] = '\0';
    return owned;
  }
  ADA_C_CATCH_ALL { return ada_owned_string{nullptr, 0}; }
}

ada_url_search_params ada_parse_search_params(const char* input,
                                              size_t length) noexcept {
  ADA_C_TRY {
    return new ada::result<ada::url_search_params>(
        ada::url_search_params(std::string_view(input, length)));
  }
  ADA_C_CATCH_ALL { return nullptr; }
}

void ada_free_search_params(ada_url_search_params result) noexcept {
  auto* r = (ada::result<ada::url_search_params>*)result;
  delete r;
}

ada_owned_string ada_search_params_to_string(
    ada_url_search_params result) noexcept {
  ada::url_search_params* r = get_search_params(result);
  if (!r) return ada_owned_string{nullptr, 0};
  ADA_C_TRY {
    std::string out = r->to_string();
    ada_owned_string owned{};
    owned.length = out.size();
    owned.data = new char[owned.length + 1];
    memcpy((void*)owned.data, out.data(), owned.length);
    const_cast<char*>(owned.data)[owned.length] = '\0';
    return owned;
  }
  ADA_C_CATCH_ALL { return ada_owned_string{nullptr, 0}; }
}

size_t ada_search_params_size(ada_url_search_params result) noexcept {
  ada::url_search_params* r = get_search_params(result);
  if (!r) {
    return 0;
  }
  return r->size();
}

void ada_search_params_sort(ada_url_search_params result) noexcept {
  ada::url_search_params* r = get_search_params(result);
  if (!r) {
    return;
  }
  ADA_C_TRY { r->sort(); }
  ADA_C_CATCH_ALL { invalidate<ada::url_search_params>(result); }
}

void ada_search_params_reset(ada_url_search_params result, const char* input,
                             size_t length) noexcept {
  ada::url_search_params* r = get_search_params(result);
  if (!r) {
    return;
  }
  ADA_C_TRY { r->reset(std::string_view(input, length)); }
  ADA_C_CATCH_ALL { invalidate<ada::url_search_params>(result); }
}

void ada_search_params_append(ada_url_search_params result, const char* key,
                              size_t key_length, const char* value,
                              size_t value_length) noexcept {
  ada::url_search_params* r = get_search_params(result);
  if (!r) {
    return;
  }
  ADA_C_TRY {
    r->append(std::string_view(key, key_length),
              std::string_view(value, value_length));
  }
  ADA_C_CATCH_ALL { invalidate<ada::url_search_params>(result); }
}

void ada_search_params_set(ada_url_search_params result, const char* key,
                           size_t key_length, const char* value,
                           size_t value_length) noexcept {
  ada::url_search_params* r = get_search_params(result);
  if (!r) {
    return;
  }
  ADA_C_TRY {
    r->set(std::string_view(key, key_length),
           std::string_view(value, value_length));
  }
  ADA_C_CATCH_ALL { invalidate<ada::url_search_params>(result); }
}

void ada_search_params_remove(ada_url_search_params result, const char* key,
                              size_t key_length) noexcept {
  ada::url_search_params* r = get_search_params(result);
  if (r) {
    r->remove(std::string_view(key, key_length));
  }
}

void ada_search_params_remove_value(ada_url_search_params result,
                                    const char* key, size_t key_length,
                                    const char* value,
                                    size_t value_length) noexcept {
  ada::url_search_params* r = get_search_params(result);
  if (r) {
    r->remove(std::string_view(key, key_length),
              std::string_view(value, value_length));
  }
}

bool ada_search_params_has(ada_url_search_params result, const char* key,
                           size_t key_length) noexcept {
  ada::url_search_params* r = get_search_params(result);
  if (!r) {
    return false;
  }
  return r->has(std::string_view(key, key_length));
}

bool ada_search_params_has_value(ada_url_search_params result, const char* key,
                                 size_t key_length, const char* value,
                                 size_t value_length) noexcept {
  ada::url_search_params* r = get_search_params(result);
  if (!r) {
    return false;
  }
  return r->has(std::string_view(key, key_length),
                std::string_view(value, value_length));
}

ada_string ada_search_params_get(ada_url_search_params result, const char* key,
                                 size_t key_length) noexcept {
  ada::url_search_params* r = get_search_params(result);
  if (!r) {
    return ada_string_create(nullptr, 0);
  }
  auto found = r->get(std::string_view(key, key_length));
  if (!found.has_value()) {
    return ada_string_create(nullptr, 0);
  }
  return ada_string_create(found->data(), found->length());
}

ada_strings ada_search_params_get_all(ada_url_search_params result,
                                      const char* key,
                                      size_t key_length) noexcept {
  ada::url_search_params* r = get_search_params(result);
  ADA_C_TRY {
    if (!r) {
      return new ada::result<std::vector<std::string>>(
          std::vector<std::string>());
    }
    return new ada::result<std::vector<std::string>>(
        r->get_all(std::string_view(key, key_length)));
  }
  ADA_C_CATCH_ALL { return nullptr; }
}

// next() returns views into the iterator's params, so each C iterator owns a
// copy that outlives ada_free_search_params and later mutations.
struct ada_c_search_params_keys_iter {
  ada::url_search_params params{};
  ada::url_search_params_keys_iter iter = params.get_keys();
};

struct ada_c_search_params_values_iter {
  ada::url_search_params params{};
  ada::url_search_params_values_iter iter = params.get_values();
};

struct ada_c_search_params_entries_iter {
  ada::url_search_params params{};
  ada::url_search_params_entries_iter iter = params.get_entries();
};

ada_url_search_params_keys_iter ada_search_params_get_keys(
    ada_url_search_params result) noexcept {
  ada::url_search_params* r = get_search_params(result);
  ADA_C_TRY {
    if (!r) {
      return new ada_c_search_params_keys_iter{};
    }
    return new ada_c_search_params_keys_iter{*r};
  }
  ADA_C_CATCH_ALL { return nullptr; }
}

ada_url_search_params_values_iter ada_search_params_get_values(
    ada_url_search_params result) noexcept {
  ada::url_search_params* r = get_search_params(result);
  ADA_C_TRY {
    if (!r) {
      return new ada_c_search_params_values_iter{};
    }
    return new ada_c_search_params_values_iter{*r};
  }
  ADA_C_CATCH_ALL { return nullptr; }
}

ada_url_search_params_entries_iter ada_search_params_get_entries(
    ada_url_search_params result) noexcept {
  ada::url_search_params* r = get_search_params(result);
  ADA_C_TRY {
    if (!r) {
      return new ada_c_search_params_entries_iter{};
    }
    return new ada_c_search_params_entries_iter{*r};
  }
  ADA_C_CATCH_ALL { return nullptr; }
}

void ada_free_strings(ada_strings result) noexcept {
  auto* r = (ada::result<std::vector<std::string>>*)result;
  delete r;
}

size_t ada_strings_size(ada_strings result) noexcept {
  auto* r = (ada::result<std::vector<std::string>>*)result;
  if (!r) {
    return 0;
  }
  return (*r)->size();
}

ada_string ada_strings_get(ada_strings result, size_t index) noexcept {
  auto* r = (ada::result<std::vector<std::string>>*)result;
  if (!r || index >= (*r)->size()) {
    return ada_string_create(nullptr, 0);
  }
  std::string_view view = (**r)[index];
  return ada_string_create(view.data(), view.length());
}

void ada_free_search_params_keys_iter(
    ada_url_search_params_keys_iter result) noexcept {
  auto* r = (ada_c_search_params_keys_iter*)result;
  delete r;
}

ada_string ada_search_params_keys_iter_next(
    ada_url_search_params_keys_iter result) noexcept {
  auto* r = (ada_c_search_params_keys_iter*)result;
  if (!r) {
    return ada_string_create(nullptr, 0);
  }
  auto next = r->iter.next();
  if (!next.has_value()) {
    return ada_string_create(nullptr, 0);
  }
  return ada_string_create(next->data(), next->length());
}

bool ada_search_params_keys_iter_has_next(
    ada_url_search_params_keys_iter result) noexcept {
  auto* r = (ada_c_search_params_keys_iter*)result;
  if (!r) {
    return false;
  }
  return r->iter.has_next();
}

void ada_free_search_params_values_iter(
    ada_url_search_params_values_iter result) noexcept {
  auto* r = (ada_c_search_params_values_iter*)result;
  delete r;
}

ada_string ada_search_params_values_iter_next(
    ada_url_search_params_values_iter result) noexcept {
  auto* r = (ada_c_search_params_values_iter*)result;
  if (!r) {
    return ada_string_create(nullptr, 0);
  }
  auto next = r->iter.next();
  if (!next.has_value()) {
    return ada_string_create(nullptr, 0);
  }
  return ada_string_create(next->data(), next->length());
}

bool ada_search_params_values_iter_has_next(
    ada_url_search_params_values_iter result) noexcept {
  auto* r = (ada_c_search_params_values_iter*)result;
  if (!r) {
    return false;
  }
  return r->iter.has_next();
}

void ada_free_search_params_entries_iter(
    ada_url_search_params_entries_iter result) noexcept {
  auto* r = (ada_c_search_params_entries_iter*)result;
  delete r;
}

ada_string_pair ada_search_params_entries_iter_next(
    ada_url_search_params_entries_iter result) noexcept {
  auto* r = (ada_c_search_params_entries_iter*)result;
  if (!r) return {ada_string_create(nullptr, 0), ada_string_create(nullptr, 0)};
  auto next = r->iter.next();
  if (!next.has_value()) {
    return {ada_string_create(nullptr, 0), ada_string_create(nullptr, 0)};
  }
  return ada_string_pair{
      ada_string_create(next->first.data(), next->first.length()),
      ada_string_create(next->second.data(), next->second.length())};
}

bool ada_search_params_entries_iter_has_next(
    ada_url_search_params_entries_iter result) noexcept {
  auto* r = (ada_c_search_params_entries_iter*)result;
  if (!r) {
    return false;
  }
  return r->iter.has_next();
}

void ada_set_max_input_length(uint32_t length) noexcept {
  ada::set_max_input_length(length);
}

uint32_t ada_get_max_input_length() noexcept {
  return ada::get_max_input_length();
}

typedef struct {
  int major;
  int minor;
  int revision;
} ada_version_components;

const char* ada_get_version() noexcept { return ADA_VERSION; }

ada_version_components ada_get_version_components() noexcept {
  return ada_version_components{
      .major = ada::ADA_VERSION_MAJOR,
      .minor = ada::ADA_VERSION_MINOR,
      .revision = ada::ADA_VERSION_REVISION,
  };
}

}  // extern "C"

#undef ADA_C_TRY
#undef ADA_C_CATCH_ALL
// NOLINTEND(bugprone-suspicious-stringview-data-usage)
