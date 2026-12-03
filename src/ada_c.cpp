// NOLINTBEGIN(bugprone-exception-escape,
// bugprone-suspicious-stringview-data-usage)
#include "ada/url_aggregator-inl.h"
#include "ada/url_search_params-inl.h"

ada::result<ada::url_aggregator>& get_instance(void* result) noexcept {
  return *(ada::result<ada::url_aggregator>*)result;
}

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

ada_string ada_string_create(const char* data, size_t length) {
  ada_string out{};
  out.data = data;
  out.length = length;
  return out;
}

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
}  // extern "C"

namespace {

inline ada::url_aggregator* get_valid_url(ada_url result) noexcept {
  ada::result<ada::url_aggregator>& r = get_instance(result);
  return r ? &r.value() : nullptr;
}

inline ada::url_search_params* get_valid_search_params(
    ada_url_search_params result) noexcept {
  auto& r = *static_cast<ada::result<ada::url_search_params>*>(result);
  return r ? &r.value() : nullptr;
}

inline ada_string to_ada_string(std::string_view view) noexcept {
  return ada_string_create(view.data(), view.length());
}

inline ada_owned_string make_owned_string(std::string_view out) noexcept {
  ada_owned_string owned{};
  owned.length = out.size();
  // +1 for a trailing NUL. length does not include it. (#1307)
  char* buf = new char[owned.length + 1];
  memcpy(buf, out.data(), owned.length);
  buf[owned.length] = '\0';
  owned.data = buf;
  return owned;
}

template <auto Getter>
inline ada_string get_url_string(ada_url result) noexcept {
  if (auto* url = get_valid_url(result)) {
    return to_ada_string((url->*Getter)());
  }
  return ada_string_create(nullptr, 0);
}

template <auto Setter>
inline bool set_url_string(ada_url result, const char* input,
                           size_t length) noexcept {
  auto* url = get_valid_url(result);
  return url && (url->*Setter)(std::string_view(input, length));
}

template <auto Predicate>
inline bool check_url_flag(ada_url result) noexcept {
  auto* url = get_valid_url(result);
  return url && (url->*Predicate)();
}

// next() returns views into the iterator's params, so each C iterator owns a
// copy that outlives ada_free_search_params and later mutations.
template <typename Iter, Iter (ada::url_search_params::*MakeIter)()>
struct ada_c_search_params_iter {
  ada::url_search_params params{};
  Iter iter = (params.*MakeIter)();
};

using ada_c_search_params_keys_iter =
    ada_c_search_params_iter<ada::url_search_params_keys_iter,
                             &ada::url_search_params::get_keys>;
using ada_c_search_params_values_iter =
    ada_c_search_params_iter<ada::url_search_params_values_iter,
                             &ada::url_search_params::get_values>;
using ada_c_search_params_entries_iter =
    ada_c_search_params_iter<ada::url_search_params_entries_iter,
                             &ada::url_search_params::get_entries>;

template <typename Wrapper>
inline void* make_search_params_iter(ada_url_search_params result) {
  if (auto* params = get_valid_search_params(result)) {
    return new Wrapper{*params};
  }
  return new Wrapper{};
}

template <typename Wrapper>
inline ada_string search_params_string_iter_next(void* result) {
  auto* r = static_cast<Wrapper*>(result);
  if (!r) {
    return ada_string_create(nullptr, 0);
  }
  auto next = r->iter.next();
  if (!next.has_value()) {
    return ada_string_create(nullptr, 0);
  }
  return to_ada_string(*next);
}

template <typename Wrapper>
inline bool search_params_iter_has_next(void* result) {
  auto* r = static_cast<Wrapper*>(result);
  return r && r->iter.has_next();
}

}  // namespace

extern "C" {

ada_url ada_parse(const char* input, size_t length) noexcept {
  return new ada::result<ada::url_aggregator>(
      ada::parse<ada::url_aggregator>(std::string_view(input, length)));
}

ada_url ada_parse_with_base(const char* input, size_t input_length,
                            const char* base, size_t base_length) noexcept {
  auto base_out =
      ada::parse<ada::url_aggregator>(std::string_view(base, base_length));

  if (!base_out) {
    return new ada::result<ada::url_aggregator>(base_out);
  }

  return new ada::result<ada::url_aggregator>(ada::parse<ada::url_aggregator>(
      std::string_view(input, input_length), &base_out.value()));
}

bool ada_can_parse(const char* input, size_t length) noexcept {
  return ada::can_parse(std::string_view(input, length));
}

bool ada_can_parse_with_base(const char* input, size_t input_length,
                             const char* base, size_t base_length) noexcept {
  std::string_view base_view(base, base_length);
  return ada::can_parse(std::string_view(input, input_length), &base_view);
}

void ada_free(ada_url result) noexcept {
  delete static_cast<ada::result<ada::url_aggregator>*>(result);
}

ada_url ada_copy(ada_url input) noexcept {
  return new ada::result<ada::url_aggregator>(get_instance(input));
}

bool ada_is_valid(ada_url result) noexcept {
  return get_instance(result).has_value();
}

// caller must free the result with ada_free_owned_string
ada_owned_string ada_get_origin(ada_url result) noexcept {
  auto* url = get_valid_url(result);
  if (!url) {
    return ada_owned_string{nullptr, 0};
  }
  return make_owned_string(url->get_origin());
}

void ada_free_owned_string(ada_owned_string owned) noexcept {
  delete[] owned.data;
}

ada_string ada_get_href(ada_url result) noexcept {
  return get_url_string<&ada::url_aggregator::get_href>(result);
}

ada_string ada_get_username(ada_url result) noexcept {
  return get_url_string<&ada::url_aggregator::get_username>(result);
}

ada_string ada_get_password(ada_url result) noexcept {
  return get_url_string<&ada::url_aggregator::get_password>(result);
}

ada_string ada_get_port(ada_url result) noexcept {
  return get_url_string<&ada::url_aggregator::get_port>(result);
}

ada_string ada_get_hash(ada_url result) noexcept {
  return get_url_string<&ada::url_aggregator::get_hash>(result);
}

ada_string ada_get_host(ada_url result) noexcept {
  return get_url_string<&ada::url_aggregator::get_host>(result);
}

ada_string ada_get_hostname(ada_url result) noexcept {
  return get_url_string<&ada::url_aggregator::get_hostname>(result);
}

ada_string ada_get_pathname(ada_url result) noexcept {
  return get_url_string<&ada::url_aggregator::get_pathname>(result);
}

ada_string ada_get_search(ada_url result) noexcept {
  return get_url_string<&ada::url_aggregator::get_search>(result);
}

ada_string ada_get_protocol(ada_url result) noexcept {
  return get_url_string<&ada::url_aggregator::get_protocol>(result);
}

uint8_t ada_get_host_type(ada_url result) noexcept {
  auto* url = get_valid_url(result);
  return url ? url->host_type : 0;
}

uint8_t ada_get_scheme_type(ada_url result) noexcept {
  auto* url = get_valid_url(result);
  return url ? url->type : 0;
}

bool ada_set_href(ada_url result, const char* input, size_t length) noexcept {
  return set_url_string<&ada::url_aggregator::set_href>(result, input, length);
}

bool ada_set_host(ada_url result, const char* input, size_t length) noexcept {
  return set_url_string<&ada::url_aggregator::set_host>(result, input, length);
}

bool ada_set_hostname(ada_url result, const char* input,
                      size_t length) noexcept {
  return set_url_string<&ada::url_aggregator::set_hostname>(result, input,
                                                            length);
}

bool ada_set_protocol(ada_url result, const char* input,
                      size_t length) noexcept {
  return set_url_string<&ada::url_aggregator::set_protocol>(result, input,
                                                            length);
}

bool ada_set_username(ada_url result, const char* input,
                      size_t length) noexcept {
  return set_url_string<&ada::url_aggregator::set_username>(result, input,
                                                            length);
}

bool ada_set_password(ada_url result, const char* input,
                      size_t length) noexcept {
  return set_url_string<&ada::url_aggregator::set_password>(result, input,
                                                            length);
}

bool ada_set_port(ada_url result, const char* input, size_t length) noexcept {
  return set_url_string<&ada::url_aggregator::set_port>(result, input, length);
}

bool ada_set_pathname(ada_url result, const char* input,
                      size_t length) noexcept {
  return set_url_string<&ada::url_aggregator::set_pathname>(result, input,
                                                            length);
}

/**
 * Update the search/query of the URL.
 *
 * If a URL has `?` as the search value, passing empty string to this function
 * does not remove the attribute. If you need to remove it, please use
 * `ada_clear_search` method.
 */
void ada_set_search(ada_url result, const char* input, size_t length) noexcept {
  if (auto* url = get_valid_url(result)) {
    url->set_search(std::string_view(input, length));
  }
}

/**
 * Update the hash/fragment of the URL.
 *
 * If a URL has `#` as the hash value, passing empty string to this function
 * does not remove the attribute. If you need to remove it, please use
 * `ada_clear_hash` method.
 */
void ada_set_hash(ada_url result, const char* input, size_t length) noexcept {
  if (auto* url = get_valid_url(result)) {
    url->set_hash(std::string_view(input, length));
  }
}

void ada_clear_port(ada_url result) noexcept {
  if (auto* url = get_valid_url(result)) {
    url->clear_port();
  }
}

/**
 * Removes the hash of the URL.
 *
 * Despite `ada_set_hash` method, this function allows the complete
 * removal of the hash attribute, even if it has a value of `#`.
 */
void ada_clear_hash(ada_url result) noexcept {
  if (auto* url = get_valid_url(result)) {
    url->clear_hash();
  }
}

/**
 * Removes the search of the URL.
 *
 * Despite `ada_set_search` method, this function allows the complete
 * removal of the search attribute, even if it has a value of `?`.
 */
void ada_clear_search(ada_url result) noexcept {
  if (auto* url = get_valid_url(result)) {
    url->clear_search();
  }
}

bool ada_has_credentials(ada_url result) noexcept {
  return check_url_flag<&ada::url_aggregator::has_credentials>(result);
}

bool ada_has_empty_hostname(ada_url result) noexcept {
  return check_url_flag<&ada::url_aggregator::has_empty_hostname>(result);
}

bool ada_has_hostname(ada_url result) noexcept {
  return check_url_flag<&ada::url_aggregator::has_hostname>(result);
}

bool ada_has_non_empty_username(ada_url result) noexcept {
  return check_url_flag<&ada::url_aggregator::has_non_empty_username>(result);
}

bool ada_has_non_empty_password(ada_url result) noexcept {
  return check_url_flag<&ada::url_aggregator::has_non_empty_password>(result);
}

bool ada_has_port(ada_url result) noexcept {
  return check_url_flag<&ada::url_aggregator::has_port>(result);
}

bool ada_has_password(ada_url result) noexcept {
  return check_url_flag<&ada::url_aggregator::has_password>(result);
}

bool ada_has_hash(ada_url result) noexcept {
  return check_url_flag<&ada::url_aggregator::has_hash>(result);
}

bool ada_has_search(ada_url result) noexcept {
  return check_url_flag<&ada::url_aggregator::has_search>(result);
}

// returns a pointer to the internal url_aggregator::url_components
const ada_url_components* ada_get_components(ada_url result) noexcept {
  static_assert(sizeof(ada_url_components) == sizeof(ada::url_components));
  auto* url = get_valid_url(result);
  if (!url) {
    return nullptr;
  }
  return reinterpret_cast<const ada_url_components*>(&url->get_components());
}

ada_owned_string ada_idna_to_unicode(const char* input, size_t length) {
  return make_owned_string(
      ada::idna::to_unicode(std::string_view(input, length)));
}

ada_owned_string ada_idna_to_ascii(const char* input, size_t length) {
  return make_owned_string(
      ada::idna::to_ascii(std::string_view(input, length)));
}

ada_url_search_params ada_parse_search_params(const char* input,
                                              size_t length) {
  return new ada::result<ada::url_search_params>(
      ada::url_search_params(std::string_view(input, length)));
}

void ada_free_search_params(ada_url_search_params result) {
  delete static_cast<ada::result<ada::url_search_params>*>(result);
}

ada_owned_string ada_search_params_to_string(ada_url_search_params result) {
  auto* params = get_valid_search_params(result);
  if (!params) {
    return ada_owned_string{nullptr, 0};
  }
  return make_owned_string(params->to_string());
}

size_t ada_search_params_size(ada_url_search_params result) {
  auto* params = get_valid_search_params(result);
  return params ? params->size() : 0;
}

void ada_search_params_sort(ada_url_search_params result) {
  if (auto* params = get_valid_search_params(result)) {
    params->sort();
  }
}

void ada_search_params_reset(ada_url_search_params result, const char* input,
                             size_t length) {
  if (auto* params = get_valid_search_params(result)) {
    params->reset(std::string_view(input, length));
  }
}

void ada_search_params_append(ada_url_search_params result, const char* key,
                              size_t key_length, const char* value,
                              size_t value_length) {
  if (auto* params = get_valid_search_params(result)) {
    params->append(std::string_view(key, key_length),
                   std::string_view(value, value_length));
  }
}

void ada_search_params_set(ada_url_search_params result, const char* key,
                           size_t key_length, const char* value,
                           size_t value_length) {
  if (auto* params = get_valid_search_params(result)) {
    params->set(std::string_view(key, key_length),
                std::string_view(value, value_length));
  }
}

void ada_search_params_remove(ada_url_search_params result, const char* key,
                              size_t key_length) {
  if (auto* params = get_valid_search_params(result)) {
    params->remove(std::string_view(key, key_length));
  }
}

void ada_search_params_remove_value(ada_url_search_params result,
                                    const char* key, size_t key_length,
                                    const char* value, size_t value_length) {
  if (auto* params = get_valid_search_params(result)) {
    params->remove(std::string_view(key, key_length),
                   std::string_view(value, value_length));
  }
}

bool ada_search_params_has(ada_url_search_params result, const char* key,
                           size_t key_length) {
  auto* params = get_valid_search_params(result);
  return params && params->has(std::string_view(key, key_length));
}

bool ada_search_params_has_value(ada_url_search_params result, const char* key,
                                 size_t key_length, const char* value,
                                 size_t value_length) {
  auto* params = get_valid_search_params(result);
  return params && params->has(std::string_view(key, key_length),
                               std::string_view(value, value_length));
}

ada_string ada_search_params_get(ada_url_search_params result, const char* key,
                                 size_t key_length) {
  auto* params = get_valid_search_params(result);
  if (!params) {
    return ada_string_create(nullptr, 0);
  }
  auto found = params->get(std::string_view(key, key_length));
  if (!found.has_value()) {
    return ada_string_create(nullptr, 0);
  }
  return to_ada_string(*found);
}

ada_strings ada_search_params_get_all(ada_url_search_params result,
                                      const char* key, size_t key_length) {
  auto* params = get_valid_search_params(result);
  if (!params) {
    return new ada::result<std::vector<std::string>>(
        std::vector<std::string>());
  }
  return new ada::result<std::vector<std::string>>(
      params->get_all(std::string_view(key, key_length)));
}

ada_url_search_params_keys_iter ada_search_params_get_keys(
    ada_url_search_params result) {
  return make_search_params_iter<ada_c_search_params_keys_iter>(result);
}

ada_url_search_params_values_iter ada_search_params_get_values(
    ada_url_search_params result) {
  return make_search_params_iter<ada_c_search_params_values_iter>(result);
}

ada_url_search_params_entries_iter ada_search_params_get_entries(
    ada_url_search_params result) {
  return make_search_params_iter<ada_c_search_params_entries_iter>(result);
}

void ada_free_strings(ada_strings result) {
  delete static_cast<ada::result<std::vector<std::string>>*>(result);
}

size_t ada_strings_size(ada_strings result) {
  auto* r = static_cast<ada::result<std::vector<std::string>>*>(result);
  return r ? (*r)->size() : 0;
}

ada_string ada_strings_get(ada_strings result, size_t index) {
  auto* r = static_cast<ada::result<std::vector<std::string>>*>(result);
  if (!r || index >= (*r)->size()) {
    return ada_string_create(nullptr, 0);
  }
  return to_ada_string((*r)->at(index));
}

void ada_free_search_params_keys_iter(ada_url_search_params_keys_iter result) {
  delete static_cast<ada_c_search_params_keys_iter*>(result);
}

ada_string ada_search_params_keys_iter_next(
    ada_url_search_params_keys_iter result) {
  return search_params_string_iter_next<ada_c_search_params_keys_iter>(result);
}

bool ada_search_params_keys_iter_has_next(
    ada_url_search_params_keys_iter result) {
  return search_params_iter_has_next<ada_c_search_params_keys_iter>(result);
}

void ada_free_search_params_values_iter(
    ada_url_search_params_values_iter result) {
  delete static_cast<ada_c_search_params_values_iter*>(result);
}

ada_string ada_search_params_values_iter_next(
    ada_url_search_params_values_iter result) {
  return search_params_string_iter_next<ada_c_search_params_values_iter>(
      result);
}

bool ada_search_params_values_iter_has_next(
    ada_url_search_params_values_iter result) {
  return search_params_iter_has_next<ada_c_search_params_values_iter>(result);
}

void ada_free_search_params_entries_iter(
    ada_url_search_params_entries_iter result) {
  delete static_cast<ada_c_search_params_entries_iter*>(result);
}

ada_string_pair ada_search_params_entries_iter_next(
    ada_url_search_params_entries_iter result) {
  auto* r = static_cast<ada_c_search_params_entries_iter*>(result);
  if (!r) {
    return {ada_string_create(nullptr, 0), ada_string_create(nullptr, 0)};
  }
  auto next = r->iter.next();
  if (!next.has_value()) {
    return {ada_string_create(nullptr, 0), ada_string_create(nullptr, 0)};
  }
  return ada_string_pair{to_ada_string(next->first),
                         to_ada_string(next->second)};
}

bool ada_search_params_entries_iter_has_next(
    ada_url_search_params_entries_iter result) {
  return search_params_iter_has_next<ada_c_search_params_entries_iter>(result);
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

const char* ada_get_version() { return ADA_VERSION; }

ada_version_components ada_get_version_components() {
  return ada_version_components{
      .major = ada::ADA_VERSION_MAJOR,
      .minor = ada::ADA_VERSION_MINOR,
      .revision = ada::ADA_VERSION_REVISION,
  };
}

}  // extern "C"
// NOLINTEND(bugprone-exception-escape,
// bugprone-suspicious-stringview-data-usage)
