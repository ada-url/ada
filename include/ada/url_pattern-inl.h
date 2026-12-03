/**
 * @file url_pattern-inl.h
 * @brief Declaration for the URLPattern inline functions.
 */
#ifndef ADA_URL_PATTERN_INL_H
#define ADA_URL_PATTERN_INL_H

#include "ada/common_defs.h"
#include "ada/url_pattern_helpers.h"
#include "ada/url_pattern.h"

#include <algorithm>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <variant>
#include <vector>

#if ADA_INCLUDE_URL_PATTERN
namespace ada {

inline bool url_pattern_init::operator==(const url_pattern_init& other) const {
  return protocol == other.protocol && username == other.username &&
         password == other.password && hostname == other.hostname &&
         port == other.port && search == other.search && hash == other.hash &&
         pathname == other.pathname;
}

inline bool url_pattern_component_result::operator==(
    const url_pattern_component_result& other) const {
  return input == other.input && groups == other.groups;
}

inline void url_pattern_result::rebind_owned_input_views(
    const std::pair<const char*, size_t>* from, size_t from_size) {
  // A view the caller pushed into `inputs` does not alias `from` and
  // is left unchanged.
  for (auto& value : inputs) {
    auto* sv = std::get_if<std::string_view>(&value);
    if (sv == nullptr) {
      continue;
    }
    for (size_t i = 0; i < from_size && i < owned_strings_.size(); ++i) {
      const char* const begin = from[i].first;
      const char* const end = begin + from[i].second;
      if (sv->data() >= begin && sv->data() <= end &&
          static_cast<size_t>(end - sv->data()) >= sv->size()) {
        const size_t off = static_cast<size_t>(sv->data() - begin);
        value = std::string_view(owned_strings_[i].data() + off, sv->size());
        break;
      }
    }
  }
}

inline void url_pattern_result::take_inputs(
    url_pattern_result& other) noexcept {
  // SSO buffers change address when a std::string is moved, so the
  // source addresses have to be captured first. store_inputs never
  // owns more than two strings, which keeps this noexcept.
  std::pair<const char*, size_t> from[2];
  const size_t n =
      other.owned_strings_.size() < 2 ? other.owned_strings_.size() : 2;
  for (size_t i = 0; i < n; ++i) {
    from[i] = {other.owned_strings_[i].data(), other.owned_strings_[i].size()};
  }
  inputs = std::move(other.inputs);
  owned_strings_ = std::move(other.owned_strings_);
  rebind_owned_input_views(from, n);
  other.inputs.clear();
  other.owned_strings_.clear();
}

inline void url_pattern_result::store_inputs(const url_pattern_input& input,
                                             const std::string_view* base_url) {
  owned_strings_.clear();
  inputs.clear();
  // inputs[] holds views into owned_strings_, so it must not reallocate
  // (and move SSO buffers) after the first view is taken.
  owned_strings_.reserve(2);
  if (std::holds_alternative<std::string_view>(input)) {
    owned_strings_.emplace_back(std::get<std::string_view>(input));
    inputs.emplace_back(std::string_view(owned_strings_.back()));
  } else {
    inputs.emplace_back(std::get<url_pattern_init>(input));
  }
  if (base_url != nullptr) {
    owned_strings_.emplace_back(*base_url);
    inputs.emplace_back(std::string_view(owned_strings_.back()));
  }
}

inline url_pattern_result::url_pattern_result(const url_pattern_result& other)
    : inputs(other.inputs),
      protocol(other.protocol),
      username(other.username),
      password(other.password),
      hostname(other.hostname),
      port(other.port),
      pathname(other.pathname),
      search(other.search),
      hash(other.hash),
      owned_strings_(other.owned_strings_) {
  // `other` is unchanged, so its buffers are still the ones inputs
  // may point at.
  std::pair<const char*, size_t> from[2];
  const size_t n =
      other.owned_strings_.size() < 2 ? other.owned_strings_.size() : 2;
  for (size_t i = 0; i < n; ++i) {
    from[i] = {other.owned_strings_[i].data(), other.owned_strings_[i].size()};
  }
  rebind_owned_input_views(from, n);
}

inline url_pattern_result::url_pattern_result(
    url_pattern_result&& other) noexcept
    : inputs(),
      protocol(std::move(other.protocol)),
      username(std::move(other.username)),
      password(std::move(other.password)),
      hostname(std::move(other.hostname)),
      port(std::move(other.port)),
      pathname(std::move(other.pathname)),
      search(std::move(other.search)),
      hash(std::move(other.hash)),
      owned_strings_() {
  take_inputs(other);
}

inline url_pattern_result& url_pattern_result::operator=(
    const url_pattern_result& other) {
  if (this != &other) {
    url_pattern_result tmp(other);
    *this = std::move(tmp);
  }
  return *this;
}

inline url_pattern_result& url_pattern_result::operator=(
    url_pattern_result&& other) noexcept {
  if (this != &other) {
    protocol = std::move(other.protocol);
    username = std::move(other.username);
    password = std::move(other.password);
    hostname = std::move(other.hostname);
    port = std::move(other.port);
    pathname = std::move(other.pathname);
    search = std::move(other.search);
    hash = std::move(other.hash);
    take_inputs(other);
  }
  return *this;
}

template <url_pattern_regex::regex_concept regex_provider>
url_pattern_component_result
url_pattern_component<regex_provider>::create_component_match_result(
    std::string&& input,
    std::vector<std::optional<std::string>>&& exec_result) {
  // Let result be a new URLPatternComponentResult.
  // Set result["input"] to input.
  // Let groups be a record<USVString, (USVString or undefined)>.
  auto result =
      url_pattern_component_result{.input = std::move(input), .groups = {}};

  // We explicitly start iterating from 0 even though the spec
  // says we should start from 1. This case is handled by the
  // std_regex_provider which removes the full match from index 0.
  // Use min() to guard against potential mismatches between
  // exec_result size and group_name_list size.
  const size_t size = std::min(exec_result.size(), group_name_list.size());
  result.groups.reserve(size);
  for (size_t index = 0; index < size; index++) {
    result.groups.emplace(group_name_list[index],
                          std::move(exec_result[index]));
  }
  return result;
}

template <url_pattern_regex::regex_concept regex_provider>
std::string_view url_pattern<regex_provider>::get_protocol() const
    ada_lifetime_bound {
  // Return this's associated URL pattern's protocol component's pattern string.
  return protocol_component.pattern;
}
template <url_pattern_regex::regex_concept regex_provider>
std::string_view url_pattern<regex_provider>::get_username() const
    ada_lifetime_bound {
  // Return this's associated URL pattern's username component's pattern string.
  return username_component.pattern;
}
template <url_pattern_regex::regex_concept regex_provider>
std::string_view url_pattern<regex_provider>::get_password() const
    ada_lifetime_bound {
  // Return this's associated URL pattern's password component's pattern string.
  return password_component.pattern;
}
template <url_pattern_regex::regex_concept regex_provider>
std::string_view url_pattern<regex_provider>::get_hostname() const
    ada_lifetime_bound {
  // Return this's associated URL pattern's hostname component's pattern string.
  return hostname_component.pattern;
}
template <url_pattern_regex::regex_concept regex_provider>
std::string_view url_pattern<regex_provider>::get_port() const
    ada_lifetime_bound {
  // Return this's associated URL pattern's port component's pattern string.
  return port_component.pattern;
}
template <url_pattern_regex::regex_concept regex_provider>
std::string_view url_pattern<regex_provider>::get_pathname() const
    ada_lifetime_bound {
  // Return this's associated URL pattern's pathname component's pattern string.
  return pathname_component.pattern;
}
template <url_pattern_regex::regex_concept regex_provider>
std::string_view url_pattern<regex_provider>::get_search() const
    ada_lifetime_bound {
  // Return this's associated URL pattern's search component's pattern string.
  return search_component.pattern;
}
template <url_pattern_regex::regex_concept regex_provider>
std::string_view url_pattern<regex_provider>::get_hash() const
    ada_lifetime_bound {
  // Return this's associated URL pattern's hash component's pattern string.
  return hash_component.pattern;
}
template <url_pattern_regex::regex_concept regex_provider>
bool url_pattern<regex_provider>::ignore_case() const {
  return ignore_case_;
}
template <url_pattern_regex::regex_concept regex_provider>
bool url_pattern<regex_provider>::has_regexp_groups() const {
  // If this's associated URL pattern's has regexp groups, then return true.
  return protocol_component.has_regexp_groups ||
         username_component.has_regexp_groups ||
         password_component.has_regexp_groups ||
         hostname_component.has_regexp_groups ||
         port_component.has_regexp_groups ||
         pathname_component.has_regexp_groups ||
         search_component.has_regexp_groups || hash_component.has_regexp_groups;
}

inline bool url_pattern_part::is_regexp() const noexcept {
  return type == url_pattern_part_type::REGEXP;
}

inline std::string_view url_pattern_compile_component_options::get_delimiter()
    const {
  if (delimiter) {
    return {&delimiter.value(), 1};
  }
  return {};
}

inline std::string_view url_pattern_compile_component_options::get_prefix()
    const {
  if (prefix) {
    return {&prefix.value(), 1};
  }
  return {};
}

template <url_pattern_regex::regex_concept regex_provider>
template <url_pattern_encoding_callback F>
tl::expected<url_pattern_component<regex_provider>, errors>
url_pattern_component<regex_provider>::compile(
    std::string_view input, F& encoding_callback,
    url_pattern_compile_component_options& options) {
  ada_log("url_pattern_component::compile input: ", input);
  // Let part list be the result of running parse a pattern string given input,
  // options, and encoding callback.
  auto part_list = url_pattern_helpers::parse_pattern_string(input, options,
                                                             encoding_callback);

  if (!part_list) {
    ada_log("parse_pattern_string failed");
    return tl::unexpected(part_list.error());
  }

  // Detect pattern type early to potentially skip expensive regex compilation
  const auto has_regexp = [](const auto& part) { return part.is_regexp(); };
  const bool has_regexp_groups = std::ranges::any_of(*part_list, has_regexp);

  url_pattern_component_type component_type =
      url_pattern_component_type::REGEXP;
  std::string exact_match_value{};

  if (part_list->empty()) {
    component_type = url_pattern_component_type::EMPTY;
  } else if (part_list->size() == 1) {
    const auto& part = (*part_list)[0];
    if (part.type == url_pattern_part_type::FIXED_TEXT &&
        part.modifier == url_pattern_part_modifier::none &&
        !options.ignore_case) {
      component_type = url_pattern_component_type::EXACT_MATCH;
      exact_match_value = part.value;
    } else if (part.type == url_pattern_part_type::FULL_WILDCARD &&
               part.modifier == url_pattern_part_modifier::none &&
               part.prefix.empty() && part.suffix.empty()) {
      component_type = url_pattern_component_type::FULL_WILDCARD;
    }
  }

  // For simple patterns, skip regex generation and compilation entirely
  if (component_type != url_pattern_component_type::REGEXP) {
    auto pattern_string =
        url_pattern_helpers::generate_pattern_string(*part_list, options);
    // For FULL_WILDCARD, we need the group name from
    // generate_regular_expression
    std::vector<std::string> name_list;
    if (component_type == url_pattern_component_type::FULL_WILDCARD &&
        !part_list->empty()) {
      name_list.push_back((*part_list)[0].name);
    }
    return url_pattern_component<regex_provider>(
        std::move(pattern_string), typename regex_provider::regex_type{},
        std::move(name_list), has_regexp_groups, component_type,
        std::move(exact_match_value));
  }

  // Generate regex for complex patterns
  auto [regular_expression_string, name_list] =
      url_pattern_helpers::generate_regular_expression_and_name_list(*part_list,
                                                                     options);
  auto pattern_string =
      url_pattern_helpers::generate_pattern_string(*part_list, options);

  std::optional<typename regex_provider::regex_type> regular_expression =
      regex_provider::create_instance(regular_expression_string,
                                      options.ignore_case);
  if (!regular_expression) {
    return tl::unexpected(errors::type_error);
  }

  return url_pattern_component<regex_provider>(
      std::move(pattern_string), std::move(*regular_expression),
      std::move(name_list), has_regexp_groups, component_type,
      std::move(exact_match_value));
}

template <url_pattern_regex::regex_concept regex_provider>
bool url_pattern_component<regex_provider>::fast_test(
    std::string_view input) const {
  // Fast path for simple patterns - avoid regex evaluation
  // Using if-else for better branch prediction on common cases
  if (type == url_pattern_component_type::FULL_WILDCARD) {
    return true;
  }
  if (type == url_pattern_component_type::EXACT_MATCH) {
    return input == exact_match_value;
  }
  if (type == url_pattern_component_type::EMPTY) {
    return input.empty();
  }
  // type == REGEXP
  return regex_provider::regex_match(input, regexp);
}

template <url_pattern_regex::regex_concept regex_provider>
std::optional<std::vector<std::optional<std::string>>>
url_pattern_component<regex_provider>::fast_match(
    std::string_view input) const {
  // Handle each type directly without redundant checks
  if (type == url_pattern_component_type::FULL_WILDCARD) {
    // FULL_WILDCARD always matches - capture the input (even if empty)
    // If there's no group name, return empty groups
    if (group_name_list.empty()) {
      return std::vector<std::optional<std::string>>{};
    }
    // Capture the matched input (including empty strings)
    return std::vector<std::optional<std::string>>{std::string(input)};
  }
  if (type == url_pattern_component_type::EXACT_MATCH) {
    if (input == exact_match_value) {
      return std::vector<std::optional<std::string>>{};
    }
    return std::nullopt;
  }
  if (type == url_pattern_component_type::EMPTY) {
    if (input.empty()) {
      return std::vector<std::optional<std::string>>{};
    }
    return std::nullopt;
  }
  // type == REGEXP - use regex
  return regex_provider::regex_search(input, regexp);
}

template <url_pattern_regex::regex_concept regex_provider>
result<std::optional<url_pattern_result>> url_pattern<regex_provider>::exec(
    const url_pattern_input& input, const std::string_view* base_url) {
  // Return the result of match given this's associated URL pattern, input, and
  // baseURL if given.
  return match(input, base_url);
}

template <url_pattern_regex::regex_concept regex_provider>
bool url_pattern<regex_provider>::test_components(
    std::string_view protocol, std::string_view username,
    std::string_view password, std::string_view hostname, std::string_view port,
    std::string_view pathname, std::string_view search,
    std::string_view hash) const {
  return protocol_component.fast_test(protocol) &&
         username_component.fast_test(username) &&
         password_component.fast_test(password) &&
         hostname_component.fast_test(hostname) &&
         port_component.fast_test(port) &&
         pathname_component.fast_test(pathname) &&
         search_component.fast_test(search) && hash_component.fast_test(hash);
}

namespace detail {

struct url_pattern_component_views {
  std::string_view protocol;
  std::string_view username;
  std::string_view password;
  std::string_view hostname;
  std::string_view port;
  std::string_view pathname;
  std::string_view search;
  std::string_view hash;
};

inline url_pattern_component_views extract_url_pattern_views(
    const url_aggregator& url) {
  // Protocol carries trailing ':', search carries leading '?', hash carries
  // leading '#'; URLPattern matches against the stripped component values.
  auto protocol = url.get_protocol();
  if (protocol.ends_with(':')) {
    protocol.remove_suffix(1);
  }
  auto search = url.get_search();
  if (search.starts_with('?')) {
    search.remove_prefix(1);
  }
  auto hash = url.get_hash();
  if (hash.starts_with('#')) {
    hash.remove_prefix(1);
  }
  return {protocol,
          url.get_username(),
          url.get_password(),
          url.get_hostname(),
          url.get_port(),
          url.get_pathname(),
          search,
          hash};
}

inline result<url_aggregator> parse_url_for_pattern(
    std::string_view input, const std::string_view* base_url_string) {
  // Let baseURL be null. A default-constructed result holds a value (an
  // empty URL), and a relative input would then resolve against it. Start
  // from an error so "no base given" means no value.
  result<url_aggregator> base_url = tl::unexpected(errors::type_error);
  if (base_url_string) {
    base_url = ada::parse<url_aggregator>(*base_url_string, nullptr);
    if (!base_url) {
      return tl::unexpected(errors::type_error);
    }
  }
  return ada::parse<url_aggregator>(
      input, base_url.has_value() ? &*base_url : nullptr);
}

}  // namespace detail

template <url_pattern_regex::regex_concept regex_provider>
result<bool> url_pattern<regex_provider>::test(
    const url_pattern_input& input, const std::string_view* base_url_string) {
  if (std::holds_alternative<url_pattern_init>(input)) {
    if (base_url_string) {
      return tl::unexpected(errors::type_error);
    }

    auto apply_result = url_pattern_init::process(
        std::get<url_pattern_init>(input), url_pattern_init::process_type::url,
        "", "", "", "", "", "", "", "");
    if (!apply_result) {
      return false;
    }

    return test_components(*apply_result->protocol, *apply_result->username,
                           *apply_result->password, *apply_result->hostname,
                           *apply_result->port, *apply_result->pathname,
                           *apply_result->search, *apply_result->hash);
  }

  auto url = detail::parse_url_for_pattern(std::get<std::string_view>(input),
                                           base_url_string);
  if (!url) {
    return false;
  }

  auto views = detail::extract_url_pattern_views(*url);
  return test_components(views.protocol, views.username, views.password,
                         views.hostname, views.port, views.pathname,
                         views.search, views.hash);
}

template <url_pattern_regex::regex_concept regex_provider>
result<std::optional<url_pattern_result>> url_pattern<regex_provider>::match(
    const url_pattern_input& input, const std::string_view* base_url_string) {
  std::optional<url_pattern_init> apply_storage{};
  result<url_aggregator> url_storage = tl::unexpected(errors::type_error);
  detail::url_pattern_component_views views{};

  if (std::holds_alternative<url_pattern_init>(input)) {
    ada_log(
        "url_pattern::match called with url_pattern_init and base_url_string=",
        base_url_string);
    if (base_url_string) {
      ada_log("failed to match because base_url_string was given");
      return tl::unexpected(errors::type_error);
    }

    auto apply_result = url_pattern_init::process(
        std::get<url_pattern_init>(input), url_pattern_init::process_type::url,
        "", "", "", "", "", "", "", "");
    if (!apply_result.has_value()) {
      ada_log("match returned std::nullopt because process threw");
      return std::nullopt;
    }

    apply_storage = std::move(*apply_result);
    ADA_ASSERT_TRUE(apply_storage->protocol.has_value());
    ADA_ASSERT_TRUE(apply_storage->username.has_value());
    ADA_ASSERT_TRUE(apply_storage->password.has_value());
    ADA_ASSERT_TRUE(apply_storage->hostname.has_value());
    ADA_ASSERT_TRUE(apply_storage->port.has_value());
    ADA_ASSERT_TRUE(apply_storage->pathname.has_value());
    ADA_ASSERT_TRUE(apply_storage->search.has_value());
    ADA_ASSERT_TRUE(apply_storage->hash.has_value());
    ADA_ASSERT_TRUE(!apply_storage->hash->starts_with("#"));
    views = {*apply_storage->protocol, *apply_storage->username,
             *apply_storage->password, *apply_storage->hostname,
             *apply_storage->port,     *apply_storage->pathname,
             *apply_storage->search,   *apply_storage->hash};
  } else {
    ADA_ASSERT_TRUE(std::holds_alternative<std::string_view>(input));
    url_storage = detail::parse_url_for_pattern(
        std::get<std::string_view>(input), base_url_string);
    if (!url_storage) {
      ada_log("match returned std::nullopt because url parsing failed");
      return std::nullopt;
    }
    views = detail::extract_url_pattern_views(*url_storage);
  }

  auto protocol_exec_result = protocol_component.fast_match(views.protocol);
  if (!protocol_exec_result) return std::nullopt;

  auto username_exec_result = username_component.fast_match(views.username);
  if (!username_exec_result) return std::nullopt;

  auto password_exec_result = password_component.fast_match(views.password);
  if (!password_exec_result) return std::nullopt;

  auto hostname_exec_result = hostname_component.fast_match(views.hostname);
  if (!hostname_exec_result) return std::nullopt;

  auto port_exec_result = port_component.fast_match(views.port);
  if (!port_exec_result) return std::nullopt;

  auto pathname_exec_result = pathname_component.fast_match(views.pathname);
  if (!pathname_exec_result) return std::nullopt;

  auto search_exec_result = search_component.fast_match(views.search);
  if (!search_exec_result) return std::nullopt;

  auto hash_exec_result = hash_component.fast_match(views.hash);
  if (!hash_exec_result) return std::nullopt;

  auto take_value = [&](std::optional<std::string> url_pattern_init::* member,
                        std::string_view view) -> std::string {
    return apply_storage ? std::move(*((*apply_storage).*member))
                         : std::string(view);
  };

  auto result = url_pattern_result{};
  result.store_inputs(input, base_url_string);
  result.protocol = protocol_component.create_component_match_result(
      take_value(&url_pattern_init::protocol, views.protocol),
      std::move(*protocol_exec_result));
  result.username = username_component.create_component_match_result(
      take_value(&url_pattern_init::username, views.username),
      std::move(*username_exec_result));
  result.password = password_component.create_component_match_result(
      take_value(&url_pattern_init::password, views.password),
      std::move(*password_exec_result));
  result.hostname = hostname_component.create_component_match_result(
      take_value(&url_pattern_init::hostname, views.hostname),
      std::move(*hostname_exec_result));
  result.port = port_component.create_component_match_result(
      take_value(&url_pattern_init::port, views.port),
      std::move(*port_exec_result));
  result.pathname = pathname_component.create_component_match_result(
      take_value(&url_pattern_init::pathname, views.pathname),
      std::move(*pathname_exec_result));
  result.search = search_component.create_component_match_result(
      take_value(&url_pattern_init::search, views.search),
      std::move(*search_exec_result));
  result.hash = hash_component.create_component_match_result(
      take_value(&url_pattern_init::hash, views.hash),
      std::move(*hash_exec_result));

  return result;
}

}  // namespace ada
#endif  // ADA_INCLUDE_URL_PATTERN
#endif
