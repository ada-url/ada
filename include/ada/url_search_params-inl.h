/**
 * @file url_search_params-inl.h
 * @brief Inline declarations for the URL Search Params
 */
#ifndef ADA_URL_SEARCH_PARAMS_INL_H
#define ADA_URL_SEARCH_PARAMS_INL_H

#include "ada/character_sets-inl.h"
#include "ada/unicode.h"
#include "ada/url_search_params.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <vector>

namespace ada {

// Declared in implementation.h; used here as a DoS bound on untrusted query
// strings (ada.h includes both headers).
uint32_t get_max_input_length();

// A default, empty url_search_params for use with empty iterators.
template <typename T, ada::url_search_params_iter_type Type>
url_search_params url_search_params_iter<T, Type>::EMPTY;

inline void url_search_params::reset(std::string_view input) {
  // input may point into params.
  const std::string copy(input);
  params.clear();
  initialize(copy);
}

inline void url_search_params::initialize(std::string_view input) {
  if (!input.empty() && input.front() == '?') {
    input.remove_prefix(1);
  }
  if (input.empty()) {
    return;
  }
  // Refuse overlong query strings (same process-wide cap as URL parsing).
  if (input.size() > get_max_input_length()) {
    return;
  }

  // count('&')+1 is an upper bound on the pairs the loop below keeps
  // (empty segments are skipped). It is one character count, which is
  // the reserve the parse path already paid for. An input of only '&'
  // would reserve N+1 pairs and store nothing; skip that.
  const size_t ampersands = size_t(std::count(input.begin(), input.end(), '&'));
  if (ampersands == input.size()) {
    return;
  }
  params.reserve(ampersands + 1);

  auto process_key_value = [&](const std::string_view current) {
    const auto equal = current.find('=');
    if (equal == std::string_view::npos) {
      params.emplace_back(unicode::form_urlencoded_decode(current), "");
    } else {
      params.emplace_back(
          unicode::form_urlencoded_decode(current.substr(0, equal)),
          unicode::form_urlencoded_decode(current.substr(equal + 1)));
    }
  };

  while (!input.empty()) {
    const auto ampersand_index = input.find('&');

    if (ampersand_index == std::string_view::npos) {
      if (!input.empty()) {
        process_key_value(input);
      }
      break;
    } else if (ampersand_index != 0) {
      process_key_value(input.substr(0, ampersand_index));
    }

    input.remove_prefix(ampersand_index + 1);
  }
}

inline void url_search_params::append(const std::string_view key,
                                      const std::string_view value) {
  params.emplace_back(key, value);
}

inline size_t url_search_params::size() const noexcept { return params.size(); }

inline std::optional<std::string_view> url_search_params::get(
    const std::string_view key) {
  auto entry = std::ranges::find_if(
      params, [&key](const auto& param) { return param.first == key; });

  if (entry == params.end()) {
    return std::nullopt;
  }

  return entry->second;
}

inline std::vector<std::string> url_search_params::get_all(
    const std::string_view key) {
  std::vector<std::string> out{};

  for (auto& param : params) {
    if (param.first == key) {
      out.emplace_back(param.second);
    }
  }

  return out;
}

inline bool url_search_params::has(const std::string_view key) noexcept {
  auto entry = std::ranges::find_if(
      params, [&key](const auto& param) { return param.first == key; });
  return entry != params.end();
}

inline bool url_search_params::has(std::string_view key,
                                   std::string_view value) noexcept {
  auto entry = std::ranges::find_if(params, [&key, &value](const auto& param) {
    return param.first == key && param.second == value;
  });
  return entry != params.end();
}

inline std::string url_search_params::to_string() const {
  auto character_set = ada::character_sets::WWW_FORM_URLENCODED_PERCENT_ENCODE;
  std::string out{};
  for (size_t i = 0; i < params.size(); i++) {
    auto key = ada::unicode::percent_encode(params[i].first, character_set);
    auto value = ada::unicode::percent_encode(params[i].second, character_set);

    // Performance optimization: Move this inside percent_encode.
    std::ranges::replace(key, ' ', '+');
    std::ranges::replace(value, ' ', '+');

    if (i != 0) {
      out += "&";
    }
    out.append(key);
    out += "=";
    out.append(value);
  }
  return out;
}

inline void url_search_params::set(const std::string_view key,
                                   const std::string_view value) {
  const auto find = [&key](const auto& param) { return param.first == key; };

  auto it = std::ranges::find_if(params, find);

  if (it == params.end()) {
    params.emplace_back(key, value);
  } else {
    it->second = value;
    params.erase(std::remove_if(std::next(it), params.end(), find),
                 params.end());
  }
}

inline void url_search_params::remove(const std::string_view key) {
  std::erase_if(params,
                [&key](const auto& param) { return param.first == key; });
}

inline void url_search_params::remove(const std::string_view key,
                                      const std::string_view value) {
  std::erase_if(params, [&key, &value](const auto& param) {
    return param.first == key && param.second == value;
  });
}

inline void url_search_params::sort() {
  // Keys are expected to be valid UTF-8, but percent_decode can produce
  // arbitrary byte sequences. Handle truncated/invalid sequences gracefully.
  auto next_utf16_unit = [](std::string_view s, size_t& idx,
                            uint32_t& low_surrogate) noexcept -> uint32_t {
    if (low_surrogate != 0) {
      uint32_t cp = low_surrogate;
      low_surrogate = 0;
      return cp;
    }
    uint8_t c = uint8_t(s[idx]);
    if (c > 0x7F && c <= 0xDF && idx + 1 < s.size()) {
      uint32_t cp = ((c & 0x1F) << 6) | (uint8_t(s[idx + 1]) & 0x3F);
      idx += 2;
      return cp;
    }
    if (c > 0xDF && c <= 0xEF && idx + 2 < s.size()) {
      uint32_t cp = ((c & 0x0F) << 12) | ((uint8_t(s[idx + 1]) & 0x3F) << 6) |
                    (uint8_t(s[idx + 2]) & 0x3F);
      idx += 3;
      return cp;
    }
    if (c > 0xEF && c <= 0xF7 && idx + 3 < s.size()) {
      uint32_t cp = ((c & 0x07) << 18) | ((uint8_t(s[idx + 1]) & 0x3F) << 12) |
                    ((uint8_t(s[idx + 2]) & 0x3F) << 6) |
                    (uint8_t(s[idx + 3]) & 0x3F);
      idx += 4;
      cp -= 0x10000;
      low_surrogate = uint16_t(0xDC00 + (cp & 0x3FF));
      return uint16_t(0xD800 + (cp >> 10));
    }
    // ASCII (c <= 0x7F) or truncated/invalid UTF-8: treat as raw byte
    idx++;
    return c;
  };
  std::ranges::stable_sort(
      params, [&](const key_value_pair& lhs, const key_value_pair& rhs) {
        size_t i = 0, j = 0;
        uint32_t low_surrogate1 = 0, low_surrogate2 = 0;
        while ((i < lhs.first.size() || low_surrogate1 != 0) &&
               (j < rhs.first.size() || low_surrogate2 != 0)) {
          uint32_t cp1 = next_utf16_unit(lhs.first, i, low_surrogate1);
          uint32_t cp2 = next_utf16_unit(rhs.first, j, low_surrogate2);
          if (cp1 != cp2) {
            return cp1 < cp2;
          }
        }
        return (j < rhs.first.size() || low_surrogate2 != 0);
      });
}

inline url_search_params_keys_iter url_search_params::get_keys() {
  return url_search_params_keys_iter(*this);
}

/**
 * @see https://url.spec.whatwg.org/#interface-urlsearchparams
 */
inline url_search_params_values_iter url_search_params::get_values() {
  return url_search_params_values_iter(*this);
}

/**
 * @see https://url.spec.whatwg.org/#interface-urlsearchparams
 */
inline url_search_params_entries_iter url_search_params::get_entries() {
  return url_search_params_entries_iter(*this);
}

template <typename T, url_search_params_iter_type Type>
inline bool url_search_params_iter<T, Type>::has_next() const {
  return pos < params.params.size();
}

template <>
inline std::optional<std::string_view> url_search_params_keys_iter::next() {
  if (!has_next()) {
    return std::nullopt;
  }
  return params.params[pos++].first;
}

template <>
inline std::optional<std::string_view> url_search_params_values_iter::next() {
  if (!has_next()) {
    return std::nullopt;
  }
  return params.params[pos++].second;
}

template <>
inline std::optional<key_value_view_pair>
url_search_params_entries_iter::next() {
  if (!has_next()) {
    return std::nullopt;
  }
  return params.params[pos++];
}

}  // namespace ada

#endif  // ADA_URL_SEARCH_PARAMS_INL_H
