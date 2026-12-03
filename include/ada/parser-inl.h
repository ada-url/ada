/**
 * @file parser-inl.h
 */
#ifndef ADA_PARSER_INL_H
#define ADA_PARSER_INL_H

#include "ada/expected.h"
#include "ada/url_pattern.h"
#include "ada/url_pattern_helpers.h"
#include "ada/parser.h"

#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <variant>

namespace ada::parser {
#if ADA_INCLUDE_URL_PATTERN
template <url_pattern_regex::regex_concept regex_provider>
tl::expected<url_pattern<regex_provider>, errors> parse_url_pattern_impl(
    std::variant<std::string_view, url_pattern_init>&& input,
    const std::string_view* base_url, const url_pattern_options* options) {
  // Let init be null.
  url_pattern_init init;

  // If input is a scalar value string then:
  if (std::holds_alternative<std::string_view>(input)) {
    // Set init to the result of running parse a constructor string given input.
    auto parse_result =
        url_pattern_helpers::constructor_string_parser<regex_provider>::parse(
            std::get<std::string_view>(input));
    if (!parse_result) {
      ada_log("constructor_string_parser::parse failed");
      return tl::unexpected(parse_result.error());
    }
    init = std::move(*parse_result);
    // If baseURL is null and init["protocol"] does not exist, then throw a
    // TypeError.
    if (!base_url && !init.protocol) {
      ada_log("base url is null and protocol is not set");
      return tl::unexpected(errors::type_error);
    }

    // If baseURL is not null, set init["baseURL"] to baseURL.
    if (base_url) {
      init.base_url = std::string(*base_url);
    }
  } else {
    // Assert: input is a URLPatternInit.
    ADA_ASSERT_TRUE(std::holds_alternative<url_pattern_init>(input));
    // If baseURL is not null, then throw a TypeError.
    if (base_url) {
      ada_log("base url is not null");
      return tl::unexpected(errors::type_error);
    }
    // Optimization: Avoid copy by moving the input value.
    // Set init to input.
    init = std::move(std::get<url_pattern_init>(input));
  }

  // Let processedInit be the result of process a URLPatternInit given init,
  // "pattern", null, null, null, null, null, null, null, and null.
  auto processed_init =
      url_pattern_init::process(init, url_pattern_init::process_type::pattern);
  if (!processed_init) {
    ada_log("url_pattern_init::process failed for init and 'pattern'");
    return tl::unexpected(processed_init.error());
  }

  // Default any omitted component to "*".
  ADA_ASSERT_TRUE(processed_init.has_value());
  for (auto* field : {&processed_init->protocol, &processed_init->username,
                      &processed_init->password, &processed_init->hostname,
                      &processed_init->port, &processed_init->pathname,
                      &processed_init->search, &processed_init->hash}) {
    if (!*field) *field = "*";
  }

  ada_log("-- processed_init->protocol: ", processed_init->protocol.value());
  ada_log("-- processed_init->username: ", processed_init->username.value());
  ada_log("-- processed_init->password: ", processed_init->password.value());
  ada_log("-- processed_init->hostname: ", processed_init->hostname.value());
  ada_log("-- processed_init->port: ", processed_init->port.value());
  ada_log("-- processed_init->pathname: ", processed_init->pathname.value());
  ada_log("-- processed_init->search: ", processed_init->search.value());
  ada_log("-- processed_init->hash: ", processed_init->hash.value());

  // If processedInit["protocol"] is a special scheme and processedInit["port"]
  // is a string which represents its corresponding default port in radix-10
  // using ASCII digits then set processedInit["port"] to the empty string.
  if (scheme::is_special(*processed_init->protocol)) {
    // file is the only special scheme with no default port; get_special_port
    // returns 0 as its sentinel, so a literal "0" port must not be mistaken for
    // a default and dropped.
    uint16_t default_port = scheme::get_special_port(*processed_init->protocol);
    if (default_port != 0 &&
        std::to_string(default_port) == processed_init->port.value()) {
      processed_init->port->clear();
    }
  }

  url_pattern<regex_provider> url_pattern_{};

  auto compile_into = [&](url_pattern_component<regex_provider>& target,
                          std::string_view pattern, auto& canonicalizer,
                          url_pattern_compile_component_options& comp_options)
      -> std::optional<errors> {
    auto compiled = url_pattern_component<regex_provider>::compile(
        pattern, canonicalizer, comp_options);
    if (!compiled) {
      return compiled.error();
    }
    target = std::move(*compiled);
    return std::nullopt;
  };

  if (auto err = compile_into(url_pattern_.protocol_component,
                              processed_init->protocol.value(),
                              url_pattern_helpers::canonicalize_protocol,
                              url_pattern_compile_component_options::DEFAULT)) {
    return tl::unexpected(*err);
  }
  if (auto err = compile_into(url_pattern_.username_component,
                              processed_init->username.value(),
                              url_pattern_helpers::canonicalize_username,
                              url_pattern_compile_component_options::DEFAULT)) {
    return tl::unexpected(*err);
  }
  if (auto err = compile_into(url_pattern_.password_component,
                              processed_init->password.value(),
                              url_pattern_helpers::canonicalize_password,
                              url_pattern_compile_component_options::DEFAULT)) {
    return tl::unexpected(*err);
  }

  const bool hostname_is_ipv6 =
      url_pattern_helpers::is_ipv6_address(processed_init->hostname.value());
  auto& hostname_canonicalizer =
      hostname_is_ipv6 ? url_pattern_helpers::canonicalize_ipv6_hostname
                       : url_pattern_helpers::canonicalize_hostname;
  auto& hostname_options =
      hostname_is_ipv6 ? url_pattern_compile_component_options::DEFAULT
                       : url_pattern_compile_component_options::HOSTNAME;
  if (auto err = compile_into(url_pattern_.hostname_component,
                              processed_init->hostname.value(),
                              hostname_canonicalizer, hostname_options)) {
    return tl::unexpected(*err);
  }

  if (auto err = compile_into(url_pattern_.port_component,
                              processed_init->port.value(),
                              url_pattern_helpers::canonicalize_port,
                              url_pattern_compile_component_options::DEFAULT)) {
    return tl::unexpected(*err);
  }

  auto compile_options = url_pattern_compile_component_options::DEFAULT;
  if (options) {
    compile_options.ignore_case = options->ignore_case;
    // Recorded on the pattern so that url_pattern::ignore_case() reports the
    // option it was created with.
    url_pattern_.ignore_case_ = options->ignore_case;
  }

  const bool protocol_is_special =
      url_pattern_helpers::protocol_component_matches_special_scheme<
          regex_provider>(url_pattern_.protocol_component);
  auto path_compile_options =
      protocol_is_special ? url_pattern_compile_component_options::PATHNAME
                          : compile_options;
  if (protocol_is_special && options) {
    path_compile_options.ignore_case = options->ignore_case;
  }
  auto& pathname_canonicalizer =
      protocol_is_special ? url_pattern_helpers::canonicalize_pathname
                          : url_pattern_helpers::canonicalize_opaque_pathname;
  if (auto err = compile_into(url_pattern_.pathname_component,
                              processed_init->pathname.value(),
                              pathname_canonicalizer, path_compile_options)) {
    return tl::unexpected(*err);
  }

  if (auto err = compile_into(url_pattern_.search_component,
                              processed_init->search.value(),
                              url_pattern_helpers::canonicalize_search,
                              compile_options)) {
    return tl::unexpected(*err);
  }
  if (auto err = compile_into(url_pattern_.hash_component,
                              processed_init->hash.value(),
                              url_pattern_helpers::canonicalize_hash,
                              compile_options)) {
    return tl::unexpected(*err);
  }

  return url_pattern_;
}
#endif  // ADA_INCLUDE_URL_PATTERN

}  // namespace ada::parser

#endif  // ADA_PARSER_INL_H
