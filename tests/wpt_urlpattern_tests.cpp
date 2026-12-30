#include <array>
#include <filesystem>
#include <iostream>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#include <variant>

#include "ada/log.h"
#include "gtest/gtest.h"
#include "simdjson.h"

#include "ada.h"
#include "ada/url_pattern.h"
#include "ada/url_pattern_helpers.h"
#include "ada/parser.h"

using namespace simdjson;
using regex_provider = ada::url_pattern_regex::std_regex_provider;

constexpr std::string_view URL_PATTERN_TEST_DATA =
    "wpt/urlpatterntestdata.json";

// Lookup table for valid escape targets in JavaScript RegExp "v" flag mode.
constexpr std::array<bool, 256> valid_regexp_escape = []() consteval {
  std::array<bool, 256> table{};
  // Character classes: d, D, s, S, w, W
  table['d'] = table['D'] = table['s'] = table['S'] = table['w'] = table['W'] =
      true;
  // Word boundaries: b, B
  table['b'] = table['B'] = true;
  // Control/special characters: t, n, r, v, f
  table['t'] = table['n'] = table['r'] = table['v'] = table['f'] = true;
  // Escape sequences that take additional characters: c, x, u, p, P, k, q
  table['c'] = table['x'] = table['u'] = table['p'] = table['P'] = table['k'] =
      table['q'] = true;
  // Syntax characters that can be escaped
  for (char c : "^$\\.*+?()[]{}|/-") table[static_cast<uint8_t>(c)] = true;
  // Digit backreferences (0-9)
  for (int c = '0'; c <= '9'; c++) table[c] = true;
  return table;
}();

// Check if a pattern uses JavaScript RegExp "v" flag specific features that
// std::regex cannot handle correctly. This includes:
// - Character class subtraction (--) and intersection (&&)
// - Invalid escape sequences like \m that v-flag rejects but std::regex accepts
bool uses_unsupported_regex_syntax(std::string_view pattern) {
  int bracket_depth = 0;
  for (size_t i = 0; i < pattern.size(); ++i) {
    char c = pattern[i];
    // Track character class depth (handle escaped brackets)
    if (c == '[' && (i == 0 || pattern[i - 1] != '\\')) {
      bracket_depth++;
    } else if (c == ']' && bracket_depth > 0 &&
               (i == 0 || pattern[i - 1] != '\\')) {
      bracket_depth--;
    }
    // Check for v-flag operators inside brackets (-- and &&)
    if (bracket_depth > 0 && i + 1 < pattern.size()) {
      if ((c == '-' && pattern[i + 1] == '-') ||
          (c == '&' && pattern[i + 1] == '&')) {
        return true;
      }
    }
    // Check for named capture groups (?<name>...), which std::regex does not
    // support. Lookbehind assertions (?<= and (?<!) are excluded since they
    // are a different (also unsupported) construct handled elsewhere.
    if (bracket_depth == 0 && c == '(' && i + 2 < pattern.size() &&
        pattern[i + 1] == '?' && pattern[i + 2] == '<' &&
        i + 3 < pattern.size() && pattern[i + 3] != '=' &&
        pattern[i + 3] != '!') {
      return true;
    }
    // Check for invalid escape sequences
    if (c == '\\' && i + 1 < pattern.size()) {
      if (!valid_regexp_escape[static_cast<uint8_t>(pattern[i + 1])]) {
        return true;
      }
      ++i;  // Skip escaped character
    }
  }
  return false;
}

// Ref: https://github.com/nodejs/node/issues/57043
TEST(wpt_urlpattern_tests, test_std_out_of_range) {
  std::string_view base = "http://example.com";
  auto u = ada::parse_url_pattern<regex_provider>("/foo", &base);
  ASSERT_TRUE(u);
  auto match = u->exec("?", nullptr);
  ASSERT_TRUE(match);
  SUCCEED();
}

TEST(wpt_urlpattern_tests, init_search_preserves_leading_question_mark) {
  ada::url_pattern_init init;
  init.search = "\\?";
  auto pattern = ada::parse_url_pattern<regex_provider>(init);
  ASSERT_TRUE(pattern);
  ada::url_pattern_init input;
  input.search = "??";
  auto result = pattern->exec(input);
  ASSERT_TRUE(result);
  ASSERT_TRUE(result->has_value());
  EXPECT_EQ(result->value().search.input, "?");
  EXPECT_EQ(pattern->test(input), true);

  input.search.reset();
  input.base_url = "https://example.com/path??";
  result = pattern->exec(input);
  ASSERT_TRUE(result);
  ASSERT_TRUE(result->has_value());
  EXPECT_EQ(result->value().search.input, "?");
  EXPECT_EQ(pattern->test(input), true);
}

TEST(wpt_urlpattern_tests, init_hash_preserves_leading_number_sign) {
  ada::url_pattern_init init;
  init.hash = "\\#";
  auto pattern = ada::parse_url_pattern<regex_provider>(init);
  ASSERT_TRUE(pattern);
  ada::url_pattern_init input;
  input.hash = "##";
  auto result = pattern->exec(input);
  ASSERT_TRUE(result);
  ASSERT_TRUE(result->has_value());
  EXPECT_EQ(result->value().hash.input, "#");
  EXPECT_EQ(pattern->test(input), true);

  input.hash.reset();
  input.base_url = "https://example.com/path##";
  result = pattern->exec(input);
  ASSERT_TRUE(result);
  ASSERT_TRUE(result->has_value());
  EXPECT_EQ(result->value().hash.input, "#");
  EXPECT_EQ(pattern->test(input), true);
}

// A hostname pattern that is an IPv6 address is compiled with the hostname
// options, so a ":name" group inside it stops at U+002E (.) like every other
// hostname group.
TEST(wpt_urlpattern_tests, ipv6_hostname_pattern_uses_hostname_options) {
  ada::url_pattern_init init;
  init.hostname = "{[}?:host{]}?";
  auto pattern = ada::parse_url_pattern<regex_provider>(init);
  ASSERT_TRUE(pattern);

  ada::url_pattern_init input;
  input.hostname = "ab";
  EXPECT_EQ(pattern->test(input), true);
  input.hostname = "[::1]";
  EXPECT_EQ(pattern->test(input), true);
  input.hostname = "a.b";
  EXPECT_EQ(pattern->test(input), false);

  EXPECT_EQ(pattern->test(std::string_view("https://ab/")), true);
  EXPECT_EQ(pattern->test(std::string_view("https://[::1]/")), true);
  EXPECT_EQ(pattern->test(std::string_view("https://example.com/")), false);

  auto result = pattern->exec(std::string_view("https://[::1]/"));
  ASSERT_TRUE(result);
  ASSERT_TRUE(result->has_value());
  auto& hostname_groups = result->value().hostname.groups;
  ASSERT_EQ(hostname_groups.size(), 1u);
  EXPECT_EQ(hostname_groups.at("host").value_or(""), "::1");
}

// Test that patterns with multiple named groups correctly map values.
// This ensures the capture group index tracking works properly when
// there are multiple parts generating capture groups.
TEST(wpt_urlpattern_tests, multiple_capture_groups_correct_mapping) {
  // Pattern: /:a/:b - two named segments
  // Should correctly map group "a" to first segment and "b" to second
  {
    auto init = ada::url_pattern_init{};
    init.pathname = "/:a/:b";
    auto pattern = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(pattern) << "Pattern should parse successfully";

    auto input = ada::url_pattern_init{};
    input.pathname = "/foo/bar";
    auto result = pattern->exec(input, nullptr);
    ASSERT_TRUE(result) << "exec should succeed";
    ASSERT_TRUE(result->has_value()) << "should have a match";

    auto& pathname_groups = result->value().pathname.groups;
    ASSERT_EQ(pathname_groups.size(), 2u);
    EXPECT_EQ(pathname_groups.at("a").value_or(""), "foo");
    EXPECT_EQ(pathname_groups.at("b").value_or(""), "bar");
  }

  // Pattern: /:a([a-z]+)/:b - first segment with custom regex
  {
    auto init = ada::url_pattern_init{};
    init.pathname = "/:a([a-z]+)/:b";
    auto pattern = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(pattern) << "Pattern should parse successfully";

    auto input = ada::url_pattern_init{};
    input.pathname = "/hello/world";
    auto result = pattern->exec(input, nullptr);
    ASSERT_TRUE(result) << "exec should succeed";
    ASSERT_TRUE(result->has_value()) << "should have a match";

    auto& pathname_groups = result->value().pathname.groups;
    ASSERT_EQ(pathname_groups.size(), 2u);
    EXPECT_EQ(pathname_groups.at("a").value_or(""), "hello");
    EXPECT_EQ(pathname_groups.at("b").value_or(""), "world");
  }

  // Pattern: /:a/:b/:c - three named segments
  {
    auto init = ada::url_pattern_init{};
    init.pathname = "/:a/:b/:c";
    auto pattern = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(pattern) << "Pattern should parse successfully";

    auto input = ada::url_pattern_init{};
    input.pathname = "/x/y/z";
    auto result = pattern->exec(input, nullptr);
    ASSERT_TRUE(result) << "exec should succeed";
    ASSERT_TRUE(result->has_value()) << "should have a match";

    auto& pathname_groups = result->value().pathname.groups;
    ASSERT_EQ(pathname_groups.size(), 3u);
    EXPECT_EQ(pathname_groups.at("a").value_or(""), "x");
    EXPECT_EQ(pathname_groups.at("b").value_or(""), "y");
    EXPECT_EQ(pathname_groups.at("c").value_or(""), "z");
  }

  SUCCEED();
}

// An optional capture group that does not participate in the match is
// undefined, not absent. The reported groups must stay aligned by position
// with the group name list, so a later group is not attributed to the
// skipped group's name.
TEST(wpt_urlpattern_tests, unmatched_optional_group_keeps_alignment) {
  auto init = ada::url_pattern_init{};
  init.pathname = "(a)?(b)";
  auto pattern = ada::parse_url_pattern<regex_provider>(init);
  ASSERT_TRUE(pattern) << "Pattern should parse successfully";

  auto input = ada::url_pattern_init{};
  input.pathname = "b";
  auto result = pattern->exec(input, nullptr);
  ASSERT_TRUE(result) << "exec should succeed";
  ASSERT_TRUE(result->has_value()) << "should have a match";

  auto& pathname_groups = result->value().pathname.groups;
  ASSERT_EQ(pathname_groups.size(), 2u);
  EXPECT_FALSE(pathname_groups.at("0").has_value())
      << "skipped optional group must be undefined";
  EXPECT_EQ(pathname_groups.at("1").value_or(""), "b");
}

// A capture group in a non-wildcard component can match an empty input value:
// "(x*)" captures the empty string and ":a?" leaves an optional group
// undefined. These go through the compiled-regex path (not the FULL_WILDCARD
// fast path), so the group values must still be reported for an empty input.
TEST(wpt_urlpattern_tests, empty_input_capture_group_reported) {
  {
    auto init = ada::url_pattern_init{};
    init.search = "(x*)";
    auto pattern = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(pattern);

    auto input = ada::url_pattern_init{};
    input.search = "";
    auto result = pattern->exec(input, nullptr);
    ASSERT_TRUE(result);
    ASSERT_TRUE(result->has_value());

    auto& groups = result->value().search.groups;
    ASSERT_EQ(groups.size(), 1u);
    EXPECT_EQ(groups.at("0").value_or("<undef>"), "");
  }
  {
    auto init = ada::url_pattern_init{};
    init.search = ":a?";
    auto pattern = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(pattern);

    auto input = ada::url_pattern_init{};
    input.search = "";
    auto result = pattern->exec(input, nullptr);
    ASSERT_TRUE(result);
    ASSERT_TRUE(result->has_value());

    auto& groups = result->value().search.groups;
    ASSERT_EQ(groups.size(), 1u);
    EXPECT_FALSE(groups.at("a").has_value())
        << "unmatched optional group must be undefined, not absent";
  }
}

// Verify that patterns with parentheses in regex values don't parse
// (URLPattern spec doesn't allow unescaped parentheses in custom regex).
// This documents the expected behavior and ensures we don't crash.
TEST(wpt_urlpattern_tests, nested_parens_patterns_rejected) {
  // These patterns should fail to parse because URLPattern doesn't allow
  // unescaped parentheses inside custom regex values
  {
    auto init = ada::url_pattern_init{};
    init.pathname = "/:id((.))";
    auto pattern = ada::parse_url_pattern<regex_provider>(init);
    EXPECT_FALSE(pattern) << "Pattern with nested parens should not parse";
  }

  {
    auto init = ada::url_pattern_init{};
    init.pathname = "/((.))";
    auto pattern = ada::parse_url_pattern<regex_provider>(init);
    EXPECT_FALSE(pattern) << "Pattern with nested parens should not parse";
  }

  {
    auto init = ada::url_pattern_init{};
    init.pathname = "/:id(a(b)c)";
    auto pattern = ada::parse_url_pattern<regex_provider>(init);
    EXPECT_FALSE(pattern) << "Pattern with nested parens should not parse";
  }

  SUCCEED();
}

TEST(wpt_urlpattern_tests, test_regex_difference) {
  // {
  //   "pattern": [{ "pathname": "/foo/bar" }],
  //   "inputs": [{ "pathname": "/foo/bar" }],
  //   "expected_match": {
  //     "pathname": { "input": "/foo/bar", "groups": {} }
  //   }
  // }
  auto init = ada::url_pattern_init{};
  init.pathname = "/foo/bar";
  auto u = ada::parse_url_pattern<regex_provider>(init);
  ASSERT_TRUE(u);
  auto match = u->exec(init, nullptr);
  ASSERT_TRUE(match);
  ASSERT_TRUE(match->has_value());

  std::unordered_map<std::string, std::optional<std::string>> empty_object{};
  // Wildcard patterns matching empty strings capture in groups["0"]
  std::unordered_map<std::string, std::optional<std::string>>
      wildcard_empty_groups{{"0", ""}};

  // Protocol is "*" (wildcard) matching empty string - captures in groups["0"]
  ASSERT_EQ(match->value().protocol.input, "");
  ASSERT_EQ(match->value().protocol.groups, wildcard_empty_groups);
  // Pathname is literal "/foo/bar" - no capture groups
  ASSERT_EQ(match->value().pathname.input, "/foo/bar");
  ASSERT_EQ(match->value().pathname.groups, empty_object);
  SUCCEED();
}

// Regression test: When a wildcard pattern (*) matches an empty string,
// the groups should still contain {"0": ""} not an empty object.
// This ensures FULL_WILDCARD components capture empty strings correctly.
// See: https://github.com/user/node/issues/XXX
TEST(wpt_urlpattern_tests, wildcard_empty_string_capture) {
  // When pattern only specifies pathname, other components default to "*"
  // (FULL_WILDCARD). When matching against an input that only provides
  // pathname, the wildcard components match empty strings and should
  // capture them in groups["0"].
  auto init = ada::url_pattern_init{};
  init.pathname = "/foo/bar";
  auto u = ada::parse_url_pattern<regex_provider>(init);
  ASSERT_TRUE(u);

  // Input only provides pathname - protocol, username, etc. are empty
  auto input = ada::url_pattern_init{};
  input.pathname = "/foo/bar";
  auto match = u->exec(input, nullptr);
  ASSERT_TRUE(match);
  ASSERT_TRUE(match->has_value());

  // Expected: wildcard components matching empty strings should have
  // groups = {"0": ""}, not groups = {}
  std::unordered_map<std::string, std::optional<std::string>>
      wildcard_empty_groups{{"0", ""}};
  std::unordered_map<std::string, std::optional<std::string>> empty_groups{};

  // Protocol pattern is "*" (wildcard), matching empty string ""
  // Should capture the empty string in groups["0"]
  ASSERT_EQ(match->value().protocol.input, "");
  ASSERT_EQ(match->value().protocol.groups, wildcard_empty_groups)
      << "Wildcard pattern matching empty string should capture in groups[0]";

  // Username pattern is "*" (wildcard), matching empty string ""
  ASSERT_EQ(match->value().username.input, "");
  ASSERT_EQ(match->value().username.groups, wildcard_empty_groups)
      << "Wildcard pattern matching empty string should capture in groups[0]";

  // Password pattern is "*" (wildcard), matching empty string ""
  ASSERT_EQ(match->value().password.input, "");
  ASSERT_EQ(match->value().password.groups, wildcard_empty_groups)
      << "Wildcard pattern matching empty string should capture in groups[0]";

  // Hostname pattern is "*" (wildcard), matching empty string ""
  ASSERT_EQ(match->value().hostname.input, "");
  ASSERT_EQ(match->value().hostname.groups, wildcard_empty_groups)
      << "Wildcard pattern matching empty string should capture in groups[0]";

  // Port pattern is "*" (wildcard), matching empty string ""
  ASSERT_EQ(match->value().port.input, "");
  ASSERT_EQ(match->value().port.groups, wildcard_empty_groups)
      << "Wildcard pattern matching empty string should capture in groups[0]";

  // Pathname pattern is "/foo/bar" (literal), so groups should be empty
  ASSERT_EQ(match->value().pathname.input, "/foo/bar");
  ASSERT_EQ(match->value().pathname.groups, empty_groups)
      << "Literal pattern should have empty groups";

  // Search pattern is "*" (wildcard), matching empty string ""
  ASSERT_EQ(match->value().search.input, "");
  ASSERT_EQ(match->value().search.groups, wildcard_empty_groups)
      << "Wildcard pattern matching empty string should capture in groups[0]";

  // Hash pattern is "*" (wildcard), matching empty string ""
  ASSERT_EQ(match->value().hash.input, "");
  ASSERT_EQ(match->value().hash.groups, wildcard_empty_groups)
      << "Wildcard pattern matching empty string should capture in groups[0]";

  SUCCEED();
}

// Test that wildcard patterns correctly capture non-empty strings too
TEST(wpt_urlpattern_tests, wildcard_nonempty_string_capture) {
  auto init = ada::url_pattern_init{};
  init.pathname = "/foo/bar";
  auto u = ada::parse_url_pattern<regex_provider>(init);
  ASSERT_TRUE(u);

  // Match against a full URL string
  auto match = u->exec("https://example.com/foo/bar", nullptr);
  ASSERT_TRUE(match);
  ASSERT_TRUE(match->has_value());

  // Protocol "*" matches "https" - should capture in groups["0"]
  std::unordered_map<std::string, std::optional<std::string>> protocol_groups{
      {"0", "https"}};
  ASSERT_EQ(match->value().protocol.input, "https");
  ASSERT_EQ(match->value().protocol.groups, protocol_groups);

  // Hostname "*" matches "example.com" - should capture in groups["0"]
  std::unordered_map<std::string, std::optional<std::string>> hostname_groups{
      {"0", "example.com"}};
  ASSERT_EQ(match->value().hostname.input, "example.com");
  ASSERT_EQ(match->value().hostname.groups, hostname_groups);

  SUCCEED();
}

TEST(wpt_urlpattern_tests, parser_tokenize_basic_tests) {
  auto tokenize_result =
      tokenize("*", ada::url_pattern_helpers::token_policy::strict);
  ASSERT_TRUE(tokenize_result);
}

TEST(wpt_urlpattern_tests, parser_tokenize_malformed_utf8_progress) {
  std::string malformed("\x80*", 2);

  auto strict_result = ada::url_pattern_helpers::tokenize(
      malformed, ada::url_pattern_helpers::token_policy::strict);
  ASSERT_FALSE(strict_result);
  ASSERT_EQ(strict_result.error(), ada::errors::type_error);

  auto lenient_result = ada::url_pattern_helpers::tokenize(
      malformed, ada::url_pattern_helpers::token_policy::lenient);
  ASSERT_TRUE(lenient_result);
  ASSERT_GE(lenient_result->size(), 3u);
  EXPECT_EQ((*lenient_result)[0].type,
            ada::url_pattern_helpers::token_type::INVALID_CHAR);
  EXPECT_EQ((*lenient_result)[0].value.size(), 1u);
  EXPECT_EQ((*lenient_result)[1].type,
            ada::url_pattern_helpers::token_type::ASTERISK);
  EXPECT_EQ(lenient_result->back().type,
            ada::url_pattern_helpers::token_type::END);
}

TEST(wpt_urlpattern_tests, tokenizer_advances_after_invalid_utf8_byte) {
  using ada::url_pattern_helpers::token_policy;
  using ada::url_pattern_helpers::Tokenizer;

  // First byte is an invalid leading UTF-8 byte. The second byte is ASCII '*'.
  // On the old implementation, the decoder could keep re-reading byte 0.
  std::string malformed("\x80*", 2);
  Tokenizer tokenizer(malformed, token_policy::lenient);

  tokenizer.seek_and_get_next_code_point(0);
  ASSERT_TRUE(tokenizer.had_invalid_code_point());

  // This second decode only succeeds if the first call made forward progress.
  tokenizer.get_next_code_point();
  ASSERT_FALSE(tokenizer.had_invalid_code_point());
}

TEST(wpt_urlpattern_tests, malformed_utf8_large_payload_no_nonprogress) {
  using ada::url_pattern_helpers::token_type;

  // Attacker-controlled malformed bytes: each byte must consume one step.
  constexpr size_t payload_size = 100000;
  std::string payload(payload_size, '\x80');

  auto result = ada::url_pattern_helpers::tokenize(
      payload, ada::url_pattern_helpers::token_policy::lenient);
  ASSERT_TRUE(result);

  // Tokenization must make progress and cover the whole payload.
  size_t invalid_bytes = 0;
  ASSERT_GE(result->size(), 2u);
  for (size_t i = 0; i + 1 < result->size(); ++i) {
    EXPECT_EQ((*result)[i].type, token_type::INVALID_CHAR);
    invalid_bytes += (*result)[i].value.size();
  }
  EXPECT_EQ(invalid_bytes, payload_size);
  EXPECT_EQ(result->back().type, token_type::END);
  EXPECT_EQ(result->back().index, payload_size);
}

TEST(wpt_urlpattern_tests, parse_pattern_string_basic_tests) {
  auto part_list = ada::url_pattern_helpers::parse_pattern_string(
      "*", ada::url_pattern_compile_component_options::DEFAULT,
      ada::url_pattern_helpers::canonicalize_protocol);

  ASSERT_TRUE(part_list);
}

TEST(wpt_urlpattern_tests, basic_tests) {
  auto init = ada::url_pattern_init{};
  init.pathname = "/books";
  auto url = ada::parse_url_pattern<regex_provider>(init);
  ASSERT_TRUE(url);
  ASSERT_EQ(url->get_protocol(), "*");
  ASSERT_EQ(url->get_hostname(), "*");
  ASSERT_EQ(url->get_username(), "*");
  ASSERT_EQ(url->get_password(), "*");
  ASSERT_EQ(url->get_port(), "*");
  ASSERT_EQ(url->get_pathname(), "/books");
  ASSERT_EQ(url->get_search(), "*");
  ASSERT_EQ(url->get_hash(), "*");
  ASSERT_FALSE(url->has_regexp_groups());
  SUCCEED();
}

// A plain hostname must be canonicalized the same way regardless of whether it
// hits the fast path in canonicalize_hostname. IPv4-shaped hosts are
// reserialized and "xn--" labels are IDNA-validated, so the fast path must not
// return them verbatim.
TEST(wpt_urlpattern_tests, hostname_ipv4_and_idna_canonicalization) {
  {
    auto init = ada::url_pattern_init{};
    init.hostname = "0";
    auto url = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(url);
    EXPECT_EQ(url->get_hostname(), "0.0.0.0");
    // The compiled pattern must match the canonical form of the same host.
    auto input = ada::url_pattern_init{};
    input.hostname = "0.0.0.0";
    auto matched = url->test(input, nullptr);
    ASSERT_TRUE(matched);
    EXPECT_TRUE(*matched);
  }
  {
    auto init = ada::url_pattern_init{};
    init.hostname = "0x7f.1";
    auto url = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(url);
    EXPECT_EQ(url->get_hostname(), "127.0.0.1");
  }
  {
    // Invalid ACE label: WHATWG domain-to-ASCII (beStrict=false) accepts
    // pure-ASCII domains as lowercased input regardless of Unicode ToASCII
    // validity (web-compat carve-out). URLPattern hostname canonicalization
    // follows the same path via set_hostname, so "xn--a" is accepted as-is.
    // See tests/wpt/toascii.json ("Invalid Punycode" -> output "xn--a"),
    // ada-url/idna to_ascii_tests.ascii_xn_carveout, and
    // https://url.spec.whatwg.org/#concept-domain-to-ascii
    auto init = ada::url_pattern_init{};
    init.hostname = "xn--a";
    auto url = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(url);
    EXPECT_EQ(url->get_hostname(), "xn--a");

    // Uppercase ACE must be lowercased (slow path: not CHAR_SIMPLE_HOSTNAME).
    init.hostname = "XN--A";
    url = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(url);
    EXPECT_EQ(url->get_hostname(), "xn--a");
  }
  {
    // A normal domain still takes the fast path unchanged.
    auto init = ada::url_pattern_init{};
    init.hostname = "example.com";
    auto url = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(url);
    EXPECT_EQ(url->get_hostname(), "example.com");
  }
}

TEST(wpt_urlpattern_tests, port_leading_zeros_canonicalization) {
  // The URL port state reads the port as an integer, so leading zeros are
  // part of the value: "0080" is 80 and "065535" is 65535, both valid.
  for (const auto& [input, expected] :
       std::vector<std::pair<std::string, std::string>>{
           {"80", "80"},
           {"0080", "80"},
           {"065535", "65535"},
           {"0000001", "1"},
           {"0000000000000", "0"},
           {"0", "0"},
       }) {
    auto init = ada::url_pattern_init{};
    init.port = input;
    auto url = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(url) << "port \"" << input << "\" should be accepted";
    EXPECT_EQ(url->get_port(), expected) << "port \"" << input << "\"";
  }
  {
    // Still out of range after stripping leading zeros.
    auto init = ada::url_pattern_init{};
    init.port = "065536";
    auto url = ada::parse_url_pattern<regex_provider>(init);
    EXPECT_FALSE(url);
  }
}

TEST(wpt_urlpattern_tests, file_zero_port_not_dropped_as_default) {
  // Only file among the special schemes has no default port; the "default
  // port" step must not treat a literal "0" as file's default and drop it.
  // Other special schemes still drop their real default port.
  for (const auto& [protocol, port, expected] :
       std::vector<std::tuple<std::string, std::string, std::string>>{
           {"file", "0", "0"},
           {"file", "80", "80"},
           {"http", "0", "0"},
           {"http", "80", ""},
           {"https", "443", ""},
           {"ftp", "21", ""},
       }) {
    auto init = ada::url_pattern_init{};
    init.protocol = protocol;
    init.port = port;
    auto url = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(url) << protocol << ":" << port;
    EXPECT_EQ(url->get_port(), expected) << protocol << ":" << port;
  }
  // Same through the constructor string form.
  auto url = ada::parse_url_pattern<regex_provider>(
      std::string_view("file://example.com:0/"));
  ASSERT_TRUE(url);
  EXPECT_EQ(url->get_port(), "0");
}

TEST(wpt_urlpattern_tests, search_and_hash_keep_leading_delimiter) {
  // "canonicalize a search" runs the URL parser in query state, and
  // "canonicalize a hash" in fragment state. Neither strips a leading
  // delimiter: '?' is a valid query code point and '#' a valid fragment code
  // point. The single delimiter is removed earlier, by process a search/hash.
  {
    auto search = ada::url_pattern_helpers::canonicalize_search("?x");
    ASSERT_TRUE(search);
    EXPECT_EQ(*search, "?x");
    auto hash = ada::url_pattern_helpers::canonicalize_hash("#h");
    ASSERT_TRUE(hash);
    EXPECT_EQ(*hash, "#h");
  }
  {
    // An escaped delimiter in a component pattern is a literal that must be
    // kept, so the pattern matches the delimiter and nothing else.
    auto init = ada::url_pattern_init{};
    init.search = "\\?x";
    auto url = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(url);
    // A concrete URL whose query is exactly "?x".
    auto ok = url->test(std::string_view("https://example.com/??x"), nullptr);
    ASSERT_TRUE(ok);
    EXPECT_TRUE(*ok);
    auto dropped =
        url->test(std::string_view("https://example.com/?x"), nullptr);
    ASSERT_TRUE(dropped);
    EXPECT_FALSE(*dropped);
  }
  {
    auto init = ada::url_pattern_init{};
    init.hash = "\\#h";
    auto url = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(url);
    auto ok = url->test(std::string_view("https://example.com/##h"), nullptr);
    ASSERT_TRUE(ok);
    EXPECT_TRUE(*ok);
    auto dropped =
        url->test(std::string_view("https://example.com/#h"), nullptr);
    ASSERT_TRUE(dropped);
    EXPECT_FALSE(*dropped);
  }
}

TEST(wpt_urlpattern_tests, pathname_encodes_query_and_fragment_delimiters) {
  // "canonicalize a pathname" runs the URL parser in path state override, where
  // '?' and '#' are ordinary path code points (percent-encoded) rather than
  // query/fragment delimiters. A literal '?' or '#' in a pathname component
  // must survive as %3F/%23; dropping everything from it onward would widen the
  // pattern.
  for (const auto& [input, expected] :
       std::vector<std::pair<std::string, std::string>>{
           {"/a?b", "/a%3Fb"},
           {"/a#b", "/a%23b"},
           {"/foo?", "/foo%3F"},
           {"foo?bar", "foo%3Fbar"},
           {"/a/../b", "/b"},
       }) {
    auto pathname = ada::url_pattern_helpers::canonicalize_pathname(input);
    ASSERT_TRUE(pathname) << "pathname \"" << input << "\"";
    EXPECT_EQ(*pathname, expected) << "pathname \"" << input << "\"";
  }
  {
    // An escaped '?' in a pathname pattern is a literal, so the pattern matches
    // the encoded delimiter and nothing shorter.
    auto init = ada::url_pattern_init{};
    init.pathname = "/a\\?b";
    auto url = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(url);
    EXPECT_EQ(url->get_pathname(), "/a%3Fb");
    auto ok = url->test(std::string_view("https://example.com/a%3Fb"), nullptr);
    ASSERT_TRUE(ok);
    EXPECT_TRUE(*ok);
    auto truncated =
        url->test(std::string_view("https://example.com/a"), nullptr);
    ASSERT_TRUE(truncated);
    EXPECT_FALSE(*truncated);
  }
}

TEST(wpt_urlpattern_tests, grouped_part_keeps_braces_without_prefix_option) {
  // "generate a pattern string" needs grouping when a part's prefix is not the
  // options's prefix code point. Only the pathname options carry a prefix
  // ('/'), so a prefixed part in any other component always keeps its braces.
  {
    auto init = ada::url_pattern_init{};
    init.hostname = "{-:e}?.example.com";
    auto url = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(url);
    EXPECT_EQ(url->get_hostname(), "{-:e}?.example.com");
    // The optional modifier applies to the whole group, so a bare "-" label
    // does not match while an absent label does.
    auto with_dash =
        url->test(std::string_view("https://-.example.com/"), nullptr);
    ASSERT_TRUE(with_dash);
    EXPECT_FALSE(*with_dash);
    auto without =
        url->test(std::string_view("https://.example.com/"), nullptr);
    ASSERT_TRUE(without);
    EXPECT_TRUE(*without);
  }
  {
    // Recompiling a component from its own serialization has to give back the
    // same component.
    auto init = ada::url_pattern_init{};
    init.search = "{a:x}?";
    auto url = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(url);
    EXPECT_EQ(url->get_search(), "{a:x}?");
    auto round = ada::url_pattern_init{};
    round.search = std::string(url->get_search());
    auto again = ada::parse_url_pattern<regex_provider>(round);
    ASSERT_TRUE(again);
    EXPECT_EQ(again->get_search(), url->get_search());
  }
  {
    // The pathname options do carry '/' as prefix code point, so a '/'-prefixed
    // part stays ungrouped there.
    auto init = ada::url_pattern_init{};
    init.pathname = "/a{/:b}?";
    auto url = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(url);
    EXPECT_EQ(url->get_pathname(), "/a/:b?");
  }
}

TEST(wpt_urlpattern_tests, grouped_part_keeps_braces_with_longer_prefix) {
  // "generate a pattern string": needs grouping is true if the part's prefix
  // is not the empty string and is not options's prefix code point. A prefix
  // that merely starts with '/' (such as "/9" or "/ab") is not '/', so the
  // part keeps its braces. Without them the generated string parses back to
  // a different pattern: the text after '/' becomes fixed text outside the
  // group, and the modifier no longer covers it.
  struct test_case {
    std::string pattern;
    std::string url;
    bool matches;
  };
  for (const auto& tc : std::vector<test_case>{
           {"{/9*}", "https://example.com/9x", true},
           {"/a{/9*}?", "https://example.com/a", true},
           {"/a{/9*}?", "https://example.com/a/9x", true},
           {"/a{/ab:id}?", "https://example.com/a", true},
           {"/a{/ab:id}?", "https://example.com/a/ab", false},
           {"/a{/ab:id}?", "https://example.com/a/abc", true},
       }) {
    SCOPED_TRACE(tc.pattern + " " + tc.url);
    auto init = ada::url_pattern_init{};
    init.pathname = tc.pattern;
    auto url = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(url);
    EXPECT_EQ(url->get_pathname(), tc.pattern);
    auto result = url->test(std::string_view(tc.url), nullptr);
    ASSERT_TRUE(result);
    EXPECT_EQ(*result, tc.matches);
    // Recompiling the pathname from its own serialization has to give a
    // pattern that matches the same URLs.
    auto round = ada::url_pattern_init{};
    round.pathname = std::string(url->get_pathname());
    auto again = ada::parse_url_pattern<regex_provider>(round);
    ASSERT_TRUE(again);
    EXPECT_EQ(again->get_pathname(), url->get_pathname());
    auto again_result = again->test(std::string_view(tc.url), nullptr);
    ASSERT_TRUE(again_result);
    EXPECT_EQ(*again_result, tc.matches);
  }
}

// A constructor string ending with an unterminated "{" must be rejected. The
// end token has to reach the state machine so the trailing component is
// captured and compiled; if it is consumed as group content instead, the
// component is never set and silently falls back to the "*" wildcard.
TEST(wpt_urlpattern_tests, constructor_string_unterminated_group) {
  for (const auto& input : std::vector<std::string>{
           "https://example.com/a{",
           "https://example.com/{",
           "https://example.com{",
           "https://example.com:80/a{",
           "https://example.com/a?q{",
           "https://example.com/a#f{",
       }) {
    auto url = ada::parse_url_pattern<regex_provider>(std::string_view(input));
    EXPECT_FALSE(url) << "pattern \"" << input << "\" should be rejected";
  }
  // A balanced group is unaffected.
  auto url = ada::parse_url_pattern<regex_provider>(
      std::string_view("https://example.com/a{b}"));
  ASSERT_TRUE(url);
  EXPECT_EQ(url->get_hostname(), "example.com");
  EXPECT_EQ(url->get_pathname(), "/ab");
}

TEST(wpt_urlpattern_tests, protocol_bare_colon_is_rejected) {
  // https://github.com/ada-url/ada/issues/1283
  for (auto src : {"\\:", "\\:?"}) {
    ada::url_pattern_init init{};
    init.protocol = src;
    EXPECT_FALSE(ada::parse_url_pattern<regex_provider>(init)) << src;
  }
}

TEST(wpt_urlpattern_tests, opaque_pathname_keeps_leading_slashes) {
  // https://github.com/ada-url/ada/issues/1284
  for (auto value : {"//x/y", "//x/../y"}) {
    ada::url_pattern_init init{};
    init.protocol = "foo";
    init.pathname = value;
    auto p = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(p) << value;
    EXPECT_EQ(p->get_pathname(), value);
  }
}

TEST(wpt_urlpattern_tests, search_uses_special_query_percent_encode_set) {
  // https://github.com/ada-url/ada/issues/1285
  ada::url_pattern_init init{};
  init.search = "q='x'";
  auto p = ada::parse_url_pattern<regex_provider>(init);
  ASSERT_TRUE(p);
  EXPECT_EQ(p->get_search(), "q=%27x%27");
  auto t = p->test(std::string_view("https://h/?q='x'"));
  ASSERT_TRUE(t);
  EXPECT_TRUE(*t);
}

// "file" is one of the special schemes, so a protocol component that matches it
// must compile the pathname with the pathname options (segment wildcards stop
// at "/") and make an absent pathname default to "/".
TEST(wpt_urlpattern_tests, file_protocol_matches_special_scheme) {
  for (const auto& input : std::vector<std::string>{
           "file://host/:x",
           "{file}://host/:x",
       }) {
    auto url = ada::parse_url_pattern<regex_provider>(std::string_view(input));
    ASSERT_TRUE(url) << "pattern \"" << input << "\"";
    auto one_segment = url->test(std::string_view("file://host/a"), nullptr);
    ASSERT_TRUE(one_segment) << "pattern \"" << input << "\"";
    EXPECT_TRUE(*one_segment) << "pattern \"" << input << "\"";
    auto two_segments = url->test(std::string_view("file://host/a/b"), nullptr);
    ASSERT_TRUE(two_segments) << "pattern \"" << input << "\"";
    EXPECT_FALSE(*two_segments) << "pattern \"" << input << "\"";
  }
  auto url =
      ada::parse_url_pattern<regex_provider>(std::string_view("file://host?q"));
  ASSERT_TRUE(url);
  EXPECT_EQ(url->get_pathname(), "/");
}

// Tests are taken from WPT
// https://github.com/web-platform-tests/wpt/blob/0c1d19546fd4873bb9f4147f0bbf868e7b4f91b7/urlpattern/resources/urlpattern-hasregexpgroups-tests.js
namespace {

ada::url_pattern<regex_provider> make_example_wildcard_pattern() {
  ada::url_pattern_init route{};
  route.protocol = "https";
  route.hostname = "example.com";
  route.pathname = "*";
  auto pattern = ada::parse_url_pattern<regex_provider>(route);
  EXPECT_TRUE(pattern);
  return std::move(*pattern);
}

std::string_view input_string_view(const ada::url_pattern_input& input) {
  return std::get<std::string_view>(input);
}

}  // namespace

// exec()/match() must own URL text. A temporary std::string is destroyed
// at the end of the full expression; reading inputs afterwards must not
// be a use-after-free.
TEST(wpt_urlpattern_tests, exec_owns_temporary_string_input) {
  auto pattern = make_example_wildcard_pattern();
  const std::string expected =
      std::string("https://example.com/") + std::string(100, 'a');

  auto result =
      pattern.exec(std::string("https://example.com/") + std::string(100, 'a'));
  ASSERT_TRUE(result);
  ASSERT_TRUE(result->has_value());
  ASSERT_EQ((*result)->inputs.size(), 1u);
  ASSERT_TRUE(std::holds_alternative<std::string_view>((*result)->inputs[0]));
  EXPECT_EQ(input_string_view((*result)->inputs[0]), expected);

  auto copied = **result;
  EXPECT_EQ(input_string_view(copied.inputs[0]), expected);
  auto moved = std::move(copied);
  EXPECT_EQ(input_string_view(moved.inputs[0]), expected);
  ada::url_pattern_result assigned;
  assigned = moved;
  EXPECT_EQ(input_string_view(assigned.inputs[0]), expected);
}

TEST(wpt_urlpattern_tests, match_owns_temporary_string_input) {
  auto pattern = make_example_wildcard_pattern();
  const std::string expected =
      std::string("https://example.com/") + std::string(100, 'd');

  auto result = pattern.match(std::string("https://example.com/") +
                              std::string(100, 'd'));
  ASSERT_TRUE(result);
  ASSERT_TRUE(result->has_value());
  ASSERT_EQ((*result)->inputs.size(), 1u);
  ASSERT_TRUE(std::holds_alternative<std::string_view>((*result)->inputs[0]));
  EXPECT_EQ(input_string_view((*result)->inputs[0]), expected);
}

TEST(wpt_urlpattern_tests, exec_owns_temporary_base_url) {
  ada::url_pattern_init route{};
  route.protocol = "https";
  route.hostname = "example.com";
  route.pathname = "/foo/*";
  auto pattern = ada::parse_url_pattern<regex_provider>(route);
  ASSERT_TRUE(pattern);

  const std::string expected_input = "/foo/" + std::string(100, 'b');
  const std::string expected_base =
      std::string("https://example.com/") + std::string(80, 'c');

  std::optional<ada::url_pattern_result> owned;
  {
    std::string base =
        std::string("https://example.com/") + std::string(80, 'c');
    std::string_view base_view = base;
    auto result =
        pattern->exec(std::string("/foo/") + std::string(100, 'b'), &base_view);
    ASSERT_TRUE(result);
    ASSERT_TRUE(result->has_value());
    owned = std::move(**result);
  }

  ASSERT_EQ(owned->inputs.size(), 2u);
  ASSERT_TRUE(std::holds_alternative<std::string_view>(owned->inputs[0]));
  ASSERT_TRUE(std::holds_alternative<std::string_view>(owned->inputs[1]));
  EXPECT_EQ(input_string_view(owned->inputs[0]), expected_input);
  EXPECT_EQ(input_string_view(owned->inputs[1]), expected_base);

  auto copied = *owned;
  EXPECT_EQ(input_string_view(copied.inputs[0]), expected_input);
  EXPECT_EQ(input_string_view(copied.inputs[1]), expected_base);
}

TEST(wpt_urlpattern_tests, match_owns_temporary_base_url) {
  ada::url_pattern_init route{};
  route.protocol = "https";
  route.hostname = "example.com";
  route.pathname = "/foo/*";
  auto pattern = ada::parse_url_pattern<regex_provider>(route);
  ASSERT_TRUE(pattern);

  const std::string expected_input = "/foo/" + std::string(100, 'e');
  const std::string expected_base =
      std::string("https://example.com/") + std::string(80, 'f');

  std::optional<ada::url_pattern_result> owned;
  {
    std::string base =
        std::string("https://example.com/") + std::string(80, 'f');
    std::string_view base_view = base;
    auto result = pattern->match(std::string("/foo/") + std::string(100, 'e'),
                                 &base_view);
    ASSERT_TRUE(result);
    ASSERT_TRUE(result->has_value());
    owned = std::move(**result);
  }

  ASSERT_EQ(owned->inputs.size(), 2u);
  ASSERT_TRUE(std::holds_alternative<std::string_view>(owned->inputs[0]));
  ASSERT_TRUE(std::holds_alternative<std::string_view>(owned->inputs[1]));
  EXPECT_EQ(input_string_view(owned->inputs[0]), expected_input);
  EXPECT_EQ(input_string_view(owned->inputs[1]), expected_base);
}

// Short strings are stored inline (SSO), so their bytes move whenever the
// std::string that owns them moves.
TEST(wpt_urlpattern_tests, exec_owns_short_input_with_base_url) {
  ada::url_pattern_init route{};
  route.pathname = "/foo/bar";
  auto pattern = ada::parse_url_pattern<regex_provider>(route);
  ASSERT_TRUE(pattern);

  std::string_view base = "https://example.com";
  auto result = pattern->exec(std::string_view("./foo/bar"), &base);
  ASSERT_TRUE(result);
  ASSERT_TRUE(result->has_value());
  ASSERT_EQ((*result)->inputs.size(), 2u);
  ASSERT_TRUE(std::holds_alternative<std::string_view>((*result)->inputs[0]));
  ASSERT_TRUE(std::holds_alternative<std::string_view>((*result)->inputs[1]));
  EXPECT_EQ(input_string_view((*result)->inputs[0]), "./foo/bar");
  EXPECT_EQ(input_string_view((*result)->inputs[1]), base);

  auto copied = **result;
  EXPECT_EQ(input_string_view(copied.inputs[0]), "./foo/bar");
  EXPECT_EQ(input_string_view(copied.inputs[1]), base);
  auto moved = std::move(copied);
  EXPECT_EQ(input_string_view(moved.inputs[0]), "./foo/bar");
  EXPECT_EQ(input_string_view(moved.inputs[1]), base);
}

TEST(wpt_urlpattern_tests, has_regexp_groups) {
  auto create_init = [](std::string_view component,
                        std::string value) -> ada::url_pattern_init {
    if (component == "protocol") return {.protocol = value};
    if (component == "username") return {.username = value};
    if (component == "password") return {.password = value};
    if (component == "hostname") return {.hostname = value};
    if (component == "port") return {.port = value};
    if (component == "pathname") return {.pathname = value};
    if (component == "search") return {.search = value};
    if (component == "hash") return {.hash = value};
    ada::unreachable();
  };
  constexpr std::string_view fields[] = {"protocol", "username", "password",
                                         "hostname", "port",     "pathname",
                                         "search",   "hash"};

  for (const auto& field : fields) {
    std::cout << "field " << field << std::endl;

    ASSERT_FALSE(ada::parse_url_pattern<regex_provider>(create_init(field, "*"))
                     ->has_regexp_groups());
    ASSERT_FALSE(
        ada::parse_url_pattern<regex_provider>(create_init(field, ":foo"))
            ->has_regexp_groups());
    ASSERT_FALSE(
        ada::parse_url_pattern<regex_provider>(create_init(field, ":foo?"))
            ->has_regexp_groups());
    ASSERT_TRUE(
        ada::parse_url_pattern<regex_provider>(create_init(field, ":foo(hi)"))
            ->has_regexp_groups());
    ASSERT_TRUE(
        ada::parse_url_pattern<regex_provider>(create_init(field, "(hi)"))
            ->has_regexp_groups());

    if (field != "protocol" && field != "port") {
      ASSERT_FALSE(ada::parse_url_pattern<regex_provider>(
                       create_init(field, "a-{:hello}-z-*-a"))
                       ->has_regexp_groups());
      ASSERT_TRUE(ada::parse_url_pattern<regex_provider>(
                      create_init(field, "a-(hi)-z-(lo)-a"))
                      ->has_regexp_groups());
    }
  }

  ASSERT_FALSE(ada::parse_url_pattern<regex_provider>(
                   ada::url_pattern_init{.pathname = "/a/:foo/:baz?/b/*"})
                   ->has_regexp_groups());
  ASSERT_TRUE(
      ada::parse_url_pattern<regex_provider>(
          ada::url_pattern_init{.pathname = "/a/:foo/:baz([a-z]+)?/b/*"})
          ->has_regexp_groups());

  SUCCEED();
}

// Returns nullopt if JSON parsing failed (e.g., broken surrogates)
std::optional<std::variant<ada::url_pattern_init, ada::url_pattern_options>>
parse_init(ondemand::object& object) {
  ada::url_pattern_init init{};
  for (auto field : object) {
    auto key = field.key().value();
    std::string_view value;
    // Check if this is a boolean field (like ignoreCase) vs a string field
    if (field.value().type() == ondemand::json_type::boolean) {
      bool ignore_case = false;
      EXPECT_FALSE(field.value().get_bool().get(ignore_case));
      return ada::url_pattern_options{.ignore_case = ignore_case};
    }
    // For string fields, if get_string fails (e.g., broken surrogates),
    // return nullopt to indicate the test should be skipped
    if (field.value().get_string(value)) {
      // String parsing failed - likely broken surrogates in JSON.
      // simdjson strictly rejects unpaired surrogates, while browsers may
      // convert them to replacement characters. Skip this test case.
      return std::nullopt;
    }
    if (key == "protocol") {
      init.protocol = std::string(value);
    } else if (key == "username") {
      init.username = std::string(value);
    } else if (key == "password") {
      init.password = std::string(value);
    } else if (key == "hostname") {
      init.hostname = std::string(value);
    } else if (key == "port") {
      init.port = std::string(value);
    } else if (key == "pathname") {
      init.pathname = std::string(value);
    } else if (key == "search") {
      init.search = std::string(value);
    } else if (key == "hash") {
      init.hash = std::string(value);
    } else if (key == "baseURL") {
      init.base_url = std::string(value);
    }
  }
  return init;
}

ada::url_pattern_options parse_options(ondemand::object& object) {
  ada::url_pattern_options options{};
  if (object["ignoreCase"]) {
    options.ignore_case = object["ignoreCase"].get_bool().value();
  }
  return options;
}

// URLPattern can accept the following use cases:
// new URLPattern(input)
// new URLPattern(input, baseURL)
// new URLPattern(input, options)
// new URLPattern(input, baseURL, options)
std::tuple<std::variant<std::string, ada::url_pattern_init, bool>,
           std::optional<std::string>, std::optional<ada::url_pattern_options>>
parse_pattern_field(ondemand::array& patterns) {
  // If no arguments have been passed let's assume it's an empty init.
  if (patterns.count_elements().value() == 0) {
    return {ada::url_pattern_init{}, {}, {}};
  }

  std::optional<ada::url_pattern_init> init_obj{};
  std::optional<std::string> init_str{};
  std::optional<std::string> base_url{};
  std::optional<ada::url_pattern_options> options{};

  // In simdjson's On-Demand, we disallow the pattern array size, access element
  // 0, access element 1... as it leads to inefficient code. Instead, we iterate
  // over the array.
  // The following can be used for debugging:
  //  std::cout << "parse_pattern_field" << patterns.raw_json().value()<<
  //  std::endl; patterns.reset(); // <==== Do not forget because raw_json()
  //  consumes the object!!!
  size_t pattern_size = 0;  // how many elements we have consumed.
  patterns.reset();
  for (auto pattern : patterns) {
    if (pattern_size == 0) {
      // Init can be a string or an object.
      if (pattern.type() == ondemand::json_type::string) {
        // If get_string fails (e.g., due to broken surrogates like \uD83D
        // \uDEB2), we return false to indicate this test case should be skipped
        // or treated as expecting an error.
        if (pattern.get_string(init_str)) {
          return std::tuple(false, std::nullopt, std::nullopt);
        }
      } else {
        EXPECT_TRUE(pattern.type() == ondemand::json_type::object);
        ondemand::object object = pattern.get_object();
        auto init_result = parse_init(object);
        // If JSON parsing failed (e.g., broken surrogates), skip this test
        if (!init_result.has_value()) {
          return std::tuple(false, std::nullopt, std::nullopt);
        }
        if (std::holds_alternative<ada::url_pattern_init>(*init_result)) {
          init_obj = std::get<ada::url_pattern_init>(*init_result);
        } else {
          init_obj = ada::url_pattern_init{};
          options = std::get<ada::url_pattern_options>(*init_result);
          return std::tuple(*init_obj, base_url, options);
        }
      }
    } else if (pattern_size == 1) {
      // The second value can be a base url or an option.
      if (pattern.type() == ondemand::json_type::string) {
        EXPECT_FALSE(pattern.get_string(base_url));
      } else {
        EXPECT_TRUE(pattern.type() == ondemand::json_type::object);
        ondemand::object object = pattern.get_object();
        options = parse_options(object);
      }
    } else if (pattern_size == 2) {
      // This can only be options now.
      if (pattern.type() == ondemand::json_type::object) {
        EXPECT_FALSE(options.has_value());
        ondemand::object object = pattern.get_object();
        options = parse_options(object);
      } else if (pattern.type() == ondemand::json_type::string) {
        // E.g., [ "/foo?bar#baz", { "ignoreCase": true },
        // "https://example.com:8080" ]
        // This is an invalid pattern. We should not test it.
        // We return false to indicate that should skip the test.
        return std::tuple(false, std::nullopt, std::nullopt);
      }
    }
    pattern_size++;
  }
  EXPECT_TRUE(pattern_size > 0);
  if (init_obj) {
    return std::tuple(*init_obj, base_url, options);
  }
  EXPECT_TRUE(init_str.has_value());
  return std::tuple(*init_str, base_url, options);
}

tl::expected<ada::url_pattern<regex_provider>, ada::errors> parse_pattern(
    std::variant<std::string, ada::url_pattern_init, bool>& init_variant,
    std::optional<std::string>& base_url,
    std::optional<ada::url_pattern_options>& options) {
  std::string_view base_url_view{};

  if (base_url) {
    base_url_view = {base_url->data(), base_url->size()};
  }

  if (std::holds_alternative<std::string>(init_variant)) {
    auto str_init = std::get<std::string>(init_variant);
    std::cout << "init: " << str_init << std::endl;
    return ada::parse_url_pattern<regex_provider>(
        std::string_view(str_init),
        base_url.has_value() ? &base_url_view : nullptr,
        options.has_value() ? &options.value() : nullptr);
  }

  auto obj_init = std::get<ada::url_pattern_init>(init_variant);
  return ada::parse_url_pattern<regex_provider>(
      obj_init, base_url.has_value() ? &base_url_view : nullptr,
      options.has_value() ? &options.value() : nullptr);
}

std::tuple<std::variant<std::string, ada::url_pattern_init>,
           std::optional<std::string>>
parse_inputs_array(ondemand::array& inputs) {
  std::cout << "inputs: " << inputs.raw_json().value() << std::endl;
  inputs.reset();

  std::variant<std::string, ada::url_pattern_init> first_param =
      ada::url_pattern_init{};
  std::optional<std::string> base_url{};

  size_t index = 0;
  for (auto input : inputs) {
    if (index == 0) {
      if (input.type() == ondemand::json_type::string) {
        std::string_view value;
        EXPECT_FALSE(input.get_string().get(value));
        first_param = std::string(value);
        index++;
        continue;
      }

      ondemand::object attribute;
      EXPECT_FALSE(input.get_object().get(attribute));
      // We always know that this function is called with url pattern init.
      auto parse_result = parse_init(attribute);
      if (parse_result.has_value()) {
        first_param = std::get<ada::url_pattern_init>(*parse_result);
      }
      // If parse_init returns nullopt (broken surrogates), keep default empty
      // init
      index++;
      continue;
    }

    std::string_view value;
    EXPECT_FALSE(input.get_string().get(value));
    base_url = std::string(value);
    index++;
  }

  return {first_param, base_url};
}

ada::url_pattern_component_result parse_component_result(
    ondemand::object& component, bool& skip_test) {
  auto result = ada::url_pattern_component_result{};

  for (auto element : component) {
    auto key = element.key().value();

    if (key == "input") {
      // The value will always be string
      std::string_view value;
      EXPECT_FALSE(element.value().get_string().get(value));
      result.input = std::string(value);
    } else if (key == "groups") {
      ondemand::object groups;
      EXPECT_FALSE(element.value().get_object().get(groups));
      for (auto group : groups) {
        auto group_key = group.unescaped_key().value();
        std::string_view group_value;

        // Some values contain "null". We just skip them.
        if (group.value().get_string(group_value)) {
          skip_test = true;
          return result;
        }
        result.groups.insert_or_assign(std::string(group_key), group_value);
      }
    }
  }

  return result;
}

std::tuple<ada::url_pattern_result, bool, bool> parse_exec_result(
    ondemand::object& exec_result,
    const std::unordered_set<std::string>& exactly_empty_components) {
  auto result = ada::url_pattern_result{};
  bool has_inputs = false;
  bool skip_test = false;

  // Track which components are explicitly specified in expected_match
  std::unordered_set<std::string> specified_components;

  for (auto field : exec_result) {
    auto key = field.unescaped_key().value();

    if (key == "inputs") {
      has_inputs = true;
      // All values will be string or init object.
      ondemand::array inputs;
      EXPECT_FALSE(field.value().get_array().get(inputs));
      for (auto input_field : inputs) {
        if (input_field.type() == ondemand::json_type::string) {
          std::string_view input_field_str;
          EXPECT_FALSE(input_field.get_string().get(input_field_str));
          result.inputs.emplace_back(std::string(input_field_str));
        } else if (input_field.type() == ondemand::json_type::object) {
          ondemand::object input_field_object;
          EXPECT_FALSE(input_field.get_object().get(input_field_object));
          auto parse_value = parse_init(input_field_object);
          // If JSON parsing failed (broken surrogates), skip this input
          if (!parse_value.has_value()) {
            continue;
          }
          EXPECT_TRUE(
              std::holds_alternative<ada::url_pattern_init>(*parse_value));
          result.inputs.emplace_back(
              std::get<ada::url_pattern_init>(*parse_value));
        } else {
          ADD_FAILURE() << "Unexpected input field type";
        }
      }
    } else {
      specified_components.insert(std::string(key));
      ondemand::object component;
      EXPECT_FALSE(field.value().get_object().get(component));
      auto component_result = parse_component_result(component, skip_test);

      if (key == "protocol") {
        result.protocol = component_result;
      } else if (key == "username") {
        result.username = component_result;
      } else if (key == "password") {
        result.password = component_result;
      } else if (key == "hostname") {
        result.hostname = component_result;
      } else if (key == "port") {
        result.port = component_result;
      } else if (key == "pathname") {
        result.pathname = component_result;
      } else if (key == "search") {
        result.search = component_result;
      } else if (key == "hash") {
        result.hash = component_result;
      } else {
        ADD_FAILURE() << "Unexpected key in url_pattern_component_result";
      }
    }
  }

  // Auto-generate expected values for components not explicitly specified
  // Per WPT spec: if component not in expected_match:
  //   - input: ""
  //   - groups: {} if in exactly_empty_components
  //   - groups: {"0": ""} otherwise (wildcard pattern)
  auto auto_fill_component = [&](ada::url_pattern_component_result& comp,
                                 const std::string& name) {
    if (!specified_components.contains(name)) {
      comp.input = "";
      if (!exactly_empty_components.contains(name)) {
        // Wildcard pattern: groups should have {"0": ""}
        comp.groups["0"] = "";
      }
      // else: exactly empty, groups stay empty {}
    }
  };

  auto_fill_component(result.protocol, "protocol");
  auto_fill_component(result.username, "username");
  auto_fill_component(result.password, "password");
  auto_fill_component(result.hostname, "hostname");
  auto_fill_component(result.port, "port");
  auto_fill_component(result.pathname, "pathname");
  auto_fill_component(result.search, "search");
  auto_fill_component(result.hash, "hash");

  return {result, has_inputs, skip_test};
}

TEST(wpt_urlpattern_tests, urlpattern_test_data) {
  ondemand::parser parser;
  ASSERT_TRUE(std::filesystem::exists(URL_PATTERN_TEST_DATA));
  padded_string json = padded_string::load(URL_PATTERN_TEST_DATA);
  ondemand::document doc = parser.iterate(json);
  try {
    for (auto element : doc.get_array()) {
      if (element.type() == ondemand::json_type::string) {
        std::cout << "   comment: " << element.get_string() << std::endl;
        continue;
      }

      std::cout << "--------------------" << std::endl;

      ondemand::object main_object = element.get_object();
      // If we have a key with 'expected_obj' and the value is 'error', then
      // we expect the pattern to be invalid. There should be a key with
      // 'pattern' and the value should be an array.
      std::string_view expected_obj_str;
      ondemand::array patterns;
      ASSERT_FALSE(main_object["pattern"].get_array().get(patterns));
      auto [init_variant, base_url, options] = parse_pattern_field(patterns);
      // This is an invalid test case. We should not test it.
      if (std::holds_alternative<bool>(init_variant)) {
        // Skip invalid test cases.
        continue;
      }

      // Skip test cases that use v-flag specific features (-- and &&) since
      // std::regex doesn't support them correctly.
      bool skip_v_flag_test = false;
      if (std::holds_alternative<std::string>(init_variant)) {
        skip_v_flag_test =
            uses_unsupported_regex_syntax(std::get<std::string>(init_variant));
      } else if (std::holds_alternative<ada::url_pattern_init>(init_variant)) {
        auto& init = std::get<ada::url_pattern_init>(init_variant);
        skip_v_flag_test =
            (init.pathname && uses_unsupported_regex_syntax(*init.pathname)) ||
            (init.search && uses_unsupported_regex_syntax(*init.search)) ||
            (init.hash && uses_unsupported_regex_syntax(*init.hash)) ||
            (init.hostname && uses_unsupported_regex_syntax(*init.hostname)) ||
            (init.protocol && uses_unsupported_regex_syntax(*init.protocol));
      }
      if (skip_v_flag_test) {
        continue;
      }

      auto parse_result = parse_pattern(init_variant, base_url, options);

      if (!main_object["expected_obj"].get_string().get(expected_obj_str) &&
          expected_obj_str == "error") {
        if (parse_result) {
          main_object.reset();
          FAIL() << "Test should have failed but it didn't" << std::endl
                 << main_object.raw_json().value() << std::endl;
        }
        continue;
      }

      // Test for valid cases.
      if (!parse_result) {
        main_object.reset();
        if (base_url) {
          std::cerr << "base_url: " << base_url.value_or("") << std::endl;
        }
        FAIL() << "Test should have succeeded but failed" << std::endl
               << main_object.raw_json().value() << std::endl;
      }
      ada_log("parse_result:");
      ada_log("  protocol: '", parse_result->get_protocol(), "'");
      ada_log("  username: '", parse_result->get_username(), "'");
      ada_log("  password: '", parse_result->get_password(), "'");
      ada_log("  hostname: '", parse_result->get_hostname(), "'");
      ada_log("  port: '", parse_result->get_port(), "'");
      ada_log("  pathname: '", parse_result->get_pathname(), "'");
      ada_log("  search: '", parse_result->get_search(), "'");
      ada_log("  hash: '", parse_result->get_hash(), "'");

      // Parse exactly_empty_components into a set for use with
      // parse_exec_result
      std::unordered_set<std::string> exactly_empty_set;
      ondemand::array exactly_empty_components;
      if (!main_object["exactly_empty_components"].get_array().get(
              exactly_empty_components)) {
        for (auto component : exactly_empty_components) {
          std::string_view key;
          ASSERT_FALSE(component.get_string().get(key));
          exactly_empty_set.insert(std::string(key));
          if (key == "hash") {
            ASSERT_TRUE(parse_result->get_hash().empty());
          } else if (key == "hostname") {
            ASSERT_TRUE(parse_result->get_hostname().empty());
          } else if (key == "pathname") {
            ASSERT_TRUE(parse_result->get_pathname().empty());
          } else if (key == "search") {
            ASSERT_TRUE(parse_result->get_search().empty());
          } else if (key == "port") {
            ASSERT_TRUE(parse_result->get_port().empty());
          } else if (key == "protocol") {
            ASSERT_TRUE(parse_result->get_protocol().empty());
          } else if (key == "username") {
            ASSERT_TRUE(parse_result->get_username().empty());
          } else if (key == "password") {
            ASSERT_TRUE(parse_result->get_password().empty());
          } else {
            FAIL() << "Unknown key in exactly_empty_components: " << key
                   << std::endl;
          }
        }
      }

      ondemand::object expected_obj;
      if (!main_object["expected_obj"].get_object().get(expected_obj)) {
        for (auto obj_element : expected_obj) {
          auto key = obj_element.key().value();
          std::string_view value;
          ASSERT_FALSE(obj_element.value().get_string().get(value));
          if (key == "hash") {
            ASSERT_EQ(parse_result->get_hash(), value);
          } else if (key == "hostname") {
            ASSERT_EQ(parse_result->get_hostname(), value);
          } else if (key == "password") {
            ASSERT_EQ(parse_result->get_password(), value);
          } else if (key == "pathname") {
            ASSERT_EQ(parse_result->get_pathname(), value);
          } else if (key == "port") {
            ASSERT_EQ(parse_result->get_port(), value);
          } else if (key == "protocol") {
            ASSERT_EQ(parse_result->get_protocol(), value);
          } else if (key == "search") {
            ASSERT_EQ(parse_result->get_search(), value);
          } else if (key == "username") {
            ASSERT_EQ(parse_result->get_username(), value);
          } else {
            FAIL() << "Unknown key in expected object: " << key << std::endl;
          }
        }
      }

      ondemand::array inputs;
      if (!main_object["inputs"].get_array().get(inputs)) {
        // Expected match can be:
        // - "error"
        // - null
        // - {} // response here.
        auto [input_value, base_url] = parse_inputs_array(inputs);
        tl::expected<std::optional<ada::url_pattern_result>, ada::errors>
            exec_result;
        tl::expected<bool, ada::errors> test_result;
        std::string_view base_url_view;
        std::string_view* opt_base_url = nullptr;
        if (base_url) {
          base_url_view = std::string_view(base_url.value());
          opt_base_url = &base_url_view;
        }
        if (std::holds_alternative<std::string>(input_value)) {
          auto str = std::get<std::string>(input_value);
          ada_log("input_value is str=", str);
          exec_result = parse_result->exec(str, opt_base_url);
          test_result = parse_result->test(str, opt_base_url);
        } else {
          ada_log("input_value is url_pattern_init");
          auto obj = std::get<ada::url_pattern_init>(input_value);
          exec_result = parse_result->exec(obj, opt_base_url);
          test_result = parse_result->test(obj, opt_base_url);
        }

        ondemand::value expected_match = main_object["expected_match"].value();
        if (expected_match.type() == ondemand::json_type::string) {
          // If it is a string, it will always be "error"
          ASSERT_EQ(expected_match.get_string().value(), "error");
          ASSERT_EQ(exec_result.has_value(), false)
              << "Expected error but exec() has_value= "
              << exec_result->has_value();
          ASSERT_FALSE(test_result)
              << "Expected test() to throw, but it didn't";
        } else if (expected_match.type() == ondemand::json_type::null) {
          ASSERT_EQ(exec_result.has_value(), true)
              << "Expected non failure but it throws an error";
          ASSERT_EQ(exec_result->has_value(), false)
              << "Expected null value but exec() returned a value ";
          ASSERT_FALSE(test_result.value())
              << "Expected false for test() but received true";
        } else {
          ASSERT_EQ(exec_result.has_value(), true)
              << "Expect match to succeed but it throw an error";
          ASSERT_EQ(exec_result->has_value(), true)
              << "Expect match to succeed but it returned a null value";
          ASSERT_TRUE(test_result)
              << "Expected test() to not throw, but it did";
          ASSERT_TRUE(test_result.value())
              << "Expected true for test() but received false";
          auto exec_result_obj = expected_match.get_object().value();
          auto [expected_exec_result, has_inputs, skip_test] =
              parse_exec_result(exec_result_obj, exactly_empty_set);

          if (skip_test) {
            continue;
          }

          // Some match_result data in JSON does not have any inputs output
          if (has_inputs) {
            ASSERT_EQ(exec_result->value().inputs, expected_exec_result.inputs);
          }

          ASSERT_EQ(exec_result->value().protocol,
                    expected_exec_result.protocol);
          ASSERT_EQ(exec_result->value().username,
                    expected_exec_result.username);
          ASSERT_EQ(exec_result->value().password,
                    expected_exec_result.password);
          ASSERT_EQ(exec_result->value().hostname,
                    expected_exec_result.hostname);
          ASSERT_EQ(exec_result->value().port, expected_exec_result.port);
          ASSERT_EQ(exec_result->value().pathname,
                    expected_exec_result.pathname);
          ASSERT_EQ(exec_result->value().search, expected_exec_result.search);
          ASSERT_EQ(exec_result->value().hash, expected_exec_result.hash);
        }
      }
    }
  } catch (simdjson_error& error) {
    std::cerr << "JSON error: " << error.what() << " near "
              << doc.current_location() << " in " << URL_PATTERN_TEST_DATA
              << std::endl;
    FAIL();
  }
  SUCCEED();
}

#if defined(__cpp_exceptions) || defined(__EXCEPTIONS) || defined(_CPPUNWIND)
namespace {

struct test_regex_match_exception : std::runtime_error {
  test_regex_match_exception()
      : std::runtime_error("custom regex match exception") {}
};

struct test_regex_search_exception : std::runtime_error {
  test_regex_search_exception()
      : std::runtime_error("custom regex search exception") {}
};

struct throwing_regex_provider final {
  struct regex_type {};

  static std::optional<regex_type> create_instance(std::string_view, bool) {
    return regex_type{};
  }

  static std::optional<std::vector<std::optional<std::string>>> regex_search(
      std::string_view, const regex_type&) {
    throw test_regex_search_exception();
  }

  static bool regex_match(std::string_view, const regex_type&) {
    throw test_regex_match_exception();
  }
};

static_assert(ada::url_pattern_regex::regex_concept<throwing_regex_provider>);

}  // namespace

// Regression test for https://github.com/ada-url/ada/issues/1297
// fast_test() should propagate exceptions from user-supplied regex providers
// instead of terminating the process via noexcept.
TEST(wpt_urlpattern_tests,
     throwing_regex_provider_fast_test_propagates_exception) {
  // Test direct component fast_test invocation
  auto options = ada::url_pattern_compile_component_options::PATHNAME;
  auto component = ada::url_pattern_component<throwing_regex_provider>::compile(
      "/foo/(bar)", ada::url_pattern_helpers::canonicalize_pathname, options);
  ASSERT_TRUE(component.has_value());
  EXPECT_THROW((void)component->fast_test("/foo/bar"),
               test_regex_match_exception);

  // Test url_pattern::test() invocation (which uses fast_test)
  auto init = ada::url_pattern_init{};
  init.pathname = "/foo/(bar)";
  auto pattern = ada::parse_url_pattern<throwing_regex_provider>(init);
  ASSERT_TRUE(pattern.has_value());

  auto input = ada::url_pattern_init{};
  input.pathname = "/foo/bar";
  EXPECT_THROW((void)pattern->test(input), test_regex_match_exception);

  // Test url_pattern::exec() invocation (which uses fast_match / regex_search)
  EXPECT_THROW((void)pattern->exec(input), test_regex_search_exception);

  // Test url_pattern_list::match() invocation (which uses fast_test on regex
  // routes)
  std::vector<std::string_view> list_patterns{"/foo/([0-9]+)"};
  auto list =
      ada::parse_url_pattern_list<throwing_regex_provider>(list_patterns);
  ASSERT_TRUE(list.has_value());
  EXPECT_THROW((void)list->match("/foo/123"), test_regex_match_exception);
}
#endif

TEST(wpt_urlpattern_tests, special_scheme_pathname_converts_backslash) {
  // canonicalize_pathname (used when the protocol matches a special scheme)
  // runs the URL path parser on the spec's dummy URL, https://dummy.invalid/.
  // A literal backslash in the pathname value therefore becomes "/", and ".."
  // is resolved. In the pattern string a literal backslash is written escaped,
  // as two backslash characters.
  auto compile = [](std::string_view protocol, std::string_view pathname) {
    ada::url_pattern_init init{};
    init.protocol = protocol;
    init.hostname = "h";
    init.pathname = pathname;
    auto p = ada::parse_url_pattern<regex_provider>(init);
    EXPECT_TRUE(p) << pathname;
    return p ? std::string(p->get_pathname()) : std::string("(error)");
  };
  // Two source backslashes -> one literal backslash -> "/" for a special
  // scheme.
  EXPECT_EQ(compile("https", "/a\\\\b"), "/a/b");
  EXPECT_EQ(compile("ftp", "/a\\\\b"), "/a/b");
  // ".." followed by a literal backslash is a dot segment once "\\" is "/".
  EXPECT_EQ(compile("https", "/a/..\\\\b"), "/b");
  // Dot segments are normalized as a special path.
  EXPECT_EQ(compile("https", "/a/../b"), "/b");
  // The same patterns match the canonical URL.
  auto matches = [](std::string_view protocol, std::string_view pathname,
                    std::string_view url) {
    ada::url_pattern_init init{};
    init.protocol = protocol;
    init.hostname = "h";
    init.pathname = pathname;
    auto p = ada::parse_url_pattern<regex_provider>(init);
    ASSERT_TRUE(p);
    auto t = p->test(url);
    ASSERT_TRUE(t);
    EXPECT_TRUE(*t) << url;
  };
  matches("https", "/a\\\\b", "https://h/a/b");
  matches("ftp", "/a\\\\b", "ftp://h/a/b");
  matches("https", "/a/..\\\\b", "https://h/b");
}

TEST(wpt_urlpattern_tests, string_input_without_base_must_parse_alone) {
  // A string input is parsed with the base URL string only when one is
  // given. A relative string with no base is not a URL, so test() is false
  // and exec() is null, whatever the pattern.
  auto check_init = [](ada::url_pattern_init init, std::string_view input) {
    auto p = ada::parse_url_pattern<regex_provider>(std::move(init));
    ASSERT_TRUE(p);
    auto t = p->test(input);
    ASSERT_TRUE(t);
    EXPECT_FALSE(*t) << input;
    auto e = p->exec(input);
    ASSERT_TRUE(e);
    EXPECT_FALSE(e->has_value()) << input;
  };
  ada::url_pattern_init users{};
  users.pathname = "/users/:id";
  check_init(users, "/users/1");
  ada::url_pattern_init admin{};
  admin.pathname = "/admin/*";
  check_init(admin, "/admin/x");

  auto star = ada::parse_url_pattern<regex_provider>(std::string_view("*://*"));
  ASSERT_TRUE(star);
  auto star_test = star->test(std::string_view("not a url"));
  ASSERT_TRUE(star_test);
  EXPECT_FALSE(*star_test);
  auto star_exec = star->exec(std::string_view("not a url"));
  ASSERT_TRUE(star_exec);
  EXPECT_FALSE(star_exec->has_value());

  // With a base, the same relative input matches.
  auto p = ada::parse_url_pattern<regex_provider>(users);
  ASSERT_TRUE(p);
  std::string_view base = "https://example.com";
  auto with_base = p->test("/users/1", &base);
  ASSERT_TRUE(with_base);
  EXPECT_TRUE(*with_base);
  auto with_base_exec = p->exec("/users/1", &base);
  ASSERT_TRUE(with_base_exec);
  EXPECT_TRUE(with_base_exec->has_value());
}
