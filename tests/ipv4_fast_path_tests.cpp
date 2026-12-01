// Tests for ada::checkers::try_parse_ipv4_fast, which has three kernels:
// AVX-512 (VBMI2), AVX2 + BMI2 ("hybrid", with an optional pext emulation
// used on Zen 1/2), and scalar. Every kernel must agree with the reference
// parser below, so these tests run unchanged on every target; CI builds them
// with -march=x86-64-v3 so that the hybrid kernel is exercised.
#include "ada.h"
#include "gtest/gtest.h"

#include <array>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <memory>
#include <random>
#include <string>
#include <string_view>
#include <vector>

namespace {

using ada::checkers::ipv4_fast_fail;
using ada::checkers::try_parse_ipv4_fast;

const char* kernel_name() {
#if defined(ADA_AVX512_IPV4)
  return "avx512";
#elif defined(ADA_HYBRID_IPV4) && defined(ADA_IPV4_HYBRID_EMULATE_PEXT)
  return "hybrid (emulated pext)";
#elif defined(ADA_HYBRID_IPV4) && (defined(__znver1__) || defined(__znver2__))
  return "hybrid (emulated pext, Zen 1/2)";
#elif defined(ADA_HYBRID_IPV4)
  return "hybrid (pext)";
#else
  return "scalar";
#endif
}

// Strict dotted-decimal: four octets of 1-3 digits, no leading zeros, each at
// most 255, optionally followed by a single trailing dot. Returns the packed
// address, or ipv4_fast_fail for anything else.
uint64_t reference_parse(std::string_view s) {
  if (!s.empty() && s.back() == '.') {
    s.remove_suffix(1);
  }
  uint64_t out = 0;
  size_t i = 0;
  for (int octet = 0; octet < 4; octet++) {
    if (octet > 0) {
      if (i >= s.size() || s[i] != '.') {
        return ipv4_fast_fail;
      }
      i++;
    }
    const size_t start = i;
    uint32_t value = 0;
    while (i < s.size() && i - start < 3 && s[i] >= '0' && s[i] <= '9') {
      value = value * 10 + uint32_t(s[i] - '0');
      i++;
    }
    const size_t digits = i - start;
    if (digits == 0 || (digits > 1 && s[start] == '0') || value > 255) {
      return ipv4_fast_fail;
    }
    out = (out << 8) | value;
  }
  if (i != s.size()) {
    return ipv4_fast_fail;
  }
  return out;
}

std::string escape(std::string_view s) {
  std::string out;
  for (char c : s) {
    const auto u = static_cast<unsigned char>(c);
    if (u >= 0x20 && u < 0x7f && c != '\\') {
      out += c;
    } else {
      static const char hex[] = "0123456789abcdef";
      out += "\\x";
      out += hex[u >> 4];
      out += hex[u & 0xf];
    }
  }
  return out;
}

// Compares the fast path with the reference parser. The input is copied into
// a heap buffer of exactly its length so that sanitizers flag any over-read.
// Only the first few mismatches are reported, to keep logs readable.
class differential {
 public:
  void check(std::string_view input) {
    std::unique_ptr<char[]> buffer(
        new char[input.size() == 0 ? 1 : input.size()]);
    if (!input.empty()) {
      std::memcpy(buffer.get(), input.data(), input.size());
    }
    const uint64_t got =
        try_parse_ipv4_fast(std::string_view(buffer.get(), input.size()));
    const uint64_t expected = reference_parse(input);
    count_++;
    if (got != expected) {
      mismatches_++;
      if (mismatches_ <= 10) {
        ADD_FAILURE() << "kernel " << kernel_name() << " input \""
                      << escape(input) << "\": got 0x" << std::hex << got
                      << ", expected 0x" << expected << std::dec;
      }
    }
  }
  size_t count() const { return count_; }
  size_t mismatches() const { return mismatches_; }

 private:
  size_t count_ = 0;
  size_t mismatches_ = 0;
};

std::string dotted(const std::array<std::string, 4>& octets) {
  return octets[0] + "." + octets[1] + "." + octets[2] + "." + octets[3];
}

std::string dotted(const std::array<uint32_t, 4>& octets) {
  return dotted(std::array<std::string, 4>{
      std::to_string(octets[0]), std::to_string(octets[1]),
      std::to_string(octets[2]), std::to_string(octets[3])});
}

uint64_t packed(const std::array<uint32_t, 4>& o) {
  return (uint64_t(o[0]) << 24) | (uint64_t(o[1]) << 16) |
         (uint64_t(o[2]) << 8) | uint64_t(o[3]);
}

// Values with the given number of decimal digits: the smallest, the largest,
// and a few in between.
std::vector<uint32_t> values_with_digits(size_t digits) {
  switch (digits) {
    case 1:
      return {0, 1, 5, 9};
    case 2:
      return {10, 19, 42, 90, 99};
    default:
      return {100, 109, 199, 200, 249, 250, 255};
  }
}

// One address per shape (1-3 digits per octet, 81 shapes), with distinct
// digits so that a misplaced lane changes the value.
std::vector<std::string> shape_samples() {
  std::vector<std::string> out;
  for (size_t a = 1; a <= 3; a++) {
    for (size_t b = 1; b <= 3; b++) {
      for (size_t c = 1; c <= 3; c++) {
        for (size_t d = 1; d <= 3; d++) {
          const uint32_t pick[4][3] = {
              {7, 98, 234}, {3, 54, 187}, {6, 21, 249}, {8, 76, 153}};
          out.push_back(dotted(std::array<uint32_t, 4>{
              pick[0][a - 1], pick[1][b - 1], pick[2][c - 1], pick[3][d - 1]}));
        }
      }
    }
  }
  return out;
}

}  // namespace

TEST(ipv4_fast_path, kernel) {
  std::cout << "try_parse_ipv4_fast kernel: " << kernel_name() << std::endl;
  SUCCEED();
}

TEST(ipv4_fast_path, reference_parser_sanity) {
  ASSERT_EQ(reference_parse("1.2.3.4"), 0x01020304ull);
  ASSERT_EQ(reference_parse("1.2.3.4."), 0x01020304ull);
  ASSERT_EQ(reference_parse("1.2.3.4.."), ipv4_fast_fail);
  ASSERT_EQ(reference_parse("01.2.3.4"), ipv4_fast_fail);
  ASSERT_EQ(reference_parse("256.2.3.4"), ipv4_fast_fail);
  ASSERT_EQ(reference_parse("1000.2.3.4"), ipv4_fast_fail);
  ASSERT_EQ(reference_parse("1.2.3"), ipv4_fast_fail);
  ASSERT_EQ(reference_parse("1.2.3.4.5"), ipv4_fast_fail);
}

// Every shape, every octet taking each of several values with the right digit
// count, with and without a trailing dot, with the exact value checked.
TEST(ipv4_fast_path, all_shapes_with_values) {
  size_t checked = 0;
  for (size_t a = 1; a <= 3; a++) {
    for (size_t b = 1; b <= 3; b++) {
      for (size_t c = 1; c <= 3; c++) {
        for (size_t d = 1; d <= 3; d++) {
          for (uint32_t va : values_with_digits(a)) {
            for (uint32_t vb : values_with_digits(b)) {
              for (uint32_t vc : values_with_digits(c)) {
                for (uint32_t vd : values_with_digits(d)) {
                  const std::array<uint32_t, 4> o{va, vb, vc, vd};
                  const std::string s = dotted(o);
                  ASSERT_EQ(try_parse_ipv4_fast(s), packed(o))
                      << kernel_name() << " " << s;
                  ASSERT_EQ(try_parse_ipv4_fast(s + "."), packed(o))
                      << kernel_name() << " " << s << ".";
                  ASSERT_EQ(try_parse_ipv4_fast(s + ".."), ipv4_fast_fail)
                      << kernel_name() << " " << s << "..";
                  checked++;
                }
              }
            }
          }
        }
      }
    }
  }
  ASSERT_GT(checked, 10000u);
}

// Every octet value 0-255 in every position.
TEST(ipv4_fast_path, every_octet_value_in_every_position) {
  const uint32_t others[] = {0, 7, 42, 255};
  for (size_t pos = 0; pos < 4; pos++) {
    for (uint32_t other : others) {
      for (uint32_t v = 0; v < 256; v++) {
        std::array<uint32_t, 4> o{other, other, other, other};
        o[pos] = v;
        const std::string s = dotted(o);
        ASSERT_EQ(try_parse_ipv4_fast(s), packed(o))
            << kernel_name() << " " << s;
        ASSERT_EQ(try_parse_ipv4_fast(s + "."), packed(o))
            << kernel_name() << " " << s << ".";
      }
    }
  }
}

// Leading zeros, values above 255 and over-long octets in every position.
TEST(ipv4_fast_path, leading_zeros_and_overflow_in_every_position) {
  const char* bad[] = {"00",  "01",  "09",  "000", "001",  "010",  "099",
                       "256", "260", "300", "999", "1000", "0255", "2555"};
  const char* fillers[] = {"1", "12", "123"};
  for (size_t pos = 0; pos < 4; pos++) {
    for (const char* filler : fillers) {
      for (const char* b : bad) {
        std::array<std::string, 4> o{filler, filler, filler, filler};
        o[pos] = b;
        const std::string s = dotted(o);
        ASSERT_EQ(try_parse_ipv4_fast(s), ipv4_fast_fail)
            << kernel_name() << " " << s;
        ASSERT_EQ(try_parse_ipv4_fast(s + "."), ipv4_fast_fail)
            << kernel_name() << " " << s << ".";
      }
    }
  }
}

// Every byte value at every position of every shape, with and without a
// trailing dot: catches digit lanes accepting ':' through '?', dot lanes
// accepting digits, unchecked bytes, and non-ASCII input.
TEST(ipv4_fast_path, every_byte_at_every_position) {
  differential diff;
  for (const std::string& sample : shape_samples()) {
    for (const std::string& base : {sample, sample + "."}) {
      for (size_t pos = 0; pos < base.size(); pos++) {
        for (int byte = 0; byte < 256; byte++) {
          std::string s = base;
          s[pos] = static_cast<char>(byte);
          diff.check(s);
        }
      }
    }
  }
  ASSERT_EQ(diff.mismatches(), 0u);
}

// Lengths around the 7..16 window the fast path accepts.
TEST(ipv4_fast_path, boundary_lengths) {
  differential diff;
  const char* inputs[] = {
      "",
      "1",
      "1.1.1",
      "1.1.1.",
      "11.1.1",
      "1.1.11",
      "1.1.1.1",
      "1.1.1.1.",
      "1.1.1.1..",
      "1.1.1.11",
      "0.0.0.0",
      "0.0.0.0.",
      "1.1.1.1.1",
      "255.255.255.255",
      "255.255.255.255.",
      "255.255.255.2555",
      "255.255.255.255..",
      "255.255.255.2555.",
      "255.255.255.255.1",
      "2555.255.255.255",
      "255.255.255.255.255",
      "123.123.123.123",
      "123.123.123.123.",
      "123.123.123.1234",
      "1234.123.123.123",
  };
  for (const char* input : inputs) {
    diff.check(input);
  }
  // Every length 0-20 of all-digit, all-dot and alternating strings.
  for (size_t len = 0; len <= 20; len++) {
    diff.check(std::string(len, '1'));
    diff.check(std::string(len, '.'));
    std::string alternating;
    for (size_t i = 0; i < len; i++) {
      alternating += (i % 2 == 0) ? '1' : '.';
    }
    diff.check(alternating);
  }
  ASSERT_EQ(diff.mismatches(), 0u);
}

// All strings of length 6 to 8 over a small alphabet that includes the
// characters next to the digit range and the dot.
TEST(ipv4_fast_path, exhaustive_short_strings) {
  differential diff;
  const char alphabet[] = {'0', '1', '2', '5', '.', '/'};
  constexpr size_t k = sizeof(alphabet);
  for (size_t len = 6; len <= 8; len++) {
    size_t total = 1;
    for (size_t i = 0; i < len; i++) {
      total *= k;
    }
    std::string s(len, '0');
    for (size_t n = 0; n < total; n++) {
      size_t x = n;
      for (size_t i = 0; i < len; i++) {
        s[i] = alphabet[x % k];
        x /= k;
      }
      diff.check(s);
    }
  }
  ASSERT_EQ(diff.mismatches(), 0u);
}

// Random near-addresses: octets that may be valid, have leading zeros, be too
// large or too long, separators that may be wrong, occasional random bytes and
// trailing dots.
TEST(ipv4_fast_path, random_differential) {
  differential diff;
  std::mt19937_64 rng(1366);
  auto octet = [&rng]() -> std::string {
    switch (rng() % 8) {
      case 0:
        return std::to_string(rng() % 1000);
      case 1:
        return "0" + std::to_string(rng() % 100);
      case 2:
        return std::to_string(rng() % 10000);
      case 3:
        return "";
      default:
        return std::to_string(rng() % 256);
    }
  };
  for (size_t iter = 0; iter < 1000000; iter++) {
    const size_t parts = 3 + rng() % 3;
    std::string s;
    for (size_t p = 0; p < parts; p++) {
      if (p > 0) {
        s += (rng() % 64 == 0) ? static_cast<char>(rng() % 256) : '.';
      }
      s += octet();
    }
    if (rng() % 4 == 0) {
      s += '.';
    }
    if (!s.empty() && rng() % 8 == 0) {
      s[rng() % s.size()] = static_cast<char>(rng() % 256);
    }
    diff.check(s);
  }
  ASSERT_EQ(diff.mismatches(), 0u);
}

// Through the public API: invalid hosts the fast path must not accept, and
// valid ones it must canonicalize.
template <class T>
struct ipv4_fast_path_urls : testing::Test {};
using url_types = testing::Types<ada::url, ada::url_aggregator>;
TYPED_TEST_SUITE(ipv4_fast_path_urls, url_types);

TYPED_TEST(ipv4_fast_path_urls, hosts) {
  // ';' and '=' sit next to the digits in ASCII and, unlike ':' and '?', do
  // not end the host. The last label stays numeric so that the host is parsed
  // as IPv4 rather than as a domain.
  const char* invalid[] = {"http://1.2.=.4/",   "http://1.2.3;.4/",
                           "http://1.;2.3.4/",  "http://;.2.3.4/",
                           "http://256.1.1.1/", "http://1.1.1.256/"};
  for (const char* input : invalid) {
    ASSERT_FALSE(ada::parse<TypeParam>(input)) << input;
  }
  std::mt19937_64 rng(42);
  for (size_t iter = 0; iter < 10000; iter++) {
    const std::array<uint32_t, 4> o{
        uint32_t(rng() % 256), uint32_t(rng() % 256), uint32_t(rng() % 256),
        uint32_t(rng() % 256)};
    const std::string host = dotted(o);
    for (const std::string& input :
         {"http://" + host + "/", "http://" + host + "./"}) {
      auto url = ada::parse<TypeParam>(input);
      ASSERT_TRUE(url) << input;
      ASSERT_EQ(url->get_hostname(), host) << input;
    }
  }
}
