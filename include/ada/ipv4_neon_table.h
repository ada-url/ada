/**
 * @file ipv4_neon_table.h
 * @brief Compile-time lookup table for parse_ipv4_neon (checkers-inl.h).
 *
 * The NEON counterpart of ipv4_hybrid_table.h, with the same idea: an address
 * is 7-15 chars, so its first 8 chars (head) always hold "A.B." and its last 8
 * (tail) always hold "C.D" plus the dot before C. The low half of the table is
 * indexed by the head, the high half by the tail. dot_index keeps bit 4 of
 * chars 1-6 (set on digits, clear on dots) and hashes it with one multiply,
 * with the mask and multiplier of ipv4_hybrid_table.h: the 9 shapes of a half
 * (1-3 digits per octet) land on distinct indices among 16. An entry is 16 B:
 * a tbl pattern moving each char to a fixed lane, and a per-lane offset (sub)
 * for the range check, 1 on leading digits to reject leading zeros and the
 * dot's value on dot lanes.
 *
 * The layout is the AVX2 one: once the parser interleaves the halves two bytes
 * at a time (high first), the ones of D, C, B, A fill lanes 0-3, the tens
 * lanes 4-7, the hundreds lanes 8-11 and the dots of C, A and B lanes 12, 14
 * and 15. tbl zeroes any lane whose index is 16 or more, where pshufb looks
 * only at bit 7 and the low 4 bits, so the pattern bytes cannot carry anything
 * else: each half's share of the address length sits in its own byte array
 * instead, with a sentinel at indices no shape reaches.
 */
#ifndef ADA_IPV4_NEON_TABLE_H
#define ADA_IPV4_NEON_TABLE_H

#include <array>
#include <cstddef>
#include <cstdint>

namespace ada::checkers::detail::ipv4_neon {

inline constexpr size_t entries_per_half = 16;

// Bit 4 of chars 1-6, and a multiplier found by search (the same as
// ipv4_hybrid_table.h): every head shape lands on its own index, and every
// tail shape. compute_table checks this at compile time. Any other input may
// land anywhere: indices no shape reaches hold no_share, so they fail the
// length check.
inline constexpr uint64_t digit_bits = 0x0010101010101000;
inline constexpr uint64_t index_multiplier = 0x93c2cb0209182c35;

constexpr size_t dot_index(uint64_t word) noexcept {
  return static_cast<size_t>(((word & digit_bits) * index_multiplier) >> 60);
}

// A share no real one reaches: length - share then never matches.
inline constexpr uint8_t no_share = 0x80;

using slot = std::array<uint8_t, 8>;

constexpr slot splat(uint8_t value) noexcept {
  slot result{};
  for (uint8_t& byte : result) {
    byte = value;
  }
  return result;
}

struct entry {
  slot pattern = splat(0xFF);  // 0xFF: tbl zeroes the lane
  slot sub{};
};

// Not constexpr: reaching it while the table is built stops compilation.
inline void table_check_failed() noexcept {}

constexpr void table_check(bool ok) noexcept {
  if (!ok) {
    table_check_failed();
  }
}

// Within a half's 8 bytes, an octet's ones, tens and hundreds go to bytes
// pair, 2 + pair and 4 + pair, and its dot to byte 7 - pair. The half's first
// octet takes pair 1 and its second pair 0, so the octets come out last to
// first: the packed address, with no byte swap. start is where its first
// digit sits in the 16 head and tail bytes.
constexpr void place_octet(entry& e, size_t pair, size_t start, size_t digits,
                           bool dot) noexcept {
  const size_t lanes[3] = {4 + pair, 2 + pair, pair};
  const size_t* digit_lanes = lanes + (3 - digits);
  for (size_t i = 0; i < digits; ++i) {
    e.pattern[digit_lanes[i]] = static_cast<uint8_t>(start + i);
  }
  if (digits > 1) {
    e.sub[digit_lanes[0]] = 1;
  }
  if (dot) {
    const size_t dot_lane = 7 - pair;
    e.pattern[dot_lane] = static_cast<uint8_t>(start + digits);
    e.sub[dot_lane] = static_cast<uint8_t>('.' - '0');
  }
}

// A and its dot, then B and the dot after it.
constexpr entry low_entry(size_t a_digits, size_t b_digits) noexcept {
  entry e;
  place_octet(e, 1, 0, a_digits, true);
  place_octet(e, 0, a_digits + 1, b_digits, true);
  return e;
}

// C and its dot, then D. The tail ends at byte 16 of head and tail.
constexpr entry high_entry(size_t c_digits, size_t d_digits) noexcept {
  entry e;
  place_octet(e, 1, 16 - d_digits - 1 - c_digits, c_digits, true);
  place_octet(e, 0, 16 - d_digits, d_digits, false);
  return e;
}

struct table {
  // Index: low = 0 (head), high = 1 (tail).
  alignas(64) std::array<std::array<entry, entries_per_half>, 2> entries{};
  std::array<std::array<uint8_t, entries_per_half>, 2> shares{};
};

enum half : size_t { low = 0, high = 1 };

constexpr void set(table& t, half h, size_t index, const entry& e,
                   size_t share) noexcept {
  if (t.shares[h][index] != no_share) {
    // Two shapes landing on one index must want the same entry.
    table_check(t.shares[h][index] == share &&
                t.entries[h][index].pattern == e.pattern &&
                t.entries[h][index].sub == e.sub);
  }
  t.entries[h][index] = e;
  t.shares[h][index] = static_cast<uint8_t>(share);
}

// Little-endian, like the parser's 8-byte memcpy.
constexpr uint64_t load_word(const char* chars) noexcept {
  uint64_t result = 0;
  for (size_t i = 0; i < 8; ++i) {
    result |= uint64_t(static_cast<uint8_t>(chars[i])) << (8 * i);
  }
  return result;
}

// One sample address per shape (1-3 digits per octet, 81 shapes), hashed by
// head and tail like the parser does. The hash only tells digits from dots,
// so any digit works.
constexpr table compute_table() noexcept {
  table t;
  for (auto& shares : t.shares) {
    for (uint8_t& share : shares) {
      share = no_share;
    }
  }
  for (size_t a = 1; a <= 3; ++a) {
    for (size_t b = 1; b <= 3; ++b) {
      for (size_t c = 1; c <= 3; ++c) {
        for (size_t d = 1; d <= 3; ++d) {
          char address[15] = {};
          size_t len = 0;
          const size_t digits[4] = {a, b, c, d};
          for (size_t octet = 0; octet < 4; ++octet) {
            for (size_t i = 0; i < digits[octet]; ++i) {
              address[len++] = '1';
            }
            if (octet < 3) {
              address[len++] = '.';
            }
          }
          // parse_ipv4_seven_chars_neon never reads the table.
          if (len == 7) {
            continue;
          }
          set(t, low, dot_index(load_word(address)), low_entry(a, b),
              a + 1 + b + 1);
          set(t, high, dot_index(load_word(address + len - 8)),
              high_entry(c, d), c + 1 + d);
        }
      }
    }
  }

  // Any pair of reads must fail the length check unless both are real
  // entries, or leftover bytes could accept an invalid address.
  for (size_t index_low = 0; index_low < entries_per_half; ++index_low) {
    for (size_t index_high = 0; index_high < entries_per_half; ++index_high) {
      const size_t sum =
          size_t(t.shares[low][index_low]) + size_t(t.shares[high][index_high]);
      if (sum >= 8 && sum <= 15) {
        table_check(t.shares[low][index_low] != no_share &&
                    t.shares[high][index_high] != no_share);
      }
    }
  }
  return t;
}

inline constexpr table neon_table = compute_table();

}  // namespace ada::checkers::detail::ipv4_neon

#endif  // ADA_IPV4_NEON_TABLE_H
