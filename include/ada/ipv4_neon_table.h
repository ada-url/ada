/**
 * @file ipv4_neon_table.h
 * @brief Compile-time lookup table for parse_ipv4_neon (checkers-inl.h).
 *
 * The NEON counterpart of ipv4_hybrid_table.h, with the same idea: an address
 * is 7-15 chars, so its first 8 chars (head) always hold "A.B." and its last 8
 * (tail) always hold "C.D" plus the dot before C. The low half of the table is
 * indexed by the head, the high half by the tail, and each index says where
 * the dots are: 9 shapes (1-3 digits per octet) among 32 indices. An entry is
 * 16 B: a tbl pattern moving each char to a fixed lane, and a per-lane offset
 * (sub) for the range check, 1 on leading digits to reject leading zeros and
 * the dot's value on dot lanes.
 *
 * The layout differs from the AVX2 one. After the tbl, each octet owns four
 * lanes, hundreds, tens, ones and its dot, with D in lanes 0-3, C in 4-7, B in
 * 8-11 and A in 12-15: the high half fills lanes 0-7 and the low half lanes
 * 8-15, so the pattern is the two halves' 8 bytes side by side. tbl zeroes
 * any lane whose index is 16 or more, where pshufb looks only at bit 7 and
 * the low 4 bits, so the pattern bytes cannot carry anything else: each
 * half's share of the address length sits in its own byte array instead, with
 * a sentinel at indices no shape reaches.
 */
#ifndef ADA_IPV4_NEON_TABLE_H
#define ADA_IPV4_NEON_TABLE_H

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>

namespace ada::checkers::detail::ipv4_neon {

inline constexpr size_t entries_per_half = 32;

// The bits that tell digits ('0'-'9' have bit 4 set) from dots (bit 4 clear):
// chars 1, 3, 4, 5 and 6 of the head, chars 1, 2, 3, 4 and 6 of the tail.
inline constexpr uint64_t head_digit_bits = 0x0010101010001000;
inline constexpr uint64_t tail_digit_bits = 0x0010001010101000;

// A share no real one reaches: length - share then never matches.
inline constexpr uint8_t no_share = 0x80;

// NEON has no pext. A multiply moves the five mask bits to bits 59-63, with no
// two partial products landing on the same bit (so no carries), and the shift
// leaves the 5-bit index.
template <uint64_t mask>
constexpr uint64_t pext_magic() noexcept {
  uint64_t result = 0;
  int target = 59;
  for (uint64_t remaining = mask; remaining != 0;
       remaining &= remaining - 1, ++target) {
    result |= uint64_t(1) << (target - std::countr_zero(remaining));
  }
  return result;
}

template <uint64_t mask>
constexpr size_t pext(uint64_t word) noexcept {
  return static_cast<size_t>(((word & mask) * pext_magic<mask>()) >> 59);
}

// The real pext, for building the table and checking the multiply.
constexpr size_t pext_reference(uint64_t word, uint64_t mask) noexcept {
  size_t index = 0;
  size_t bit = 0;
  for (uint64_t remaining = mask; remaining != 0;
       remaining &= remaining - 1, ++bit) {
    if ((word & remaining & (~remaining + 1)) != 0) {
      index |= size_t(1) << bit;
    }
  }
  return index;
}

// Every placement of the five bits, with the other bits clear or set, must
// give pext's index.
template <uint64_t mask>
constexpr bool pext_is_exact() noexcept {
  static_assert(std::popcount(mask) == 5);
  for (size_t index = 0; index < entries_per_half; ++index) {
    uint64_t word = 0;
    size_t bit = 0;
    for (uint64_t remaining = mask; remaining != 0;
         remaining &= remaining - 1, ++bit) {
      if (((index >> bit) & 1) != 0) {
        word |= remaining & (~remaining + 1);
      }
    }
    if (pext<mask>(word) != index || pext<mask>(word | ~mask) != index) {
      return false;
    }
  }
  return true;
}

static_assert(pext_is_exact<head_digit_bits>() &&
                  pext_is_exact<tail_digit_bits>(),
              "the multiply must match pext");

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

// An octet takes lanes 4 * group to 4 * group + 3 of its half: hundreds,
// tens, ones (right-aligned, so a short octet leaves the first lanes zero),
// then its dot. start is where its first digit sits in the 16 head and tail
// bytes.
constexpr void place_octet(entry& e, size_t group, size_t start, size_t digits,
                           bool dot) noexcept {
  const size_t first = 4 * group + 3 - digits;
  for (size_t i = 0; i < digits; ++i) {
    e.pattern[first + i] = static_cast<uint8_t>(start + i);
  }
  if (digits > 1) {
    e.sub[first] = 1;
  }
  if (dot) {
    e.pattern[4 * group + 3] = static_cast<uint8_t>(start + digits);
    e.sub[4 * group + 3] = static_cast<uint8_t>('.' - '0');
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
          set(t, low, pext_reference(load_word(address), head_digit_bits),
              low_entry(a, b), a + 1 + b + 1);
          set(t, high,
              pext_reference(load_word(address + len - 8), tail_digit_bits),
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
