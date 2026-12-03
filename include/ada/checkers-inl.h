/**
 * @file checkers-inl.h
 * @brief Definitions for URL specific checkers used within Ada.
 */
#ifndef ADA_CHECKERS_INL_H
#define ADA_CHECKERS_INL_H

#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string_view>
#include "ada/checkers.h"
#include "ada/common_defs.h"

#if defined(ADA_AVX512) && defined(__AVX512VBMI2__)
#define ADA_AVX512_IPV4 1
#elif defined(__x86_64__) && defined(__SSE4_1__)
#define ADA_HYBRID_IPV4 1
#elif defined(ADA_NEON) && !defined(__AARCH64EB__)
#define ADA_NEON_IPV4 1
#endif

#if defined(ADA_AVX512_IPV4) || defined(ADA_HYBRID_IPV4)
#include <immintrin.h>
#endif
#if defined(ADA_HYBRID_IPV4)
#include "ada/ipv4_hybrid_table.h"
#endif
#if defined(ADA_NEON_IPV4)
#include <arm_neon.h>
#include "ada/ipv4_neon_table.h"
#endif

namespace ada::checkers {

constexpr bool is_digit(char x) noexcept { return (x >= '0') & (x <= '9'); }

constexpr bool is_ipv4_number_char(char x) noexcept {
  const unsigned char c = static_cast<unsigned char>(x);
  return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
         (c >= 'A' && c <= 'F') || c == 'x' || c == 'X';
}

constexpr bool last_label_may_be_a_number(std::string_view view) noexcept {
  if (view.empty()) {
    return false;
  }
  const char* start = view.data();
  const char* end = start + view.size();
  if (end[-1] == '.') {
    --end;
    if (end == start) {
      return false;
    }
  }
  if (!is_ipv4_number_char(end[-1])) {
    return false;
  }
  const char* label = end;
  while (label != start && is_ipv4_number_char(label[-1])) {
    --label;
  }
  if (label != start && label[-1] != '.') {
    return false;
  }
  return label != end && is_digit(*label);
}

constexpr char to_lower(char x) noexcept { return (x | 0x20); }

constexpr bool is_alpha(char x) noexcept {
  return (to_lower(x) >= 'a') && (to_lower(x) <= 'z');
}

constexpr bool is_windows_drive_letter(std::string_view input) noexcept {
  return input.size() >= 2 &&
         (is_alpha(input[0]) && ((input[1] == ':') || (input[1] == '|'))) &&
         ((input.size() == 2) || (input[2] == '/' || input[2] == '\\' ||
                                  input[2] == '?' || input[2] == '#'));
}

constexpr bool is_normalized_windows_drive_letter(
    std::string_view input) noexcept {
  return input.size() == 2 && (is_alpha(input[0]) && (input[1] == ':'));
}

namespace detail {

// Unrolled pure-decimal IPv4. The common portable path for 7-16 byte hosts.
ada_really_inline uint64_t
parse_ipv4_decimal_scalar(const char* p, const char* pend) noexcept {
  uint32_t ipv4 = 0;
  for (int i = 0; i < 4; ++i) {
    if (p == pend) [[unlikely]] {
      return ipv4_fast_fail;
    }
    uint32_t val;
    char c = *p;
    if (c >= '0' && c <= '9') [[likely]] {
      val = static_cast<uint32_t>(c - '0');
      ++p;
    } else {
      return ipv4_fast_fail;
    }
    if (p < pend) {
      c = *p;
      if (c >= '0' && c <= '9') {
        if (val == 0) [[unlikely]] {
          return ipv4_fast_fail;
        }
        val = val * 10u + static_cast<uint32_t>(c - '0');
        ++p;
        if (p < pend) {
          c = *p;
          if (c >= '0' && c <= '9') {
            val = val * 10u + static_cast<uint32_t>(c - '0');
            ++p;
            if (val > 255u) [[unlikely]] {
              return ipv4_fast_fail;
            }
          }
        }
      }
    }
    ipv4 = (ipv4 << 8) | val;
    if (i < 3) {
      if (p == pend || *p != '.') [[unlikely]] {
        return ipv4_fast_fail;
      }
      ++p;
    }
  }
  if (p != pend) {
    if (p == pend - 1 && *p == '.') {
      return ipv4;
    }
    return ipv4_fast_fail;
  }
  return ipv4;
}

#if defined(ADA_AVX512_IPV4)
// Table-free AVX-512 IPv4 parse (simdip, avx512ip_notab11.h). Needs VBMI2 for
// vpcompressb. Masked load of exactly `len` bytes (no over-read); the digit
// placement is computed from the compressed delimiter positions, not looked
// up, so the kernel has no table to miss in cache.
//
// Layout: one octet per dword, dword 0 = D ... dword 3 = A; lanes per dword
// H T O S (hundreds, tens, ones, start), weights 100 10 1 0.
//   The load fills lanes >= len with '.', and one compare masked to lanes
//   0..len gives M = the dots plus a terminator at len.
//   c = compress(M, 1..16) = [d1+1, d2+1, d3+1, len+1, 0, ...] when there are
//   exactly three dots: where each octet would start.
//   av = per dword (e-4, e-3, e-2, S): the sources of H, T, O, and the start.
//   bv = per dword (S, S, S, e-4).
//   kv = av >= bv (signed): H, T, O inside the octet; S lane: at most three
//   digits. Where kv is clear, a lane takes 0 (H, T: optional) or 0xFF (O, S:
//   an empty or a four-digit octet), which fails the <= 9 test.
//   A fourth dot moves A's start past its end; fewer than three dots leave an
//   end at 0: either way an octet fails.
//   Leading zero: the H or T lane at the start of a multi-digit octet must be
//   >= 1. Overflow: (sums << 4) is or-ed into bytes 1..3 of each dword, so an
//   octet > 255 puts a byte >= 0x10 there and fails the same test.
// Not constexpr: GCC then keeps the constants as memory operands instead of
// rebuilding them with immediate moves and broadcasts on every call.
alignas(16) inline uint8_t ipv4_avx512_k[12][16] = {
    {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},  // source
    {3, 3, 3, 2, 2, 2, 2, 1, 1, 1, 1, 0, 0, 0, 0, 4},         // av pattern
    {0xFC, 0xFD, 0xFE, 0, 0xFC, 0xFD, 0xFE, 0, 0xFC, 0xFD, 0xFE, 0, 0xFC, 0xFD,
     0xFE, 0},                                                // av offsets
    {3, 3, 3, 0, 7, 7, 7, 4, 11, 11, 11, 8, 15, 15, 15, 12},  // bv from av
    {0, 0, 0xFF, 0xFF, 0, 0, 0xFF, 0xFF, 0, 0, 0xFF, 0xFF, 0, 0, 0xFF,
     0xFF},  // fill
    {'.', '.', '.', '.', '.', '.', '.', '.', '.', '.', '.', '.', '.', '.', '.',
     '.'},  // dots
    {0xD0, 0xD0, 0xD0, 0xD0, 0xD0, 0xD0, 0xD0, 0xD0, 0xD0, 0xD0, 0xD0, 0xD0,
     0xD0, 0xD0, 0xD0, 0xD0},                                      // -'0'
    {100, 10, 1, 0, 100, 10, 1, 0, 100, 10, 1, 0, 100, 10, 1, 0},  // weights
    {1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0, 1, 1, 0, 0},  // lead-digit bound
    {9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9},  // upper bound
    {0, 0xF0, 0xFF, 0xFF, 0, 0xF0, 0xFF, 0xFF, 0, 0xF0, 0xFF, 0xFF, 0, 0xF0,
     0xFF, 0xFF},  // bytes of sums << 4 that must be zero
    {12, 8, 4, 0, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
     0x80, 0x80}};  // pack A B C D

// Strict dotted quad, 7 <= len <= 15: returns false or stores the address
// (network order) in `out`.
ada_really_inline bool ipv4_avx512_strict(const char* data, size_t len,
                                          uint32_t& out) noexcept {
  const auto K = [](int i) {
    return _mm_load_si128(reinterpret_cast<const __m128i*>(ipv4_avx512_k[i]));
  };
#if defined(__BMI2__)
  const uint32_t kmi = _bzhi_u32(0xFFFFu, static_cast<uint32_t>(len));
#else
  const uint32_t kmi = (1u << static_cast<uint32_t>(len)) - 1u;
#endif
  const __m128i dots = K(5);
  const __m128i raw = _mm_mask_loadu_epi8(dots, static_cast<__mmask16>(kmi),
                                          reinterpret_cast<const void*>(data));
  const __mmask16 m =
      _mm_mask_cmpeq_epi8_mask(static_cast<__mmask16>(2 * kmi + 1), raw, dots);
  const __m128i c = _mm_maskz_compress_epi8(m, K(0));
  const __m128i av = _mm_add_epi8(_mm_shuffle_epi8(c, K(1)), K(2));
  const __m128i bv = _mm_shuffle_epi8(av, K(3));
  const __mmask16 kv = _mm_cmpge_epi8_mask(av, bv);
  const __m128i lanes =
      _mm_mask_shuffle_epi8(K(4), kv, _mm_add_epi8(raw, K(6)), av);
#if defined(__AVX512VNNI__)
  const __m128i sums = _mm_dpbusd_epi32(_mm_setzero_si128(), lanes, K(7));
#else
  // At most 255 * 110 + 255 per dword: no saturation in the 16-bit pairs.
  const __m128i sums =
      _mm_madd_epi16(_mm_maddubs_epi16(lanes, K(7)), _mm_set1_epi16(1));
#endif
  const __m128i lb = _mm_and_si128(_mm_cmpeq_epi8(av, bv), K(8));
  const __m128i chk =
      _mm_ternarylogic_epi32(lanes, _mm_slli_epi16(sums, 4), K(10), 0xF8);
  const __mmask16 above = _mm_cmpge_epu8_mask(lanes, lb);
  const __mmask16 good = _mm_mask_cmple_epu8_mask(above, chk, K(9));
  if (static_cast<uint32_t>(good) != 0xFFFFu) [[unlikely]] {
    return false;
  }
  out = static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_shuffle_epi8(sums, K(11))));
  return true;
}

// Unusual-but-valid forms (octal, hex, leading zeros, fewer than four parts)
// return ipv4_fast_fail so the general parser runs.
ada_really_inline uint64_t try_parse_ipv4_avx512(const char* data,
                                                 size_t len) noexcept {
  // One trailing dot is WHATWG-legal ("1.2.3.4."); the SIMD kernel is
  // strict four-group dotted-decimal.
  if (data[len - 1] == '.') {
    --len;
  }
  if (len < 7 || len > 15) [[unlikely]] {
    return ipv4_fast_fail;
  }
  uint32_t packed;
  if (!ipv4_avx512_strict(data, len, packed)) {
    return ipv4_fast_fail;
  }
#if defined(__GNUC__) || defined(__clang__)
  return static_cast<uint64_t>(__builtin_bswap32(packed));
#else
  return static_cast<uint64_t>(_byteswap_ulong(packed));
#endif
}
#endif  // ADA_AVX512_IPV4

#if defined(ADA_HYBRID_IPV4)
// A mask and a multiply turn where the dots are into a table index; the
// entry's pshufb pattern lines up the digits for pmaddubsw, and its offsets
// range-check every lane. Needs SSE4.1 (pshufb, pmaddubsw, pinsrd, ptest).
//
// Lanes after the shuffle (T/O/H = tens/ones/hundreds of an octet):
//   lane:    0  1  2  3  4  5  6  7    8  9 10 11 12 13 14 15
//   holds:  Td Od Tc Oc Tb Ob Ta Oa   Hd  - Hc  . Hb  . Ha  .
//   weight: 10  1 10  1 10  1 10  1  100  0 100 0 100 0 100 0
namespace ipv4_hybrid {

// Gathers the five digit-or-dot bits that the mask selects, like
// pext(word, mask) from BMI2 would, but with a mask and a multiply: the
// multiply's partial products move the five bits to bits 59-63, with no two of
// them landing on the same bit (so no carries), and the shift leaves them in
// bits 1-5, the same doubled index pext gives for ASCII. Bit 7 of char 0 is
// dropped: that char is a digit lane of every entry, so the range check
// rejects it anyway. This is a cycle or so slower than pext on CPUs where pext
// is fast, but it needs no BMI2 and avoids pext's microcoded implementation on
// AMD Zen 1 and Zen 2.
template <uint64_t mask>
constexpr size_t dot_index(uint64_t word) noexcept {
  constexpr uint64_t bits = mask & ~uint64_t(0x80);
  constexpr uint64_t magic = [] {
    uint64_t result = 0;
    int target = 59;
    for (uint64_t remaining = bits; remaining != 0;
         remaining &= remaining - 1, ++target) {
      result |= uint64_t(1) << (target - std::countr_zero(remaining));
    }
    return result;
  }();
  return ((word & bits) * magic) >> 58;
}

// Every placement of the five digit bits, with the other bits clear or set,
// must give pext's doubled index.
template <uint64_t mask>
constexpr bool dot_index_is_exact() noexcept {
  constexpr uint64_t bits = mask & ~uint64_t(0x80);
  for (size_t index = 0; index < entries_per_half; ++index) {
    uint64_t word = 0;
    size_t bit = 0;
    for (uint64_t remaining = bits; remaining != 0;
         remaining &= remaining - 1, ++bit) {
      if (((index >> bit) & 1) != 0) {
        word |= remaining & (~remaining + 1);
      }
    }
    if (dot_index<mask>(word) != 2 * index ||
        dot_index<mask>(word | ~bits) != 2 * index) {
      return false;
    }
  }
  return true;
}

static_assert(dot_index_is_exact<head_digit_bits>() &&
                  dot_index_is_exact<tail_digit_bits>(),
              "the multiply must match pext");

}  // namespace ipv4_hybrid

// Only 7 chars: every octet is a single digit, so check the chars directly.
ada_really_inline uint64_t parse_ipv4_seven_chars(const char* data,
                                                  size_t len) noexcept {
  if (len != 7) {
    return ipv4_fast_fail;
  }

  uint32_t head;
  uint32_t tail;
  std::memcpy(&head, data, 4);
  std::memcpy(&tail, data + 3, 4);

  const __m128i values =
      _mm_sub_epi8(_mm_insert_epi32(_mm_cvtsi32_si128(static_cast<int>(head)),
                                    static_cast<int>(tail), 1),
                   _mm_setr_epi8('0', '.', '0', '.', '.', '0', '.', '0', 0, 0,
                                 0, 0, 0, 0, 0, 0));

  const __m128i over_max = _mm_subs_epu8(
      values, _mm_setr_epi8(9, 0, 9, 0, 0, 9, 0, 9, 0, 0, 0, 0, 0, 0, 0, 0));
  if (_mm_cvtsi128_si64(over_max) != 0) {
    return ipv4_fast_fail;
  }

  // d, c, b, a: the packed address.
  return static_cast<uint32_t>(_mm_cvtsi128_si32(
      _mm_shuffle_epi8(values, _mm_setr_epi8(7, 5, 2, 0, -1, -1, -1, -1, -1, -1,
                                             -1, -1, -1, -1, -1, -1))));
}

// Strict four-group dotted-decimal, no trailing dot: unusual-but-valid forms
// (octal, hex, leading zeros, fewer than four parts) return ipv4_fast_fail so
// the general parser runs.
ada_really_inline uint64_t parse_ipv4_hybrid(const char* data,
                                             size_t len) noexcept {
  using ipv4_hybrid::high;
  using ipv4_hybrid::hybrid_table;
  using ipv4_hybrid::low;

  const size_t tail_offset = len - 8;
  if (tail_offset > 7) [[unlikely]] {
    return parse_ipv4_seven_chars(data, len);
  }

  uint64_t head;
  uint64_t tail;
  std::memcpy(&head, data, 8);
  std::memcpy(&tail, data + tail_offset, 8);
  // Loaded again from memory, which beats moving head and tail over from the
  // general purpose registers: the empty asm stops the compiler from reusing
  // the two loads above.
  const char* vector_data = data;
  __asm__("" : "+r"(vector_data));
  const __m128i head_tail = _mm_unpacklo_epi64(
      _mm_loadl_epi64(reinterpret_cast<const __m128i*>(vector_data)),
      _mm_loadl_epi64(
          reinterpret_cast<const __m128i*>(vector_data + tail_offset)));

  const size_t index_low =
      ipv4_hybrid::dot_index<ipv4_hybrid::head_digit_bits>(head);
  const size_t index_high =
      ipv4_hybrid::dot_index<ipv4_hybrid::tail_digit_bits>(tail);

  if (len - hybrid_table.get_length<low>(index_low) !=
      hybrid_table.get_length<high>(index_high)) {
    return ipv4_fast_fail;
  }

  const __m128i low_entry = _mm_loadu_si128(
      reinterpret_cast<const __m128i*>(hybrid_table.get<low>(index_low)));
  const __m128i high_entry = _mm_loadu_si128(
      reinterpret_cast<const __m128i*>(hybrid_table.get<high>(index_high)));

  // Interlaced 4 bytes at a time, high first.
  const __m128i pattern = _mm_unpacklo_epi32(high_entry, low_entry);
  const __m128i lanes =
      _mm_shuffle_epi8(_mm_sub_epi8(head_tail, _mm_set1_epi8('0')), pattern);
  const __m128i products =
      _mm_maddubs_epi16(lanes, _mm_setr_epi8(10, 1, 10, 1, 10, 1, 10, 1, 100, 0,
                                             100, 0, 100, 0, 100, 0));
  const __m128i sums =
      _mm_add_epi16(products, _mm_shuffle_epi32(products, 0xEE));

  const __m128i too_big = _mm_and_si128(
      sums,
      _mm_setr_epi16(static_cast<short>(0xFF00), static_cast<short>(0xFF00),
                     static_cast<short>(0xFF00), static_cast<short>(0xFF00), 0,
                     0, 0, 0));

  const __m128i sub = _mm_unpackhi_epi32(high_entry, low_entry);
  const __m128i flips = _mm_setr_epi8(9, 9, 9, 9, 9, 9, 9, 9, 9, 9, 9,
                                      char(0xFE), 9, char(0xFE), 9, char(0xFE));
  const __m128i bad_lanes =
      _mm_subs_epu8(_mm_sub_epi8(lanes, sub), _mm_xor_si128(sub, flips));

  const __m128i errors = _mm_or_si128(too_big, bad_lanes);
  if (!_mm_testz_si128(errors, errors)) [[unlikely]] {
    return ipv4_fast_fail;
  }

  return static_cast<uint32_t>(_mm_cvtsi128_si32(_mm_packus_epi16(sums, sums)));
}

// The same, after dropping the trailing dot. Kept out of line: it only runs
// for the rare "1.2.3.4." form.
ada_never_inline uint64_t parse_ipv4_hybrid_trailing_dot(const char* data,
                                                         size_t len) noexcept {
  return parse_ipv4_hybrid(data, len - 1);
}

// One trailing dot is WHATWG-legal ("1.2.3.4."), but a strict address never
// ends with one: the dot is only looked at once the strict parse has failed,
// which keeps it off the common path.
ada_really_inline uint64_t try_parse_ipv4_hybrid(const char* data,
                                                 size_t len) noexcept {
  const uint64_t result = parse_ipv4_hybrid(data, len);
  if (result != ipv4_fast_fail || data[len - 1] != '.') {
    return result;
  }
  return parse_ipv4_hybrid_trailing_dot(data, len);
}
#endif  // ADA_HYBRID_IPV4

#if defined(ADA_NEON_IPV4)
// Only 7 chars: every octet is a single digit, so check the chars directly.
ada_really_inline uint64_t parse_ipv4_seven_chars_neon(const char* data,
                                                       size_t len) noexcept {
  if (len != 7) {
    return ipv4_fast_fail;
  }

  uint32_t head;
  uint32_t tail;
  std::memcpy(&head, data, 4);
  std::memcpy(&tail, data + 3, 4);

  static constexpr uint8_t offsets[8] = {'0', '.', '0', '.',
                                         '.', '0', '.', '0'};
  static constexpr uint8_t limits[8] = {9, 0, 9, 0, 0, 9, 0, 9};
  // d, c, b, a: the packed address.
  static constexpr uint8_t order[8] = {7, 5, 2, 0, 0xFF, 0xFF, 0xFF, 0xFF};

  const uint8x8_t values =
      vsub_u8(vreinterpret_u8_u32(vset_lane_u32(tail, vdup_n_u32(head), 1)),
              vld1_u8(offsets));
  if (vget_lane_u64(vreinterpret_u64_u8(vqsub_u8(values, vld1_u8(limits))),
                    0) != 0) {
    return ipv4_fast_fail;
  }
  return vget_lane_u32(vreinterpret_u32_u8(vtbl1_u8(values, vld1_u8(order))),
                       0);
}

// The parse_ipv4_hybrid scheme on NEON, with its own table (see
// ipv4_neon_table.h). After the tbl, each octet owns four lanes:
//   lane:    0  1  2  3    4  5  6  7    8  9 10 11   12 13 14 15
//   holds:  Hd Td Od  -   Hc Tc Oc  .   Hb Tb Ob  .   Ha Ta Oa  .
//   weight: 100 10 1  0  100 10 1  0   100 10 1  0   100 10 1  0
// Strict four-group dotted-decimal, no trailing dot: unusual-but-valid forms
// (octal, hex, leading zeros, fewer than four parts) return ipv4_fast_fail so
// the general parser runs.
ada_really_inline uint64_t parse_ipv4_neon(const char* data,
                                           size_t len) noexcept {
  using ipv4_neon::high;
  using ipv4_neon::low;
  using ipv4_neon::neon_table;

  const size_t tail_offset = len - 8;
  if (tail_offset > 7) [[unlikely]] {
    return parse_ipv4_seven_chars_neon(data, len);
  }

  uint64_t head;
  uint64_t tail;
  std::memcpy(&head, data, 8);
  std::memcpy(&tail, data + tail_offset, 8);

  const size_t index_low = ipv4_neon::pext<ipv4_neon::head_digit_bits>(head);
  const size_t index_high = ipv4_neon::pext<ipv4_neon::tail_digit_bits>(tail);

  if (len - neon_table.shares[low][index_low] !=
      neon_table.shares[high][index_high]) {
    return ipv4_fast_fail;
  }

  const uint64x2_t low_entry = vreinterpretq_u64_u8(
      vld1q_u8(neon_table.entries[low][index_low].pattern.data()));
  const uint64x2_t high_entry = vreinterpretq_u64_u8(
      vld1q_u8(neon_table.entries[high][index_high].pattern.data()));
  // Each entry is its pattern, then its sub: high takes lanes 0-7.
  const uint8x16_t pattern =
      vreinterpretq_u8_u64(vzip1q_u64(high_entry, low_entry));
  const uint8x16_t sub =
      vreinterpretq_u8_u64(vzip2q_u64(high_entry, low_entry));

  const uint8x16_t head_tail = vcombine_u8(vcreate_u8(head), vcreate_u8(tail));
  const uint8x16_t lanes =
      vqtbl1q_u8(vsubq_u8(head_tail, vdupq_n_u8('0')), pattern);

  // Widening multiplies, then two pairwise adds: one sum per octet, in u16
  // lanes 0-3 (D, C, B, A).
  static constexpr uint8_t weights[16] = {100, 10, 1, 0, 100, 10, 1, 0,
                                          100, 10, 1, 0, 100, 10, 1, 0};
  const uint8x16_t weight = vld1q_u8(weights);
  const uint16x8_t products =
      vpaddq_u16(vmull_u8(vget_low_u8(lanes), vget_low_u8(weight)),
                 vmull_high_u8(lanes, weight));
  const uint16x4_t sums = vget_low_u16(vpaddq_u16(products, products));

  // A digit lane minus its sub must be at most 9 - sub (so 1-9 on a leading
  // digit), a dot lane (7, 11, 15) minus its sub exactly 0; lane 3 (D has no
  // dot) always holds 0.
  static constexpr uint8_t flips[16] = {9, 9, 9, 0,    9, 9, 9, 0xFE,
                                        9, 9, 9, 0xFE, 9, 9, 9, 0xFE};
  const uint8x16_t bad_lanes =
      vqsubq_u8(vsubq_u8(lanes, sub), veorq_u8(sub, vld1q_u8(flips)));
  const uint16x4_t too_big = vshr_n_u16(sums, 8);
  const uint8x16_t errors = vorrq_u8(
      bad_lanes, vreinterpretq_u8_u16(vcombine_u16(too_big, vdup_n_u16(0))));
  if (vmaxvq_u32(vreinterpretq_u32_u8(errors)) != 0) [[unlikely]] {
    return ipv4_fast_fail;
  }

  return vget_lane_u32(vreinterpret_u32_u8(vmovn_u16(vcombine_u16(sums, sums))),
                       0);
}

// The same, after dropping the trailing dot. Kept out of line: it only runs
// for the rare "1.2.3.4." form.
ada_never_inline uint64_t parse_ipv4_neon_trailing_dot(const char* data,
                                                       size_t len) noexcept {
  return parse_ipv4_neon(data, len - 1);
}

// One trailing dot is WHATWG-legal ("1.2.3.4."), but a strict address never
// ends with one: the dot is only looked at once the strict parse has failed,
// which keeps it off the common path.
ada_really_inline uint64_t try_parse_ipv4_neon(const char* data,
                                               size_t len) noexcept {
  const uint64_t result = parse_ipv4_neon(data, len);
  if (result != ipv4_fast_fail || data[len - 1] != '.') {
    return result;
  }
  return parse_ipv4_neon_trailing_dot(data, len);
}
#endif  // ADA_NEON_IPV4

}  // namespace detail

/**
 * Fast pure-decimal IPv4 parse. Returns packed address or ipv4_fast_fail.
 * Accepts an optional single trailing dot.
 *
 * On AVX-512BW+VL+VBMI2 targets, uses a table-free SIMD parse (masked
 * load, no source over-read) from simdip's avx512ip_notab11.h.
 * On x86-64 SSE4.1 targets, uses the hybrid table + pshufb parse (two
 * 8-byte loads, no source over-read, small compile-time lookup table).
 * On little-endian AArch64, uses the same scheme with NEON tbl in place of
 * pshufb and a multiply in place of pext.
 * Otherwise uses an unrolled scalar path (typically faster than SSE2/NEON
 * pre-validation for these 7-16 byte hosts).
 */
ada_really_inline uint64_t
try_parse_ipv4_fast(std::string_view input) noexcept {
  const size_t len = input.size();
  // Shortest pure decimal: "0.0.0.0" (7). Longest + trailing dot: 16.
  if (len < 7 || len > 16) [[unlikely]] {
    return ipv4_fast_fail;
  }
  const char* data = input.data();

#if defined(ADA_AVX512_IPV4)
  return detail::try_parse_ipv4_avx512(data, len);
#elif defined(ADA_HYBRID_IPV4)
  return detail::try_parse_ipv4_hybrid(data, len);
#elif defined(ADA_NEON_IPV4)
  return detail::try_parse_ipv4_neon(data, len);
#else
  return detail::parse_ipv4_decimal_scalar(data, data + len);
#endif
}

}  // namespace ada::checkers

#endif  // ADA_CHECKERS_INL_H
