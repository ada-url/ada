/**
 * @file url_ip-inl.h
 * @brief Shared IPv4/IPv6 parsing helpers used by url and url_aggregator.
 *
 * Not part of the public API. Defined inline so the single-TU amalgamation
 * (ada.cpp) can include them from multiple translation-unit sources once.
 */
#ifndef ADA_URL_IP_INL_H
#define ADA_URL_IP_INL_H

#include "ada/common_defs.h"

#include <array>
#include <bit>
#include <cstddef>
#include <cstdint>

// The IPv6 kernel needs vpermi2b/vpermb (VBMI) and vpcompressb (VBMI2) on top
// of ADA_AVX512's BW+VL. An embedded dotted quad is parsed by the AVX-512 IPv4
// kernel of checkers-inl.h, which these conditions also enable.
#if defined(ADA_AVX512) && defined(__AVX512VBMI__) && defined(__AVX512VBMI2__)
#define ADA_AVX512_IPV6 1
#endif

#if defined(ADA_AVX512)
#include <immintrin.h>
#endif
#if defined(ADA_AVX512_IPV6)
#include "ada/checkers-inl.h"
#endif

namespace ada::detail {

// 256-entry: 0xff = not hex, else nibble value.
inline constexpr std::array<uint8_t, 256> make_hex_nibble_table() noexcept {
  std::array<uint8_t, 256> t{};
  for (size_t i = 0; i < 256; ++i) {
    t[i] = 0xff;
  }
  for (size_t d = 0; d < 10; ++d) {
    t[size_t{'0'} + d] = static_cast<uint8_t>(d);
  }
  for (size_t d = 0; d < 6; ++d) {
    t[size_t{'a'} + d] = static_cast<uint8_t>(10 + d);
    t[size_t{'A'} + d] = static_cast<uint8_t>(10 + d);
  }
  return t;
}

inline constexpr auto hex_nibble = make_hex_nibble_table();

inline bool parse_ipv4_number(const char*& p, const char* end, uint64_t& value,
                              bool& is_pure_decimal) noexcept {
  is_pure_decimal = false;
  if (p >= end) [[unlikely]] {
    return false;
  }
  if (end - p >= 2 && p[0] == '0' && ((p[1] | 0x20) == 'x')) {
    p += 2;
    if (p == end || *p == '.') {
      value = 0;
      return true;
    }
    uint64_t v = 0;
    int digits = 0;
    while (p < end && *p != '.') {
      const uint8_t nib = hex_nibble[static_cast<unsigned char>(*p)];
      if (nib == 0xff) [[unlikely]] {
        return false;
      }
      if (v > (0xFFFFFFFFULL >> 4)) [[unlikely]] {
        return false;
      }
      v = (v << 4) | nib;
      ++p;
      ++digits;
    }
    if (digits == 0) [[unlikely]] {
      return false;
    }
    value = v;
    return true;
  }
  if (end - p >= 2 && p[0] == '0' && p[1] >= '0' && p[1] <= '9') {
    ++p;
    uint64_t v = 0;
    while (p < end && *p != '.') {
      const char c = *p;
      if (c < '0' || c > '7') [[unlikely]] {
        return false;
      }
      if (v > (0xFFFFFFFFULL >> 3)) [[unlikely]] {
        return false;
      }
      v = (v << 3) | static_cast<uint64_t>(c - '0');
      ++p;
    }
    value = v;
    return true;
  }
  if (*p < '0' || *p > '9') [[unlikely]] {
    return false;
  }
  is_pure_decimal = true;
  uint64_t v = static_cast<uint64_t>(*p - '0');
  ++p;
  while (p < end && *p != '.') {
    const char c = *p;
    if (c < '0' || c > '9') [[unlikely]] {
      return false;
    }
    if (v > 429496729ULL) [[unlikely]] {
      return false;
    }
    v = v * 10u + static_cast<uint64_t>(c - '0');
    if (v > 0xFFFFFFFFULL) [[unlikely]] {
      return false;
    }
    ++p;
  }
  value = v;
  return true;
}

// Parse up to 4 hex digits. Returns digit count (0 if none).
inline int parse_hex_piece(const char*& pointer, const char* end,
                           uint16_t& value) noexcept {
  if (pointer == end) {
    return 0;
  }
  const uint8_t n0 = hex_nibble[static_cast<unsigned char>(*pointer)];
  if (n0 == 0xff) {
    return 0;
  }
  uint32_t v = n0;
  ++pointer;
  int length = 1;
  if (pointer != end) {
    const uint8_t n1 = hex_nibble[static_cast<unsigned char>(*pointer)];
    if (n1 != 0xff) {
      v = (v << 4) | n1;
      ++pointer;
      ++length;
      if (pointer != end) {
        const uint8_t n2 = hex_nibble[static_cast<unsigned char>(*pointer)];
        if (n2 != 0xff) {
          v = (v << 4) | n2;
          ++pointer;
          ++length;
          if (pointer != end) {
            const uint8_t n3 = hex_nibble[static_cast<unsigned char>(*pointer)];
            if (n3 != 0xff) {
              v = (v << 4) | n3;
              ++pointer;
              ++length;
            }
          }
        }
      }
    }
  }
  value = static_cast<uint16_t>(v);
  return length;
}

#if defined(ADA_AVX512_IPV6)
// Gather each group's up-to-four nibbles and fold them into eight hextets.
// `prev` is the byte before each group, so an index that runs off the front of
// a short group clamps onto a colon, which translates to zero: no write mask.
ada_really_inline void ipv6_gather(__m128i ends, __m128i prev, __m512i nib,
                                   std::array<uint16_t, 8>& address) noexcept {
  const __m256i grp =
      _mm256_setr_epi8(0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4,
                       4, 5, 5, 5, 5, 6, 6, 6, 6, 7, 7, 7, 7);
  const __m256i off = _mm256_setr_epi8(
      -4, -3, -2, -1, -4, -3, -2, -1, -4, -3, -2, -1, -4, -3, -2, -1, -4, -3,
      -2, -1, -4, -3, -2, -1, -4, -3, -2, -1, -4, -3, -2, -1);
  const __m256i idx = _mm256_max_epi8(
      _mm256_add_epi8(
          _mm256_permutexvar_epi8(grp, _mm256_castsi128_si256(ends)), off),
      _mm256_permutexvar_epi8(grp, _mm256_castsi128_si256(prev)));
  const __m256i gathered = _mm512_castsi512_si256(
      _mm512_permutexvar_epi8(_mm512_castsi256_si512(idx), nib));
  // (a,b) -> 16a+b are the sixteen address bytes; 256*hi+lo pairs them.
  const __m256i hextets = _mm256_madd_epi16(
      _mm256_maddubs_epi16(gathered, _mm256_set1_epi16(0x0110)),
      _mm256_set1_epi32(0x00010100));
  _mm_storeu_si128(reinterpret_cast<__m128i*>(address.data()),
                   _mm256_cvtepi32_epi16(hextets));
}

// The IPv6 kernel proper, on a vector already loaded with ':' in the lanes
// >= len (2 <= len <= 45, no '.' in the address). Returns whether the address
// is valid; when it is, `address` holds the eight hextets. Derived from
// vtlmks/ipv6-avx512 (Peter Fors, MIT), via simdip's ipv6_direct.h.
ada_really_inline bool ipv6_avx512_core(__m512i v, size_t len,
                                        std::array<uint16_t, 8>& address) noexcept {
  // ':' rather than 0x80 for the colon, so a clamped index reads a zero nibble.
  alignas(64) static constexpr uint8_t hex_lo[64] = {
      0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
      0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
      0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
      0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
      0x80, 0x80, 0x80, 0x80, 0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06,
      0x07, 0x08, 0x09, 0x00, 0x80, 0x80, 0x80, 0x80, 0x80};
  alignas(64) static constexpr uint8_t hex_hi[64] = {
      0x80, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x80, 0x80, 0x80, 0x80,
      0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
      0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
      0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f, 0x80, 0x80, 0x80, 0x80, 0x80,
      0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80,
      0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80};
  alignas(64) static constexpr uint8_t iota[64] = {
      0,  1,  2,  3,  4,  5,  6,  7,  8,  9,  10, 11, 12, 13, 14, 15,
      16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28, 29, 30, 31,
      32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47,
      48, 49, 50, 51, 52, 53, 54, 55, 56, 57, 58, 59, 60, 61, 62, 63};

  const __mmask64 active =
      static_cast<__mmask64>(_bzhi_u64(~0ULL, static_cast<uint32_t>(len)));
  const __mmask64 mcolon = _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8(':'));
  const __m512i nib = _mm512_permutex2var_epi8(_mm512_load_si512(hex_lo), v,
                                               _mm512_load_si512(hex_hi));
  const __m128i comp = _mm512_castsi512_si128(
      _mm512_maskz_compress_epi8(mcolon, _mm512_load_si512(iota)));
  const __m128i lane0 =
      _mm_setr_epi8(-1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0);
  const __m128i prev = _mm_or_si128(_mm_bslli_si128(comp, 1), lane0);
  const __m128i width = _mm_sub_epi8(comp, prev);  // one too large

  const uint64_t mc = static_cast<uint64_t>(mcolon);
  const uint64_t act = static_cast<uint64_t>(active);
  const uint64_t dc = mc & (mc >> 1) & (act >> 1);  // a "::" inside [0, len)

  if (!dc) {
    ipv6_gather(comp, prev, nib, address);
    // nib | (v & 0x80): one scan for non-hex bytes and for bytes whose high
    // bit made vpermi2b alias a legal one.
    const __m512i fused = _mm512_ternarylogic_epi32(
        nib, v, _mm512_set1_epi8(static_cast<char>(0x80)), 0xf8);
    // Lanes 8..15 bound against 255, which an unsigned byte cannot exceed.
    const __m128i wmax =
        _mm_setr_epi8(3, 3, 3, 3, 3, 3, 3, 3, -1, -1, -1, -1, -1, -1, -1, -1);
    __mmask64 err = _kandn_mask64(mcolon, _mm512_movepi8_mask(fused));
    err = _kor_mask64(
        err, static_cast<__mmask64>(static_cast<uint16_t>(_mm_cmpgt_epu8_mask(
                 _mm_sub_epi8(width, _mm_set1_epi8(2)), wmax))));
    return (_mm_popcnt_u64(mc & act) == 7) && !err;
  }

  // "::": direct placement. With c colons inside the address and `head`
  // fields before the "::", slot j takes field j if j < head, field c - 7 + j
  // (counted from the end) if that is >= head, and an inserted zero group
  // otherwise, whose end and clamp target are -1: its indices clamp to byte
  // 63, a tail colon, and read zero. So does the zero-width field of the "::"
  // itself when a slot takes it.
  const uint32_t c = static_cast<uint32_t>(_mm_popcnt_u64(mc & act));
  const uint32_t head = static_cast<uint32_t>(_mm_popcnt_u64(mc & (dc - 1))) +
                        static_cast<uint32_t>(dc > 1);
  const __m128i j =
      _mm_setr_epi8(0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15);
  const __m128i hb = _mm_set1_epi8(static_cast<char>(head));
  const __m128i t = _mm_add_epi8(j, _mm_set1_epi8(static_cast<char>(c - 7)));
  const __mmask16 use_head = _mm_cmpgt_epi8_mask(hb, j);
  const __mmask16 use_tail = _mm_cmpge_epi8_mask(t, hb);
  const __m128i field = _mm_mask_mov_epi8(t, use_head, j);
  const __mmask16 real = _kor_mask16(use_head, use_tail);
  const __m128i minus1 = _mm_set1_epi8(-1);
  ipv6_gather(_mm_mask_shuffle_epi8(minus1, real, comp, field),
              _mm_mask_shuffle_epi8(minus1, real, prev, field), nib, address);

  uint64_t err = _mm512_movepi8_mask(v);  // high-bit bytes
  err |= _mm512_movepi8_mask(nib) & ~mc;  // non-hex
  err |= _blsr_u64(dc);                   // a second "::"
  // groups written: c colons, minus one for a "::" at either end; at most 7,
  // so that the "::" elides at least one group
  const uint32_t groups = c - static_cast<uint32_t>(dc & 1) -
                          static_cast<uint32_t>((dc >> (len - 2)) & 1);
  err |= static_cast<uint64_t>(groups > 7);
  err |= _mm_cmpgt_epu8_mask(width, _mm_set1_epi8(5));     // group > 4
  err |= (mc & 1ULL) & ~dc;                                // leading lone ':'
  err |= ((mc >> (len - 1)) & 1ULL) & ~(dc >> (len - 2));  // trailing lone ':'
  return !err;
}

// Embedded IPv4 ("X:d.d.d.d"): the address has the group layout of "X:0:0".
// The quad is parsed by the strict AVX-512 IPv4 kernel, the lanes from the
// quad on are rewritten in the register to "0:0" plus the colon fill, the
// core parses the result, and the quad becomes the last two hextets. Returns
// false (scalar parser) for anything it does not settle.
ada_never_inline bool ipv6_avx512_dotted(const char* data, size_t len,
                                         __m512i v, uint64_t dots,
                                         std::array<uint16_t, 8>& address,
                                         bool& valid) noexcept {
  const uint64_t act = _bzhi_u64(~0ULL, static_cast<uint32_t>(len));
  const uint64_t colons = static_cast<uint64_t>(_mm512_cmpeq_epi8_mask(
                              v, _mm512_set1_epi8(':'))) &
                          act;
  if (colons == 0) {
    return false;
  }
  const uint32_t last_colon = 63u - static_cast<uint32_t>(std::countl_zero(colons));
  if (static_cast<uint32_t>(std::countr_zero(dots)) <= last_colon) {
    return false;
  }
  const size_t off = static_cast<size_t>(last_colon) + 1;
  const size_t n4 = len - off;
  uint32_t quad;
  if (n4 < 7 || n4 > 15 ||
      !checkers::detail::ipv4_avx512_strict(data + off, n4, quad)) {
    return false;
  }
  const __mmask64 from =
      static_cast<__mmask64>(~_bzhi_u64(~0ULL, static_cast<uint32_t>(off)));
  __m512i v2 = _mm512_mask_mov_epi8(v, from, _mm512_set1_epi8(':'));
  v2 = _mm512_mask_mov_epi8(v2, static_cast<__mmask64>(5ULL << off),
                            _mm512_set1_epi8('0'));
  if (!ipv6_avx512_core(v2, off + 3, address)) {
    return false;
  }
  // quad holds the four bytes in address order.
  const uint8_t* q = reinterpret_cast<const uint8_t*>(&quad);
  address[6] = static_cast<uint16_t>((q[0] << 8) | q[1]);
  address[7] = static_cast<uint16_t>((q[2] << 8) | q[3]);
  valid = true;
  return true;
}

// Parse an IPv6 host with one masked 512-bit load.
//
// Returns false when the input is outside this kernel's grammar and the caller
// must run the scalar parser. Otherwise `valid` receives the verdict, and
// `address` the eight hextets when valid.
ada_really_inline bool try_parse_ipv6_avx512(const char* data, size_t len,
                                             std::array<uint16_t, 8>& address,
                                             bool& valid) noexcept {
  if (len < 2 || len > 45) [[unlikely]] {
    return false;
  }
  const __mmask64 active =
      static_cast<__mmask64>(_bzhi_u64(~0ULL, static_cast<uint32_t>(len)));
  // Merging ':' into the tail makes the terminator at `len` a real colon, so
  // the compress mask never has to be rebuilt in a general register.
  const __m512i v =
      _mm512_mask_loadu_epi8(_mm512_set1_epi8(':'), active, data);
  // An embedded dotted quad is the one valid form the core does not cover.
  // Because that is the only gap, every other input it does not accept is
  // invalid, which is what makes `valid = false` safe.
  const uint64_t dots = static_cast<uint64_t>(
      _mm512_cmpeq_epi8_mask(v, _mm512_set1_epi8('.')));
  if (dots) [[unlikely]] {
    return ipv6_avx512_dotted(data, len, v, dots, address, valid);
  }
  valid = ipv6_avx512_core(v, len, address);
  return true;
}
#endif  // ADA_AVX512_IPV6

}  // namespace ada::detail

#endif  // ADA_URL_IP_INL_H
