/**
 * @file url_pattern_list_compiler.h
 * @brief The url_pattern_list route-set compiler: pattern classification and
 * the build-time table construction behind ada::parse_url_pattern_list.
 *
 * This header is NOT part of the public API and is not included from ada.h:
 * only src/url_pattern_list.cpp (and, through the amalgamated ada.cpp, the
 * url_pattern_list fuzzer) include it. The matcher-visible table layout it
 * produces is declared in include/ada/url_pattern_list.h.
 */
#ifndef ADA_URL_PATTERN_LIST_COMPILER_H
#define ADA_URL_PATTERN_LIST_COMPILER_H

#include "ada/common_defs.h"
#include "ada/url_pattern.h"
#include "ada/url_pattern_list.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#if ADA_INCLUDE_URL_PATTERN
namespace ada::url_pattern_list_compiler {

/**
 * Maximum number of entries a perfect-hash dispatch table may index (slot
 * ordinals are 8-bit, with 0xFF reserved for "empty"). Nodes with a larger
 * static fanout are demoted to a linear scan: slower, never incorrect.
 */
inline constexpr uint32_t max_dispatch_table_entries = 254;

/**
 * Static fanout up to which a node compares its children directly, in
 * turn; wider nodes dispatch through a projection table. Measured on a
 * synthetic node hit uniformly: direct compares beat the projection by
 * about 1 ns for keys of varied length up to about 12 children, while for
 * keys of one length (which the length gate cannot reject) the projection
 * wins by 4-5 ns at every fanout and by more on misses, because the direct
 * loop's exit is unpredictable. Eight keeps the first case and bounds the
 * second.
 */
inline constexpr uint32_t max_direct_children = 8;

/**
 * The kind of one compiled pattern segment. The numeric values define match
 * priority: at the first differing segment, a literal beats a ":param" and a
 * ":param" beats a "*" (find-my-way / Express-compatible specificity order).
 */
enum class segment_kind : uint8_t {
  literal = 0,
  param = 1,
  wildcard = 2,
};

/**
 * One '/'-separated segment of a compiled pattern: a literal text (already
 * canonicalized by the URLPattern pattern parser), a ":param" (text = group
 * name), or a trailing "*" wildcard.
 */
struct route_segment {
  segment_kind kind = segment_kind::literal;
  std::string text{};
};

/**
 * Everything the compiler knows about one route. `kind_prefix`, `kind_tail`
 * and `kind_count` hold the per-segment kinds and `kind_rank` the rank of that
 * sequence among those of the set in lexicographic order, so that comparing
 * (kind_rank, route index) as a tuple is exactly the documented specificity
 * order. For regexp-mode routes, `segments` holds only the anchored literal
 * prefix (the leading segments that are whole fixed text, closed by a '/'),
 * which the auxiliary-route pruning uses to rule out routes that can never
 * match the same input.
 */
struct route_info {
  std::vector<route_segment> segments{};
  // Capture group names, in capture order (params left to right, then the
  // wildcard group). Regexp-mode routes: filled from the compiled component.
  std::vector<std::string> group_names{};
  // Segment kinds (0 literal, 1 param, 2 wildcard): the first 32 packed two
  // bits each, most significant first, and any others one byte each in
  // kind_tail, which stays empty for all but very deep routes.
  uint64_t kind_prefix = 0;
  std::string kind_tail{};
  uint32_t kind_count = 0;
  uint32_t kind_rank = 0;
  url_pattern_list_detail::route_mode mode =
      url_pattern_list_detail::route_mode::sequential;
  bool has_wildcard = false;
  bool all_literal = false;
};

/**
 * Classifies a URLPattern part list into '/'-separated pattern segments.
 * Returns true when the pattern is expressible in the static/":param"/"*"
 * subset (every segment wholly a literal, a param, or a final wildcard);
 * `segments` and `group_names` are only valid on success.
 */
bool classify_parts(const std::vector<url_pattern_part>& parts,
                    std::vector<route_segment>& segments,
                    std::vector<std::string>& group_names);

/**
 * Computes kind sequence and flags from route.segments and decides the
 * route's mode: trie when every fast-path build limit is met, sequential
 * otherwise (the empty pattern, more than max_trie_pattern_segments
 * segments, or more than max_captures_per_route capture groups).
 */
void finalize_route(route_info& route);

/**
 * Best-effort kind sequence for a route that needs regexp matching, so it can
 * participate in the specificity order: custom "(...)" groups count as params,
 * full wildcards and modified ("?", "+", "*") groups terminate the sequence as
 * a wildcard tail. This mapping is an approximation and is called out as an
 * open question in the class documentation. Also records the route's
 * anchored literal prefix in route.segments and sets mode = regexp.
 */
void approximate_kind_sequence(const std::vector<url_pattern_part>& parts,
                               route_info& route);

/** Appends one segment kind to the kind sequence of `route`. */
inline void append_kind(route_info& route, uint8_t kind) {
  if (route.kind_count < 32) {
    route.kind_prefix |= static_cast<uint64_t>(kind)
                         << (62 - 2 * route.kind_count);
  } else {
    route.kind_tail.push_back(static_cast<char>(kind));
  }
  route.kind_count++;
}

/**
 * Lexicographic order on kind sequences; a sequence that is a prefix of
 * another sorts first. Unused prefix bits read as literals, so the lengths
 * decide between sequences that are otherwise equal. The tails are compared
 * with a plain loop: a library comparison is lowered to memcmp, which GCC 12
 * at -O3 flags with a false -Wstringop-overread.
 */
inline bool kinds_less(const route_info& a, const route_info& b) noexcept {
  if (a.kind_prefix != b.kind_prefix) {
    return a.kind_prefix < b.kind_prefix;
  }
  const size_t n = a.kind_tail.size() < b.kind_tail.size() ? a.kind_tail.size()
                                                           : b.kind_tail.size();
  for (size_t i = 0; i < n; i++) {
    if (a.kind_tail[i] != b.kind_tail[i]) {
      return static_cast<uint8_t>(a.kind_tail[i]) <
             static_cast<uint8_t>(b.kind_tail[i]);
    }
  }
  return a.kind_count < b.kind_count;
}

/**
 * True when route `a` (at insertion index `a_index`) outranks route `b`:
 * lexicographically smaller kind sequence, insertion order as the tiebreak.
 * Works on the full kind sequences, so it does not need kind_rank to be set
 * (the compiler itself compares the ranks, see build_aux_table).
 */
inline bool route_outranks(const route_info& a, size_t a_index,
                           const route_info& b, size_t b_index) noexcept {
  if (kinds_less(a, b)) {
    return true;
  }
  if (kinds_less(b, a)) {
    return false;
  }
  return a_index < b_index;
}

/**
 * Compiles the route set: builds the trie and its dispatch plans over the
 * trie-mode routes, the segment table, the auxiliary-route table with its
 * per-route challenger ranges, and packs everything into one arena. A node
 * whose offline search fails is demoted to a slower but correct plan. Fails
 * only when a table exceeds its limit or integer encoding.
 * Literal texts are used as given (the caller has already case-folded them
 * when ignore_case is set).
 */
tl::expected<url_pattern_list_detail::compiled_routes, errors>
compile_route_set(std::vector<route_info>& routes);

}  // namespace ada::url_pattern_list_compiler
#endif  // ADA_INCLUDE_URL_PATTERN
#endif  // ADA_URL_PATTERN_LIST_COMPILER_H
