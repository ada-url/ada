#include "benchmark_header.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <iterator>
#include <numeric>
#include <string>
#include <string_view>
#include <vector>
#include <random>
#include <fstream>
#include <iostream>

namespace {

const std::string_view kIpv4NonDecimalUrls[] = {
    "http://0x7f.0x0.0x0.0x1",
    "http://0177.000.000.001",
    "http://0x7f.1.2.03",
    "http://0x7f.000.00.000",
    "http://000.000.000.000",
    "http://0x.0x.0x.0x",
    "http://0300.0250.0001.0001",
    "http://0xc0.0xa8.0x01.0x01",
    "http://3232235777",
    "http://0xc0a80101",
    "http://030052000401",
    "http://127.1",
    "http://127.0.1",
    "http://0x7f.1",
    "http://0177.1",
    "http://0300.0xa8.1.1",
    "http://192.168.0x1.01",
    "http://0x0.0x0.0x0.0x0",
    "http://0.0.0.0x0",
    "http://022.022.022.022",
    "http://0x12.0x12.0x12.0x12",
    "http://0xff.0xff.0xff.0xff",
    "http://0377.0377.0377.0377",
    "http://4294967295",
    "http://0xffffffff",
    "http://0x00.0x00.0x00.0x00",
    "http://00000.00000.00000.00000",
    "http://1.0x2.03.4",
    "http://0x1.2.0x3.4",
    "http://0.01.0x02.3"};

const std::string_view kIpv6Urls[] = {
    "http://[::1]",
    "http://[::]",
    "http://[2001:db8::1]",
    "http://[2001:db8:85a3::8a2e:370:7334]",
    "http://[2001:0db8:85a3:0000:0000:8a2e:0370:7334]",
    "http://[fe80::1]",
    "http://[::ffff:192.168.1.1]",
    "http://[::ffff:127.0.0.1]",
    "http://[2001:db8::192.0.2.1]",
    "http://[https://example.com/p/beacon]",
    "http://[::abcd:ef01]",
    "http://[1:2:3:4:5:6:7:8]",
    "http://[1:2:3:4:5:6::8]",
    "http://[1::7:8]",
    "http://[ff02::1]",
    "http://[2001:db8:a::]",
    "http://[::a:b:c:d:e:f]",
    "http://[0:0:0:0:0:0:0:1]",
    "http://[https://example.net/id/garnet]",
    "http://[::ffff:0:0]",
};

const std::string_view kDnsFallbackUrls[] = {
    "http://example.com",       "http://www.google.com",
    "http://localhost",         "http://foo.bar",
    "http://github.com",        "http://microsoft.com",
    "http://aws.amazon.com",    "http://adaparser.com",
    "http://www.wikipedia.org", "http://www.apple.com",
    "http://www.amazon.com",    "http://www.facebook.com",
    "http://www.twitter.com",   "http://www.instagram.com",
    "http://www.linkedin.com",  "http://www.reddit.com",
    "http://www.netflix.com",   "http://www.youtube.com",
    "http://www.bing.com",      "http://www.yahoo.com"};

#ifdef ADA_URL_FILE
const char* default_dns_file = ADA_URL_FILE;
#else
const char* default_dns_file = nullptr;
#endif

double bytes_for(const std::vector<std::string_view>& urls) {
  size_t bytes = 0;
  for (auto url : urls) {
    bytes += url.size();
  }
  return double(bytes);
}

std::vector<size_t> make_permutation(size_t count, uint64_t seed) {
  std::vector<size_t> order(count);
  std::iota(order.begin(), order.end(), 0);
  if (count < 2) return order;

  std::mt19937_64 rng(seed);
  std::shuffle(order.begin(), order.end(), rng);
  return order;
}

std::vector<size_t> make_strides(size_t count) {
  std::vector<size_t> strides;
  if (count > 1) {
    for (size_t s = 1; s < std::min(count, size_t(100)); ++s) {
      if (std::gcd(s, count) == 1) strides.push_back(s);
    }
  }
  if (strides.empty()) strides.push_back(1);
  return strides;
}

bool file_exists(const char* filename) {
  std::ifstream file(filename);
  return file.good();
}

std::string read_file(const char* filename) {
  std::ifstream file(filename);
  if (!file.is_open()) {
    return "";
  }
  return std::string((std::istreambuf_iterator<char>(file)),
                     std::istreambuf_iterator<char>());
}

std::vector<std::string> split_string(const std::string& s,
                                      char delimiter = '\n') {
  std::vector<std::string> tokens;
  std::string token;
  std::istringstream tokenStream(s);
  while (std::getline(tokenStream, token, delimiter)) {
    if (!token.empty()) {
      tokens.push_back(token);
    }
  }
  return tokens;
}

// With reshuffle, the URLs are visited in a new random order on every pass
// (the shuffle itself is not timed), so the branch predictor cannot learn the
// sequence from one pass to the next.
template <class ResultType>
void run_benchmark(benchmark::State& state,
                   const std::vector<std::string_view>& urls,
                   bool reshuffle = false) {
  if (urls.empty()) return;

  double bytes = bytes_for(urls);
  size_t count = urls.size();

  auto order = make_permutation(count, 0x12345678);
  auto strides = make_strides(count);

  std::mt19937_64 shuffle_rng(0x9e3779b97f4a7c15);
  size_t iter = 0;
  volatile size_t success = 0;
  for (auto _ : state) {
    if (reshuffle) {
      state.PauseTiming();
      std::shuffle(order.begin(), order.end(), shuffle_rng);
      state.ResumeTiming();
    }
    size_t stride = strides[iter % strides.size()];
    size_t pos = iter % count;

    for (size_t i = 0; i < count; ++i) {
      auto result = ada::parse<ResultType>(urls[order[pos]]);
      if (result) {
        success = success + 1;
      }
      benchmark::DoNotOptimize(result);

      pos += stride;
      if (pos >= count) pos -= count;
    }
    benchmark::ClobberMemory();
    ++iter;
  }
  (void)success;

  if (collector.has_events()) {
    counters::event_aggregate aggregate{};
    for (size_t i = 0; i < N; i++) {
      if (reshuffle) {
        std::shuffle(order.begin(), order.end(), shuffle_rng);
      }
      std::atomic_thread_fence(std::memory_order_acquire);
      collector.start();
      size_t stride = strides[i % strides.size()];
      size_t pos = i % count;
      for (size_t j = 0; j < count; ++j) {
        auto result = ada::parse<ResultType>(urls[order[pos]]);
        if (result) {
          success = success + 1;
        }
        benchmark::DoNotOptimize(result);
        pos += stride;
        if (pos >= count) pos -= count;
      }
      std::atomic_thread_fence(std::memory_order_release);
      counters::event_count allocate_count = collector.end();
      aggregate << allocate_count;
    }
    state.counters["branch_misses/url"] =
        aggregate.best.branch_misses() / count;
    state.counters["branches/url"] = aggregate.best.branches() / count;
    state.counters["cycles/url"] = aggregate.best.cycles() / count;
    state.counters["instructions/url"] = aggregate.best.instructions() / count;
    state.counters["instructions/cycle"] =
        aggregate.best.instructions() / aggregate.best.cycles();
    state.counters["instructions/byte"] = aggregate.best.instructions() / bytes;
    state.counters["instructions/ns"] =
        aggregate.best.instructions() / aggregate.best.elapsed_ns();
    state.counters["GHz"] =
        aggregate.best.cycles() / aggregate.best.elapsed_ns();
    state.counters["ns/url"] = aggregate.best.elapsed_ns() / count;
    state.counters["cycle/byte"] = aggregate.best.cycles() / bytes;
  }

  state.counters["time/byte"] =
      benchmark::Counter(bytes, benchmark::Counter::kIsIterationInvariantRate |
                                    benchmark::Counter::kInvert);
  state.counters["time/url"] = benchmark::Counter(
      double(count), benchmark::Counter::kIsIterationInvariantRate |
                         benchmark::Counter::kInvert);
  state.counters["speed"] =
      benchmark::Counter(bytes, benchmark::Counter::kIsIterationInvariantRate);
  state.counters["url/s"] = benchmark::Counter(
      double(count), benchmark::Counter::kIsIterationInvariantRate);
}

// A model of the IPv4 literals found in real URLs. Uniformly random addresses
// (the Decimal workload) are almost all 11 to 15 characters long and rarely
// repeat. Real IP-literal hosts are dominated by a few short, repeated
// addresses (loopback, home routers, "all interfaces", public resolvers, the
// cloud metadata endpoint) and by private networks, with public unicast
// addresses making up the rest. The weights are a model, not a measurement.
// Only the raw output of std::mt19937_64 is used (no distributions, no
// unsequenced calls), so every standard library generates the same list.
std::string make_realistic_ipv4(std::mt19937_64& rng) {
  auto below = [&rng](uint64_t n) { return rng() % n; };
  auto between = [&below](uint64_t lo, uint64_t hi) {
    return lo + below(hi - lo + 1);
  };
  auto quad = [](uint64_t a, uint64_t b, uint64_t c, uint64_t d) {
    return std::to_string(a) + "." + std::to_string(b) + "." +
           std::to_string(c) + "." + std::to_string(d);
  };
  static constexpr std::string_view kWellKnown[] = {
      "8.8.8.8", "8.8.4.4",        "1.1.1.1",        "1.0.0.1",
      "9.9.9.9", "208.67.222.222", "169.254.169.254"};
  const uint64_t r = below(100);
  if (r < 20) return "127.0.0.1";
  if (r < 23) {
    if (below(2)) return "127.0.1.1";
    const uint64_t d = between(2, 9);
    return quad(127, 0, 0, d);
  }
  if (r < 29) return "0.0.0.0";
  if (r < 37) return "192.168.1.1";
  if (r < 41) return "192.168.0.1";
  if (r < 42) return "192.168.1.254";
  if (r < 54) {  // other hosts on a home network
    const uint64_t t = below(5);
    const uint64_t c = t < 2 ? 0 : t < 4 ? 1 : between(2, 255);
    const uint64_t d = between(2, 254);
    return quad(192, 168, c, d);
  }
  if (r < 57) return "10.0.0.1";
  if (r < 66) {
    const uint64_t b = below(2) ? 0 : below(256);
    const uint64_t c = below(256);
    const uint64_t d = between(1, 254);
    return quad(10, b, c, d);
  }
  if (r < 70) {
    if (below(2)) {  // Docker's default bridge network
      const uint64_t d = between(2, 20);
      return quad(172, 17, 0, d);
    }
    const uint64_t b = between(16, 31);
    const uint64_t c = below(256);
    const uint64_t d = between(1, 254);
    return quad(172, b, c, d);
  }
  if (r < 75) return std::string(kWellKnown[below(std::size(kWellKnown))]);
  // Public unicast, approximately: skip the first octets used above.
  uint64_t a;
  do {
    a = between(1, 223);
  } while (a == 10 || a == 127 || a == 172 || a == 192);
  const uint64_t b = below(256);
  const uint64_t c = below(256);
  const uint64_t d = between(1, 254);
  return quad(a, b, c, d);
}

struct DataGenerator {
  std::vector<std::string> storage;
  std::vector<std::string_view> views;

  static const std::vector<std::string_view>& GetDecimalWorkload() {
    static DataGenerator instance = []() {
      DataGenerator gen;
      constexpr size_t count = 5000;
      std::mt19937 rng(42);
      std::uniform_int_distribution<int> octet(0, 255);

      gen.storage.reserve(count);
      gen.views.reserve(count);

      for (size_t i = 0; i < count; ++i) {
        std::string ip = "http://" + std::to_string(octet(rng)) + "." +
                         std::to_string(octet(rng)) + "." +
                         std::to_string(octet(rng)) + "." +
                         std::to_string(octet(rng));
        gen.storage.push_back(std::move(ip));
        gen.views.push_back(gen.storage.back());
      }
      return gen;
    }();
    return instance.views;
  }

  static const std::vector<std::string_view>& GetRealisticWorkload() {
    static DataGenerator instance = []() {
      DataGenerator gen;
      // Many short addresses repeat, so replaying the same sequence of URLs
      // lets the branch predictor learn it. The Realistic benchmarks
      // reshuffle the order on every pass instead (see run_benchmark).
      constexpr size_t count = 5000;
      std::mt19937_64 rng(42);
      gen.storage.reserve(count);
      gen.views.reserve(count);
      for (size_t i = 0; i < count; ++i) {
        gen.storage.push_back("http://" + make_realistic_ipv4(rng));
        gen.views.push_back(gen.storage.back());
      }
      return gen;
    }();
    return instance.views;
  }

  static const std::vector<std::string_view>& GetNonDecimalWorkload() {
    static DataGenerator instance = []() {
      DataGenerator gen;
      constexpr size_t count = 5000;
      size_t src_len = std::size(kIpv4NonDecimalUrls);
      gen.views.reserve(count);
      for (size_t i = 0; i < count; ++i) {
        gen.views.push_back(kIpv4NonDecimalUrls[i % src_len]);
      }
      return gen;
    }();
    return instance.views;
  }

  static const std::vector<std::string_view>& GetIpv6Workload() {
    static DataGenerator instance = []() {
      DataGenerator gen;
      constexpr size_t count = 5000;
      size_t src_len = std::size(kIpv6Urls);
      gen.views.reserve(count);
      for (size_t i = 0; i < count; ++i) {
        gen.views.push_back(kIpv6Urls[i % src_len]);
      }
      return gen;
    }();
    return instance.views;
  }

  static const std::vector<std::string_view>& GetDnsWorkload() {
    static DataGenerator instance = []() {
      DataGenerator gen;

      // Try to load from file
      if (default_dns_file && file_exists(default_dns_file)) {
        std::cout << "# Loading DNS data from: " << default_dns_file
                  << std::endl;
        std::string content = read_file(default_dns_file);
        gen.storage = split_string(content);
        gen.views.reserve(gen.storage.size());
        for (const auto& s : gen.storage) {
          gen.views.push_back(s);
        }
      }

      // Fallback if file load failed or empty
      if (gen.views.empty()) {
        std::cout << "# Loading built-in DNS fallback data" << std::endl;
        size_t count = 2000;
        size_t src_len = std::size(kDnsFallbackUrls);
        gen.views.reserve(count);
        for (size_t i = 0; i < count; ++i) {
          gen.views.push_back(kDnsFallbackUrls[i % src_len]);
        }
      }

      return gen;
    }();
    return instance.views;
  }
};

}  // namespace

static void Bench_IPv4_Decimal_AdaURL(benchmark::State& state) {
  run_benchmark<ada::url>(state, DataGenerator::GetDecimalWorkload());
}
BENCHMARK(Bench_IPv4_Decimal_AdaURL);

static void Bench_IPv4_Decimal_Aggregator(benchmark::State& state) {
  run_benchmark<ada::url_aggregator>(state,
                                     DataGenerator::GetDecimalWorkload());
}
BENCHMARK(Bench_IPv4_Decimal_Aggregator);

static void Bench_IPv4_Realistic_AdaURL(benchmark::State& state) {
  run_benchmark<ada::url>(state, DataGenerator::GetRealisticWorkload(),
                          /*reshuffle=*/true);
}
BENCHMARK(Bench_IPv4_Realistic_AdaURL);

static void Bench_IPv4_Realistic_Aggregator(benchmark::State& state) {
  run_benchmark<ada::url_aggregator>(
      state, DataGenerator::GetRealisticWorkload(), /*reshuffle=*/true);
}
BENCHMARK(Bench_IPv4_Realistic_Aggregator);

static void Bench_IPv4_NonDecimal_AdaURL(benchmark::State& state) {
  run_benchmark<ada::url>(state, DataGenerator::GetNonDecimalWorkload());
}
BENCHMARK(Bench_IPv4_NonDecimal_AdaURL);

static void Bench_IPv4_NonDecimal_Aggregator(benchmark::State& state) {
  run_benchmark<ada::url_aggregator>(state,
                                     DataGenerator::GetNonDecimalWorkload());
}
BENCHMARK(Bench_IPv4_NonDecimal_Aggregator);

static void Bench_IPv6_AdaURL(benchmark::State& state) {
  run_benchmark<ada::url>(state, DataGenerator::GetIpv6Workload());
}
BENCHMARK(Bench_IPv6_AdaURL);

static void Bench_IPv6_Aggregator(benchmark::State& state) {
  run_benchmark<ada::url_aggregator>(state, DataGenerator::GetIpv6Workload());
}
BENCHMARK(Bench_IPv6_Aggregator);

static void Bench_DNS_AdaURL(benchmark::State& state) {
  run_benchmark<ada::url>(state, DataGenerator::GetDnsWorkload());
}
BENCHMARK(Bench_DNS_AdaURL);

static void Bench_DNS_Aggregator(benchmark::State& state) {
  run_benchmark<ada::url_aggregator>(state, DataGenerator::GetDnsWorkload());
}
BENCHMARK(Bench_DNS_Aggregator);

int main(int argc, char** argv) {
  benchmark::Initialize(&argc, argv);
  benchmark::RunSpecifiedBenchmarks();
  benchmark::Shutdown();
}
