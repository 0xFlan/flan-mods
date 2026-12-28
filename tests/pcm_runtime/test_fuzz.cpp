// Deterministic C++17 fuzz tests for the rs-pcmod/1 runtime core.
// Contract: docs/contracts/RS-PCMOD.md (sections 6, 8, 9).
// The runtime parses hostile bytes only; no converted code is executed.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <string>
#include <vector>

#include "pcm_crc32.hpp"
#include "pcm_limits.hpp"
#include "pcm_loader.hpp"
#include "pcm_package.hpp"
#include "pcm_sha256.hpp"
#include "pcm_status.hpp"

namespace {

using pcm::PcmStatus;

int g_checks = 0;
int g_failures = 0;

void fail(const char* what, int line) {
  ++g_failures;
  if (g_failures <= 40) {
    std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, what);
  }
}

#define CHECK(cond)          \
  do {                       \
    ++g_checks;              \
    if (!(cond)) {           \
      fail(#cond, __LINE__); \
    }                        \
  } while (0)

#define CHECK_STATUS(expr, want)                                      \
  do {                                                                \
    ++g_checks;                                                       \
    const pcm::PcmStatus st__ = (expr);                               \
    if (st__ != (want)) {                                             \
      ++g_failures;                                                   \
      if (g_failures <= 40) {                                         \
        std::fprintf(stderr, "FAIL %s:%d: %s -> %s, want %s\n",       \
                     __FILE__, __LINE__, #expr,                       \
                     pcm::pcm_status_name(st__),                      \
                     pcm::pcm_status_name(want));                     \
      }                                                               \
    }                                                                 \
  } while (0)

// ---------------------------------------------------------------------------
// Deterministic PRNG.

class Rng {
 public:
  explicit Rng(uint64_t seed) : state_(seed != 0 ? seed : 0x9E3779B97F4A7C15ULL) {}

  uint64_t next() {
    uint64_t x = state_;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    state_ = x;
    return x * 0x2545F4914F6CDD1DULL;
  }

  // Uniform in [0, bound) using rejection to avoid modulo bias.
  uint64_t range(uint64_t bound) {
    if (bound <= 1) {
      return 0;
    }
    const uint64_t limit = UINT64_MAX - (UINT64_MAX % bound);
    uint64_t v = next();
    while (v >= limit) {
      v = next();
    }
    return v % bound;
  }

  uint8_t byte() { return static_cast<uint8_t>(next() >> 24); }

 private:
  uint64_t state_;
};

std::vector<uint8_t> read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return {};
  }
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
}

void put_u32(uint8_t* p, uint32_t v) { std::memcpy(p, &v, sizeof(v)); }
void put_u64(uint8_t* p, uint64_t v) { std::memcpy(p, &v, sizeof(v)); }

bool package_is_cleared(const pcm::PcmPackage& pkg) {
  return pkg.data == nullptr && pkg.size == 0 && pkg.images.empty() &&
         pkg.files.empty() && pkg.id.empty() && pkg.name.empty();
}

bool out_is_zero(const pcm::PcmLoadedImage& img) {
  return img.base == 0 && img.size == 0 && img.page_size == 0 &&
         img.entry_rva == 0 && !img.has_entry && img.tls_callbacks.empty();
}

// ---------------------------------------------------------------------------
// Mock PAL and resolver.

struct PalState {
  uint32_t page_size = 4096;
  int map_calls = 0;
  int protect_calls = 0;
  int unmap_calls = 0;
  int live = 0;
  bool fail_map = false;
  bool bad_protect_call = false;
  bool bad_unmap_call = false;
};

void* mock_map(void* ctx, size_t size) {
  PalState* st = static_cast<PalState*>(ctx);
  ++st->map_calls;
  if (st->fail_map) {
    return nullptr;
  }
  const size_t align = st->page_size;
  const size_t rounded = (size + align - 1) & ~(align - 1);
  void* p = nullptr;
  if (posix_memalign(&p, align, rounded == 0 ? align : rounded) != 0) {
    return nullptr;
  }
  std::memset(p, 0, rounded == 0 ? align : rounded);
  ++st->live;
  return p;
}

PcmStatus mock_protect(void* ctx, void* base, size_t size, uint32_t prot) {
  PalState* st = static_cast<PalState*>(ctx);
  ++st->protect_calls;
  if (base == nullptr || size == 0 || (size % st->page_size) != 0 ||
      (reinterpret_cast<uintptr_t>(base) % st->page_size) != 0) {
    st->bad_protect_call = true;
  }
  if ((prot & 2u) != 0 && (prot & 4u) != 0) {
    st->bad_protect_call = true;
  }
  if ((prot & ~7u) != 0 || prot == 0) {
    st->bad_protect_call = true;
  }
  return PcmStatus::Ok;
}

void mock_unmap(void* ctx, void* base, size_t size) {
  PalState* st = static_cast<PalState*>(ctx);
  ++st->unmap_calls;
  if (base == nullptr || size == 0) {
    st->bad_unmap_call = true;
  }
  --st->live;
  std::free(base);
}

struct ResolverState {
  uint64_t next_addr = 0x700000000000ULL;
  int calls = 0;
  bool duplicate_zero = false;
};

PcmStatus mock_resolve(void* ctx, const char* key, uint64_t* out_addr) {
  ResolverState* st = static_cast<ResolverState*>(ctx);
  ++st->calls;
  if (key == nullptr || key[0] == '\0' || out_addr == nullptr) {
    return PcmStatus::ResolverFailed;
  }
  if (st->duplicate_zero) {
    *out_addr = 0;
    return PcmStatus::Ok;
  }
  *out_addr = st->next_addr;
  st->next_addr += 0x40;
  return PcmStatus::Ok;
}

pcm::PcmMemoryOps make_ops(PalState* st) {
  pcm::PcmMemoryOps ops{};
  ops.map = &mock_map;
  ops.protect = &mock_protect;
  ops.unmap = &mock_unmap;
  ops.page_size = st->page_size;
  return ops;
}

// Try mapping every image in a parsed package, verifying cleanup invariants.
void map_all_and_check(const std::vector<uint8_t>& bytes,
                       const pcm::PcmPackage& pkg) {
  for (size_t i = 0; i < pkg.images.size(); ++i) {
    PalState pal;
    ResolverState res;
    pcm::PcmMemoryOps ops = make_ops(&pal);
    pcm::PcmLoadedImage out;
    std::string err;
    const PcmStatus st = pcm::map_image(pkg, i, ops, &pal, &mock_resolve, &res,
                                        out, &err);
    if (st == PcmStatus::Ok) {
      CHECK(out.base != 0);
      CHECK(out.size == pkg.images[i].image_size);
      CHECK(pal.live == 1);
      CHECK(pal.map_calls == 1);
      CHECK(!pal.bad_protect_call);
      const pcm::PcmLoadedImage copy = out;
      CHECK_STATUS(pcm::unmap_image(copy, ops, &pal), PcmStatus::Ok);
      CHECK(pal.live == 0);
      CHECK(pal.unmap_calls == 1);
      CHECK(!pal.bad_unmap_call);
    } else {
      CHECK(st != PcmStatus::Internal);
      CHECK(out_is_zero(out));
      CHECK(pal.map_calls == pal.unmap_calls);
      CHECK(pal.live == 0);
      CHECK(!pal.bad_protect_call);
      CHECK(!pal.bad_unmap_call);
    }
    // pkg.data still points to the caller buffer; mapping must not alter it.
    CHECK(out_is_zero(out) || pkg.data == bytes.data());
  }
}

// ---------------------------------------------------------------------------
// Test 1: random mutations of a valid package.

void test_mutate_good(const std::vector<uint8_t>& good) {
  Rng rng(0xC0FFEE1234567890ULL);
  int parse_ok = 0;
  int map_ok = 0;
  int parse_err = 0;

  for (int iter = 0; iter < 3000; ++iter) {
    std::vector<uint8_t> data = good;
    const int ops = 1 + static_cast<int>(rng.range(8));
    for (int op = 0; op < ops; ++op) {
      if (data.empty()) {
        data.push_back(rng.byte());
        continue;
      }
      switch (rng.range(6)) {
        case 0: {  // bit flip
          const size_t pos = static_cast<size_t>(rng.range(data.size()));
          data[pos] ^= static_cast<uint8_t>(1u << rng.range(8));
          break;
        }
        case 1: {  // random byte
          const size_t pos = static_cast<size_t>(rng.range(data.size()));
          data[pos] = rng.byte();
          break;
        }
        case 2: {  // truncate
          const size_t len = static_cast<size_t>(rng.range(data.size() + 1));
          data.resize(len);
          break;
        }
        case 3: {  // insert byte
          const size_t pos = static_cast<size_t>(rng.range(data.size() + 1));
          data.insert(data.begin() + static_cast<std::ptrdiff_t>(pos),
                      rng.byte());
          break;
        }
        case 4: {  // delete byte
          const size_t pos = static_cast<size_t>(rng.range(data.size()));
          data.erase(data.begin() + static_cast<std::ptrdiff_t>(pos));
          break;
        }
        default: {  // zero a small span
          const size_t pos = static_cast<size_t>(rng.range(data.size()));
          const size_t span = static_cast<size_t>(rng.range(32)) + 1;
          const size_t end =
              pos + span < data.size() ? pos + span : data.size();
          std::memset(data.data() + pos, 0, end - pos);
          break;
        }
      }
    }

    pcm::PcmPackage pkg;
    std::string err;
    const PcmStatus st = pcm::parse_package(
        data.empty() ? nullptr : data.data(), data.size(), pkg, &err);
    if (st == PcmStatus::Ok) {
      ++parse_ok;
      CHECK(pkg.data == data.data() || data.empty());
      CHECK(pkg.size == data.size());
      CHECK(pkg.images.size() <= pcm::kMaxImages);
      CHECK(pkg.files.size() <= pcm::kMaxFiles);
      CHECK_STATUS(pcm::verify_package(data.data(), data.size(), pkg, &err),
                   PcmStatus::Ok);
      map_all_and_check(data, pkg);
      for (const pcm::PcmImage& img : pkg.images) {
        if (img.loadable) {
          ++map_ok;
        }
      }
    } else {
      ++parse_err;
      CHECK(st != PcmStatus::Internal);
      CHECK(package_is_cleared(pkg));
    }
  }
  CHECK(parse_ok > 0);
  CHECK(parse_err > 0);
  std::printf("fuzz mutate_good: good=%d bad=%d map_attempts=%d\n", parse_ok,
              parse_err, map_ok);
}

// ---------------------------------------------------------------------------
// Test 2: random raw buffers.

void test_random_buffers() {
  Rng rng(0x1234ABCD9876FEDCULL);
  const uint8_t dummy = 0;
  int ok = 0;
  int rejected = 0;

  for (int iter = 0; iter < 1500; ++iter) {
    const size_t size = static_cast<size_t>(rng.range(4097));
    std::vector<uint8_t> buf(size);
    for (size_t i = 0; i < size; ++i) {
      buf[i] = rng.byte();
    }
    if ((rng.range(4) == 0) && size >= 8) {
      std::memcpy(buf.data(), "RSPCMOD1", 8);
      if (size >= 24) {
        put_u32(buf.data() + 8, 1);
        put_u32(buf.data() + 12, 80);
        put_u64(buf.data() + 16, size);
      }
      if (size >= 40) {
        put_u64(buf.data() + 24, 80);
        put_u64(buf.data() + 32, static_cast<uint64_t>(rng.range(size + 1)));
      }
    }
    pcm::PcmPackage pkg;
    const uint8_t* ptr = buf.empty() ? &dummy : buf.data();
    const PcmStatus st = pcm::parse_package(ptr, buf.size(), pkg, nullptr);
    if (st == PcmStatus::Ok) {
      ++ok;
      CHECK(pkg.data == ptr);
      CHECK_STATUS(pcm::verify_package(ptr, buf.size(), pkg, nullptr),
                   PcmStatus::Ok);
      map_all_and_check(buf, pkg);
    } else {
      ++rejected;
      CHECK(st != PcmStatus::Internal);
      CHECK(package_is_cleared(pkg));
    }
  }
  CHECK(rejected > 1000);
  std::printf("fuzz random_buffers: ok=%d rejected=%d\n", ok, rejected);
}

// ---------------------------------------------------------------------------
// Test 3: structured manifest mutations with recomputed CRC/SHA.

std::vector<uint8_t> make_minimal_package(const std::string& manifest) {
  const uint64_t msize = manifest.size();
  const uint64_t total = pcm::kHeaderSize + msize;
  std::vector<uint8_t> pkg(static_cast<size_t>(total), 0);
  std::memcpy(pkg.data(), pcm::kMagic, 8);
  put_u32(pkg.data() + 8, pcm::kFormatVersion);
  put_u32(pkg.data() + 12, pcm::kHeaderSize);
  put_u64(pkg.data() + 16, total);
  put_u64(pkg.data() + 24, pcm::kManifestOffset);
  put_u64(pkg.data() + 32, msize);
  const uint32_t crc = pcm::pcm_crc32(
      reinterpret_cast<const uint8_t*>(manifest.data()), manifest.size());
  put_u32(pkg.data() + 40, crc);
  put_u32(pkg.data() + 44, 0);
  const pcm::PcmSha256Digest sha = pcm::pcm_sha256(
      reinterpret_cast<const uint8_t*>(manifest.data()), manifest.size());
  std::memcpy(pkg.data() + 48, sha.bytes, 32);
  std::memcpy(pkg.data() + pcm::kManifestOffset, manifest.data(),
              manifest.size());
  return pkg;
}

void test_manifest_mutations() {
  const std::string base =
      "{\"files\":[],\"format\":\"rs-pcmod/1\",\"generator\":\"rs-pcmod "
      "0.1.0\",\"id\":\"fz\",\"images\":[],\"name\":\"Fuzz\"}";
  const std::vector<uint8_t> valid = make_minimal_package(base);
  {
    pcm::PcmPackage pkg;
    CHECK_STATUS(pcm::parse_package(valid.data(), valid.size(), pkg, nullptr),
                 PcmStatus::Ok);
  }

  Rng rng(0xFEEDFACE55AA55AAULL);
  int ok = 0;
  int rejected = 0;
  for (int iter = 0; iter < 400; ++iter) {
    std::string m = base;
    const int ops = 1 + static_cast<int>(rng.range(3));
    for (int op = 0; op < ops; ++op) {
      if (m.empty()) {
        m.push_back(static_cast<char>(0x20 + rng.range(95)));
        continue;
      }
      switch (rng.range(7)) {
        case 0: {  // delete one byte
          m.erase(m.begin() + static_cast<std::ptrdiff_t>(rng.range(m.size())));
          break;
        }
        case 1: {  // insert a printable byte
          const char c = static_cast<char>(0x20 + rng.range(95));
          m.insert(m.begin() + static_cast<std::ptrdiff_t>(
                                   rng.range(m.size() + 1)),
                   c);
          break;
        }
        case 2: {  // replace a byte
          m[rng.range(m.size())] = static_cast<char>(0x20 + rng.range(95));
          break;
        }
        case 3: {  // duplicate a short snippet
          const size_t pos = static_cast<size_t>(rng.range(m.size()));
          const size_t len = 1 + static_cast<size_t>(rng.range(8));
          const std::string snip = m.substr(pos, len);
          const size_t at = static_cast<size_t>(rng.range(m.size() + 1));
          m.insert(at, snip);
          break;
        }
        case 4: {  // truncate
          m.resize(static_cast<size_t>(rng.range(m.size() + 1)));
          break;
        }
        case 5: {  // append garbage
          const size_t n = 1 + static_cast<size_t>(rng.range(6));
          for (size_t i = 0; i < n; ++i) {
            m.push_back(static_cast<char>(0x20 + rng.range(95)));
          }
          break;
        }
        default: {  // flip a digit or quote
          const size_t pos = static_cast<size_t>(rng.range(m.size()));
          const char opts[] = {'0', '1', '9', '"', '}', '{', ',', ':'};
          m[pos] = opts[rng.range(sizeof(opts))];
          break;
        }
      }
    }
    const std::vector<uint8_t> pkg_bytes = make_minimal_package(m);
    pcm::PcmPackage pkg;
    const PcmStatus st =
        pcm::parse_package(pkg_bytes.data(), pkg_bytes.size(), pkg, nullptr);
    if (st == PcmStatus::Ok) {
      ++ok;
      CHECK_STATUS(pcm::verify_package(pkg_bytes.data(), pkg_bytes.size(), pkg,
                                       nullptr),
                   PcmStatus::Ok);
    } else {
      ++rejected;
      CHECK(st != PcmStatus::Internal);
      CHECK(package_is_cleared(pkg));
    }
  }
  CHECK(ok > 0);
  CHECK(rejected > 100);
  std::printf("fuzz manifest_mutations: ok=%d rejected=%d\n", ok, rejected);
}

// ---------------------------------------------------------------------------
// Test 4: direct API misuse and failure injection.

void test_api_misuse(const std::vector<uint8_t>& good) {
  pcm::PcmPackage pkg;
  std::string err;
  CHECK_STATUS(pcm::parse_package(nullptr, 0, pkg, &err),
               PcmStatus::NullArgument);
  CHECK(package_is_cleared(pkg));
  CHECK_STATUS(pcm::parse_package(nullptr, 100, pkg, &err),
               PcmStatus::NullArgument);
  CHECK_STATUS(pcm::parse_package(good.data(), 0, pkg, &err),
               PcmStatus::BadMagic);
  CHECK(package_is_cleared(pkg));
  CHECK(pcm::parse_package(good.data(), good.size(), pkg, &err) ==
        PcmStatus::Ok);

  // An oversized claimed package size must fail before any read.
  CHECK_STATUS(pcm::parse_package(
                   good.data(), static_cast<size_t>(pcm::kMaxPackageBytes + 1),
                   pkg, &err),
               PcmStatus::BadLimit);
  CHECK(package_is_cleared(pkg));

  // Re-parse for the remaining checks.
  CHECK(pcm::parse_package(good.data(), good.size(), pkg, &err) ==
        PcmStatus::Ok);
  CHECK(pkg.images.size() == 1);
  if (pkg.images.size() != 1) {
    return;
  }

  // verify_package null and bad bounds.
  CHECK_STATUS(pcm::verify_package(nullptr, 0, pkg, &err),
               PcmStatus::NullArgument);
  CHECK_STATUS(pcm::verify_package(good.data(), 0, pkg, &err),
               PcmStatus::BadBlobBounds);

  // map_image argument validation.
  PalState pal;
  ResolverState res;
  pcm::PcmMemoryOps ops = make_ops(&pal);
  pcm::PcmLoadedImage out;

  pcm::PcmMemoryOps no_map = ops;
  no_map.map = nullptr;
  CHECK_STATUS(pcm::map_image(pkg, 0, no_map, &pal, &mock_resolve, &res, out,
                              &err),
               PcmStatus::NullArgument);
  pcm::PcmMemoryOps no_protect = ops;
  no_protect.protect = nullptr;
  CHECK_STATUS(pcm::map_image(pkg, 0, no_protect, &pal, &mock_resolve, &res,
                              out, &err),
               PcmStatus::NullArgument);
  pcm::PcmMemoryOps no_unmap = ops;
  no_unmap.unmap = nullptr;
  CHECK_STATUS(pcm::map_image(pkg, 0, no_unmap, &pal, &mock_resolve, &res, out,
                              &err),
               PcmStatus::NullArgument);
  pcm::PcmMemoryOps bad_page = ops;
  bad_page.page_size = 3000;
  CHECK_STATUS(pcm::map_image(pkg, 0, bad_page, &pal, &mock_resolve, &res, out,
                              &err),
               PcmStatus::NullArgument);
  bad_page.page_size = 0;
  CHECK_STATUS(pcm::map_image(pkg, 0, bad_page, &pal, &mock_resolve, &res, out,
                              &err),
               PcmStatus::NullArgument);
  CHECK_STATUS(pcm::map_image(pkg, 0, ops, &pal, nullptr, &res, out, &err),
               PcmStatus::NullArgument);
  CHECK_STATUS(pcm::map_image(pkg, 99, ops, &pal, &mock_resolve, &res, out,
                              &err),
               PcmStatus::NullArgument);
  CHECK(pal.map_calls == 0);

  // PAL map failure -> OutOfMemory, no unmap, out zeroed.
  pal.fail_map = true;
  CHECK_STATUS(pcm::map_image(pkg, 0, ops, &pal, &mock_resolve, &res, out,
                              &err),
               PcmStatus::OutOfMemory);
  CHECK(out_is_zero(out));
  CHECK(pal.map_calls == 1);
  CHECK(pal.unmap_calls == 0);
  pal.fail_map = false;
  pal.map_calls = 0;
  pal.unmap_calls = 0;

  // Resolver returning a zero address -> ResolverFailed, memory released.
  res.duplicate_zero = true;
  CHECK_STATUS(pcm::map_image(pkg, 0, ops, &pal, &mock_resolve, &res, out,
                              &err),
               PcmStatus::ResolverFailed);
  CHECK(out_is_zero(out));
  CHECK(pal.live == 0);
  CHECK(pal.map_calls == pal.unmap_calls);
  res.duplicate_zero = false;

  // unmap_image argument checks.
  pcm::PcmLoadedImage zero;
  CHECK_STATUS(pcm::unmap_image(zero, ops, &pal), PcmStatus::NullArgument);
  pcm::PcmMemoryOps no_unmap_ops = ops;
  no_unmap_ops.unmap = nullptr;
  CHECK_STATUS(pcm::unmap_image(zero, no_unmap_ops, &pal),
               PcmStatus::NullArgument);

  // A copy of the parsed package with tampered fields fails before mapping.
  {
    pcm::PcmPackage bad = pkg;
    bad.images[0].relocs.push_back(bad.images[0].image_size - 4);
    const int before = pal.map_calls;
    CHECK_STATUS(pcm::map_image(bad, 0, ops, &pal, &mock_resolve, &res, out,
                                &err),
                 PcmStatus::BadReloc);
    CHECK(pal.map_calls == before);
  }
  {
    pcm::PcmPackage bad = pkg;
    bad.images[0].blob.sha256[0] ^= 0x01;
    const int before = pal.map_calls;
    CHECK_STATUS(pcm::map_image(bad, 0, ops, &pal, &mock_resolve, &res, out,
                                &err),
                 PcmStatus::BadBlobHash);
    CHECK(pal.map_calls == before);
  }
  {
    pcm::PcmPackage bad = pkg;
    bad.images[0].loadable = false;
    const int before = pal.map_calls;
    CHECK_STATUS(pcm::map_image(bad, 0, ops, &pal, &mock_resolve, &res, out,
                                &err),
                 PcmStatus::NotLoadable);
    CHECK(pal.map_calls == before);
  }
  CHECK(pal.live == 0);
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: test_fuzz FIXTURE_DIR\n");
    return 2;
  }
  const std::string dir = argv[1];
  const std::vector<uint8_t> good = read_file(dir + "/good.pcm");
  if (good.empty()) {
    std::fprintf(stderr, "FAIL: cannot read %s/good.pcm\n", dir.c_str());
    return 1;
  }
  test_mutate_good(good);
  test_random_buffers();
  test_manifest_mutations();
  test_api_misuse(good);
  if (g_failures != 0) {
    std::fprintf(stderr, "FAIL test_fuzz (%d failures, %d checks)\n",
                 g_failures, g_checks);
    return 1;
  }
  std::printf("PASS test_fuzz (%d checks)\n", g_checks);
  return 0;
}
