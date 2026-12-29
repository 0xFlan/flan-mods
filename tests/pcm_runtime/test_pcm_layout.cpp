// Host tests for pcm::layout_image (pure image layout, no PAL, no execution).
// Uses fixture packages made by gen_fixture_pkg.py from synthetic PE images.

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <limits>
#include "pcm_exceptions.hpp"

#if PCM_HAS_EXCEPTIONS
#include <stdexcept>
#endif
#include <string>
#include <vector>

#include "pcm_layout.hpp"
#include "pcm_loader.hpp"
#include "pcm_package.hpp"
#include "pcm_status.hpp"

namespace {

using pcm::PcmStatus;

int g_checks = 0;
int g_failures = 0;

void check_impl(bool ok, const char* expr, int line) {
  ++g_checks;
  if (!ok) {
    ++g_failures;
    std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, line, expr);
  }
}

#define CHECK(cond) check_impl((cond), #cond, __LINE__)

#define CHECK_STATUS(expr, want)                                               \
  do {                                                                         \
    ++g_checks;                                                                \
    const pcm::PcmStatus st__ = (expr);                                        \
    if (st__ != (want)) {                                                      \
      ++g_failures;                                                            \
      std::fprintf(stderr, "FAIL %s:%d: %s -> %s, want %s\n", __FILE__,       \
                   __LINE__, #expr, pcm::pcm_status_name(st__),                \
                   pcm::pcm_status_name(want));                                \
    }                                                                          \
  } while (0)

std::vector<uint8_t> read_file(const std::string& path) {
  std::ifstream in(path, std::ios::binary);
  if (!in) {
    return {};
  }
  return std::vector<uint8_t>((std::istreambuf_iterator<char>(in)),
                              std::istreambuf_iterator<char>());
}

uint64_t get_u64(const uint8_t* p) {
  uint64_t v = 0;
  std::memcpy(&v, p, sizeof(v));
  return v;
}

void put_u64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
  std::memcpy(b.data() + off, &v, sizeof(v));
}

bool prepared_is_cleared(const pcm::PcmPreparedImage& p) {
  return p.target_base == 0 && p.size == 0 && p.page_size == 0 &&
         p.entry_rva == 0 && !p.has_entry && p.bytes.empty() &&
         p.protections.empty() && p.tls_callbacks.empty();
}

pcm::PcmPreparedImage stale_prepared() {
  pcm::PcmPreparedImage p;
  p.target_base = 0x12345000ULL;
  p.size = 0x3000u;
  p.page_size = 4096u;
  p.entry_rva = 0x1000u;
  p.has_entry = true;
  p.bytes.assign(16u, 0xAAu);
  p.protections.push_back(pcm::PcmProtectionRun{0u, 0x3000u, 1u});
  p.tls_callbacks.push_back(0x1000u);
  return p;
}

// ---------------------------------------------------------------------------
// Mock resolver.

struct ResolveState {
  std::vector<std::string> keys;
  uint64_t next_address = 0x700000001000ULL;
  bool return_unknown = false;
  bool return_zero = false;
  bool return_error = false;
};

PcmStatus mock_resolve(void* ctx, const char* key, uint64_t* out_addr) {
  ResolveState* st = static_cast<ResolveState*>(ctx);
  if (st == nullptr || key == nullptr || out_addr == nullptr) {
    return PcmStatus::NullArgument;
  }
  st->keys.emplace_back(key);
  if (st->return_unknown) {
    return PcmStatus::UnknownImport;
  }
  if (st->return_error) {
    return PcmStatus::IoError;
  }
  if (st->return_zero) {
    *out_addr = 0;
    return PcmStatus::Ok;
  }
  *out_addr = st->next_address;
  st->next_address += 0x100u;
  return PcmStatus::Ok;
}

#if PCM_HAS_EXCEPTIONS
struct ThrowState {
  int calls = 0;
};

PcmStatus throwing_resolve(void* ctx, const char* key, uint64_t* out_addr) {
  (void)key;
  (void)out_addr;
  if (ctx != nullptr) {
    static_cast<ThrowState*>(ctx)->calls++;
  }
  throw std::runtime_error("resolver threw");
}
#endif

// ---------------------------------------------------------------------------
// Fixed-address mock PAL used for parity with map_image.

struct FixedPal {
  uint8_t* buffer = nullptr;
  size_t capacity = 0;
  size_t mapped_size = 0;
  uint64_t base = 0;
  int map_calls = 0;
  int protect_calls = 0;
  int unmap_calls = 0;
  bool bad_call = false;
  struct Run {
    uint32_t offset;
    uint32_t size;
    uint32_t protection;
  };
  std::vector<Run> runs;

  FixedPal() = default;
  FixedPal(const FixedPal&) = delete;
  FixedPal& operator=(const FixedPal&) = delete;
  ~FixedPal() { std::free(buffer); }

  bool init(uint32_t page_size, size_t bytes) {
    void* p = nullptr;
    if (posix_memalign(&p, page_size, bytes) != 0) {
      return false;
    }
    std::memset(p, 0, bytes);
    buffer = static_cast<uint8_t*>(p);
    capacity = bytes;
    base = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(buffer));
    return true;
  }
};

void* fixed_map(void* ctx, size_t size) {
  FixedPal* pal = static_cast<FixedPal*>(ctx);
  ++pal->map_calls;
  if (size == 0 || size > pal->capacity) {
    pal->bad_call = true;
    return nullptr;
  }
  pal->mapped_size = size;
  return pal->buffer;
}

PcmStatus fixed_protect(void* ctx, void* base, size_t size, uint32_t prot) {
  FixedPal* pal = static_cast<FixedPal*>(ctx);
  ++pal->protect_calls;
  const uint64_t addr = static_cast<uint64_t>(reinterpret_cast<uintptr_t>(base));
  const uint64_t end = addr + size;
  if (base == nullptr || size == 0 || (size % 4096u) != 0 ||
      (addr % 4096u) != 0 || addr < pal->base ||
      end > pal->base + pal->capacity ||
      (prot == 0) || (prot & ~7u) != 0 ||
      ((prot & 2u) != 0 && (prot & 4u) != 0)) {
    pal->bad_call = true;
    return PcmStatus::NullArgument;
  }
  FixedPal::Run run;
  run.offset = static_cast<uint32_t>(addr - pal->base);
  run.size = static_cast<uint32_t>(size);
  run.protection = prot;
  pal->runs.push_back(run);
  return PcmStatus::Ok;
}

void fixed_unmap(void* ctx, void* base, size_t size) {
  FixedPal* pal = static_cast<FixedPal*>(ctx);
  ++pal->unmap_calls;
  if (base != pal->buffer || size != pal->mapped_size) {
    pal->bad_call = true;
  }
}

// ---------------------------------------------------------------------------
// Tests.

void test_layout_good(const pcm::PcmPackage& pkg) {
  CHECK(pkg.images.size() == 1);
  if (pkg.images.size() != 1) {
    return;
  }
  const pcm::PcmImage& image = pkg.images[0];
  const uint8_t* blob =
      pkg.data + static_cast<size_t>(image.blob.offset);
  const uint64_t target = 0x700000000000ULL;
  const uint32_t page_size = 4096u;

  pcm::PcmPreparedImage prep;
  ResolveState res;
  std::string err = "stale";
  CHECK_STATUS(pcm::layout_image(pkg, 0, target, page_size, &mock_resolve,
                                 &res, prep, &err),
               PcmStatus::Ok);
  CHECK(err.empty());
  CHECK(prep.target_base == target);
  CHECK(prep.size == 0x3000u);
  CHECK(prep.page_size == page_size);
  CHECK(prep.entry_rva == 0x1000u);
  CHECK(prep.has_entry);
  CHECK(prep.bytes.size() == 0x3000u);
  CHECK(prep.tls_callbacks.size() == 1 && prep.tls_callbacks[0] == 0x1000u);

  CHECK(res.keys.size() == 2);
  if (res.keys.size() == 2) {
    CHECK(res.keys[0] == "kernel32!VirtualAlloc");
    CHECK(res.keys[1] == "kernel32!GetLastError");
  }

  std::vector<uint8_t> expected(blob, blob + image.image_size);
  const uint64_t delta = target - image.preferred_base;
  for (const uint32_t rva : image.relocs) {
    put_u64(expected, rva, get_u64(blob + rva) + delta);
  }
  uint64_t address = 0x700000001000ULL;
  for (const pcm::PcmImport& imp : image.imports) {
    put_u64(expected, imp.iat_rva, address);
    address += 0x100u;
  }
  CHECK(prep.bytes == expected);
  CHECK(get_u64(prep.bytes.data() + 0x2800u) == target + 0x1000u);
  CHECK(get_u64(prep.bytes.data() + 0x2808u) == target + 0x1000u);
  CHECK(get_u64(prep.bytes.data() + 8328u) == 0x700000001000ULL);
  CHECK(get_u64(prep.bytes.data() + 8336u) == 0x700000001100ULL);
  CHECK(prep.bytes[0x1000u] == 0xC3u);

  CHECK(prep.protections.size() == 3);
  if (prep.protections.size() == 3) {
    CHECK(prep.protections[0].offset == 0u);
    CHECK(prep.protections[0].size == 4096u);
    CHECK(prep.protections[0].protection == 1u);
    CHECK(prep.protections[1].offset == 4096u);
    CHECK(prep.protections[1].size == 4096u);
    CHECK(prep.protections[1].protection == 5u);
    CHECK(prep.protections[2].offset == 8192u);
    CHECK(prep.protections[2].size == 4096u);
    CHECK(prep.protections[2].protection == 3u);
  }

  // Target equal to the preferred base: delta is zero.
  {
    pcm::PcmPreparedImage same;
    ResolveState r2;
    CHECK_STATUS(pcm::layout_image(pkg, 0, image.preferred_base, page_size,
                                   &mock_resolve, &r2, same),
                 PcmStatus::Ok);
    CHECK(get_u64(same.bytes.data() + 0x2800u) ==
          image.preferred_base + 0x1000u);
  }

  // Larger page size merges pages: 8 KiB pages give RX then RW.
  {
    pcm::PcmPreparedImage big;
    ResolveState r3;
    CHECK_STATUS(pcm::layout_image(pkg, 0, target, 8192u, &mock_resolve, &r3,
                                   big),
                 PcmStatus::Ok);
    CHECK(big.protections.size() == 2);
    if (big.protections.size() == 2) {
      CHECK(big.protections[0].offset == 0u);
      CHECK(big.protections[0].size == 8192u);
      CHECK(big.protections[0].protection == 5u);
      CHECK(big.protections[1].offset == 8192u);
      CHECK(big.protections[1].size == 8192u);
      CHECK(big.protections[1].protection == 3u);
    }
  }

  // 16 KiB pages put a writable section on the executable page: refuse.
  {
    pcm::PcmPreparedImage bad = stale_prepared();
    ResolveState r4;
    std::string bad_err;
    CHECK_STATUS(pcm::layout_image(pkg, 0, target, 16384u, &mock_resolve, &r4,
                                   bad, &bad_err),
                 PcmStatus::WxSection);
    CHECK(prepared_is_cleared(bad));
    CHECK(!bad_err.empty());
    CHECK(r4.keys.empty());
  }
}

void test_partial_tail(const pcm::PcmPackage& pkg) {
  CHECK(pkg.images.size() == 1);
  if (pkg.images.size() != 1) {
    return;
  }
  const uint64_t target = 0x700000000000ULL;
  pcm::PcmPreparedImage prep;
  ResolveState res;
  std::string err = "stale";
  CHECK_STATUS(pcm::layout_image(pkg, 0, target, 4096u, &mock_resolve, &res,
                                 prep, &err),
               PcmStatus::Ok);
  CHECK(err.empty());
  CHECK(res.keys.empty());
  CHECK(prep.target_base == target);
  CHECK(prep.size == 0x2801u);
  CHECK(prep.bytes.size() == 0x2801u);
  CHECK(prep.entry_rva == 0x100u);
  CHECK(prep.has_entry);

  const pcm::PcmImage& image = pkg.images[0];
  const uint8_t* blob = pkg.data + static_cast<size_t>(image.blob.offset);
  CHECK(prep.bytes == std::vector<uint8_t>(blob, blob + 0x2801u));

  // The final 0x801-byte tail rounds to one 4096-byte page. It shares the
  // writable page before it, so both pages merge into one RW run.
  CHECK(prep.protections.size() == 2);
  if (prep.protections.size() == 2) {
    CHECK(prep.protections[0].offset == 0u);
    CHECK(prep.protections[0].size == 0x1000u);
    CHECK(prep.protections[0].protection == 5u);
    CHECK(prep.protections[1].offset == 0x1000u);
    CHECK(prep.protections[1].size == 0x2000u);
    CHECK(prep.protections[1].protection == 3u);
  }
  uint64_t covered = 0;
  uint64_t next_offset = 0;
  for (const pcm::PcmProtectionRun& run : prep.protections) {
    CHECK(run.offset == next_offset);
    CHECK((run.offset % 4096u) == 0u);
    CHECK((run.size % 4096u) == 0u);
    CHECK((run.protection & 2u) == 0u || (run.protection & 4u) == 0u);
    next_offset = static_cast<uint64_t>(run.offset) + run.size;
    covered += run.size;
  }
  CHECK(covered == 0x3000u);
}

void test_no_entry_fixture(const pcm::PcmPackage& pkg) {
  CHECK(pkg.images.size() == 1);
  if (pkg.images.size() != 1) {
    return;
  }
  pcm::PcmPreparedImage prep;
  ResolveState res;
  CHECK_STATUS(pcm::layout_image(pkg, 0, 0x40000000ULL, 4096u, &mock_resolve,
                                 &res, prep),
               PcmStatus::Ok);
  CHECK(prep.target_base == 0x40000000ULL);
  CHECK(prep.size == 0x2000u);
  CHECK(prep.entry_rva == 0u);
  CHECK(!prep.has_entry);
  CHECK(prep.tls_callbacks.empty());
  CHECK(res.keys.empty());
  CHECK(prep.protections.size() == 1);
  if (prep.protections.size() == 1) {
    CHECK(prep.protections[0].offset == 0u);
    CHECK(prep.protections[0].size == 0x2000u);
    CHECK(prep.protections[0].protection == 5u);
  }
}

void test_arguments_and_overflow(const pcm::PcmPackage& pkg) {
  const uint64_t target = 0x700000000000ULL;
  const uint64_t top_overflow = std::numeric_limits<uint64_t>::max() - 0xfffULL;
  const uint64_t top_fits = std::numeric_limits<uint64_t>::max() - 0x3fffULL;

  {
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(pkg, 0, target, 3000u, &mock_resolve, &res,
                                   out),
                 PcmStatus::NullArgument);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(pkg, 0, target, 0u, &mock_resolve, &res,
                                   out),
                 PcmStatus::NullArgument);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    // A page size above 4096 that is not a power of two is refused too.
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    std::string err;
    CHECK_STATUS(pcm::layout_image(pkg, 0, target, 6000u, &mock_resolve, &res,
                                   out, &err),
                 PcmStatus::NullArgument);
    CHECK(prepared_is_cleared(out));
    CHECK(!err.empty());
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(pkg, 0, 0u, 4096u, &mock_resolve, &res,
                                   out),
                 PcmStatus::NullArgument);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(pkg, 0, target + 1u, 4096u, &mock_resolve,
                                   &res, out),
                 PcmStatus::NullArgument);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(pkg, 0, target, 4096u, nullptr, &res, out),
                 PcmStatus::NullArgument);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(pkg, 1, target, 4096u, &mock_resolve, &res,
                                   out),
                 PcmStatus::NullArgument);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPackage no_data = pkg;
    no_data.data = nullptr;
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(no_data, 0, target, 4096u, &mock_resolve,
                                   &res, out),
                 PcmStatus::NullArgument);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    // The 0x3000-byte image no longer fits at the very top of the address
    // space: fail before calling the resolver.
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    std::string err;
    CHECK_STATUS(pcm::layout_image(pkg, 0, top_overflow, 4096u, &mock_resolve,
                                   &res, out, &err),
                 PcmStatus::BadLimit);
    CHECK(prepared_is_cleared(out));
    CHECK(!err.empty());
    CHECK(res.keys.empty());
  }
  {
    // A page-aligned base whose range ends exactly at 2^64 also overflows.
    const uint64_t exact_overflow =
        std::numeric_limits<uint64_t>::max() - 0x2fffULL;
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(pkg, 0, exact_overflow, 4096u,
                                   &mock_resolve, &res, out),
                 PcmStatus::BadLimit);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    // The highest base that still fits works; relocation uses unsigned wrap.
    pcm::PcmPreparedImage out;
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(pkg, 0, top_fits, 4096u, &mock_resolve,
                                   &res, out),
                 PcmStatus::Ok);
    CHECK(out.target_base == top_fits);
    CHECK(get_u64(out.bytes.data() + 0x2800u) == top_fits + 0x1000u);
  }
}

void test_validation_and_clearing(const pcm::PcmPackage& pkg,
                                  const pcm::PcmPackage& gap_pkg) {
  const uint64_t target = 0x700000000000ULL;
  const uint32_t page_size = 4096u;

  {
    pcm::PcmPackage bad = pkg;
    bad.images[0].blob.sha256[0] ^= 1u;
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    std::string err;
    CHECK_STATUS(pcm::layout_image(bad, 0, target, page_size, &mock_resolve,
                                   &res, out, &err),
                 PcmStatus::BadBlobHash);
    CHECK(prepared_is_cleared(out));
    CHECK(!err.empty());
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPackage bad = pkg;
    bad.images[0].blob.offset = bad.size - 10u;
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(bad, 0, target, page_size, &mock_resolve,
                                   &res, out),
                 PcmStatus::BadBlobBounds);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPackage bad = pkg;
    bad.images[0].relocs.push_back(bad.images[0].image_size - 4u);
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(bad, 0, target, page_size, &mock_resolve,
                                   &res, out),
                 PcmStatus::BadReloc);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPackage bad = pkg;
    bad.images[0].imports[0].covered = false;
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(bad, 0, target, page_size, &mock_resolve,
                                   &res, out),
                 PcmStatus::NotLoadable);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPackage bad = pkg;
    bad.images[0].has_entry = false;
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(bad, 0, target, page_size, &mock_resolve,
                                   &res, out),
                 PcmStatus::ManifestSchema);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPackage bad = pkg;
    bad.images[0].tls_callbacks.push_back(bad.images[0].image_size);
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(bad, 0, target, page_size, &mock_resolve,
                                   &res, out),
                 PcmStatus::ManifestSchema);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPackage bad = pkg;
    bad.images[0].imports[0].iat_rva = bad.images[0].image_size - 4u;
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(bad, 0, target, page_size, &mock_resolve,
                                   &res, out),
                 PcmStatus::ManifestSchema);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPackage bad = pkg;
    pcm::PcmSection wx;
    wx.rva = 0x1200u;
    wx.vsize = 0x200u;
    wx.flags = 3u;  // R | W on the page that already has R | X
    bad.images[0].sections.push_back(wx);
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(bad, 0, target, page_size, &mock_resolve,
                                   &res, out),
                 PcmStatus::WxSection);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    CHECK_STATUS(pcm::layout_image(gap_pkg, 0, target, page_size, &mock_resolve,
                                   &res, out),
                 PcmStatus::NotLoadable);
    CHECK(prepared_is_cleared(out));
    CHECK(res.keys.empty());
  }
}

void test_resolver_failures(const pcm::PcmPackage& pkg) {
  const uint64_t target = 0x700000000000ULL;
  {
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    res.return_unknown = true;
    std::string err;
    CHECK_STATUS(pcm::layout_image(pkg, 0, target, 4096u, &mock_resolve, &res,
                                   out, &err),
                 PcmStatus::UnknownImport);
    CHECK(prepared_is_cleared(out));
    CHECK(!err.empty());
    CHECK(res.keys.size() == 1 && res.keys[0] == "kernel32!VirtualAlloc");
  }
  {
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    res.return_zero = true;
    std::string err;
    CHECK_STATUS(pcm::layout_image(pkg, 0, target, 4096u, &mock_resolve, &res,
                                   out, &err),
                 PcmStatus::ResolverFailed);
    CHECK(prepared_is_cleared(out));
    CHECK(!err.empty());
    CHECK(res.keys.size() == 1 && res.keys[0] == "kernel32!VirtualAlloc");
  }
  {
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    res.return_error = true;
    std::string err;
    CHECK_STATUS(pcm::layout_image(pkg, 0, target, 4096u, &mock_resolve, &res,
                                   out, &err),
                 PcmStatus::ResolverFailed);
    CHECK(prepared_is_cleared(out));
    CHECK(!err.empty());
    CHECK(res.keys.size() == 1 && res.keys[0] == "kernel32!VirtualAlloc");
  }
#if PCM_HAS_EXCEPTIONS
  {
    // A C++ exception from the resolver is caught inside layout_image.
    pcm::PcmPreparedImage out = stale_prepared();
    ThrowState state;
    std::string err;
    CHECK_STATUS(pcm::layout_image(pkg, 0, target, 4096u, &throwing_resolve,
                                   &state, out, &err),
                 PcmStatus::Internal);
    CHECK(prepared_is_cleared(out));
    CHECK(!err.empty());
    CHECK(state.calls == 1);
  }
#endif
}

void test_large_page_alignment(const pcm::PcmPackage& pkg) {
  // negzero has one 0x2000-byte read/execute section and no imports.
  const uint64_t base = 0x700000004000ULL;  // 16 KiB aligned
  CHECK((base % 16384u) == 0u);
  {
    pcm::PcmPreparedImage out = stale_prepared();
    ResolveState res;
    std::string err;
    CHECK_STATUS(pcm::layout_image(pkg, 0, base + 0x1000u, 16384u,
                                   &mock_resolve, &res, out, &err),
                 PcmStatus::NullArgument);
    CHECK(prepared_is_cleared(out));
    CHECK(!err.empty());
    CHECK(res.keys.empty());
  }
  {
    pcm::PcmPreparedImage out;
    ResolveState res;
    std::string err = "stale";
    CHECK_STATUS(pcm::layout_image(pkg, 0, base, 16384u, &mock_resolve, &res,
                                   out, &err),
                 PcmStatus::Ok);
    CHECK(err.empty());
    CHECK(out.target_base == base);
    CHECK(out.size == 0x2000u);
    CHECK(out.page_size == 16384u);
    CHECK(out.bytes.size() == 0x2000u);
    CHECK(out.protections.size() == 1);
    if (out.protections.size() == 1) {
      CHECK(out.protections[0].offset == 0u);
      CHECK(out.protections[0].size == 16384u);
      CHECK(out.protections[0].protection == 5u);
    }
  }
}

void test_parity_with_map_image(const pcm::PcmPackage& pkg) {
  FixedPal pal;
  CHECK(pal.init(4096u, 0x3000u));
  if (pal.buffer == nullptr) {
    return;
  }
  CHECK((pal.base % 4096u) == 0u);

  pcm::PcmMemoryOps ops{};
  ops.map = &fixed_map;
  ops.protect = &fixed_protect;
  ops.unmap = &fixed_unmap;
  ops.page_size = 4096u;

  pcm::PcmLoadedImage loaded;
  ResolveState res_map;
  std::string map_err;
  CHECK_STATUS(pcm::map_image(pkg, 0, ops, &pal, &mock_resolve, &res_map,
                              loaded, &map_err),
               PcmStatus::Ok);
  CHECK(map_err.empty());
  CHECK(loaded.base == pal.base);
  CHECK(pal.map_calls == 1);
  CHECK(pal.protect_calls == 3);
  CHECK(pal.unmap_calls == 0);
  CHECK(!pal.bad_call);

  pcm::PcmPreparedImage prep;
  ResolveState res_layout;
  std::string layout_err = "stale";
  CHECK_STATUS(pcm::layout_image(pkg, 0, pal.base, 4096u, &mock_resolve,
                                 &res_layout, prep, &layout_err),
               PcmStatus::Ok);
  CHECK(layout_err.empty());
  CHECK(prep.target_base == loaded.base);
  CHECK(prep.size == loaded.size);
  CHECK(prep.page_size == loaded.page_size);
  CHECK(prep.entry_rva == loaded.entry_rva);
  CHECK(prep.has_entry == loaded.has_entry);
  CHECK(prep.tls_callbacks == loaded.tls_callbacks);
  CHECK(res_layout.keys == res_map.keys);

  CHECK(prep.bytes.size() == loaded.size);
  if (prep.bytes.size() == loaded.size) {
    CHECK(std::memcmp(pal.buffer, prep.bytes.data(), loaded.size) == 0);
  }
  CHECK(pal.runs.size() == prep.protections.size());
  if (pal.runs.size() == prep.protections.size()) {
    for (size_t i = 0; i < pal.runs.size(); ++i) {
      CHECK(pal.runs[i].offset == prep.protections[i].offset);
      CHECK(pal.runs[i].size == prep.protections[i].size);
      CHECK(pal.runs[i].protection == prep.protections[i].protection);
    }
  }

  CHECK_STATUS(pcm::unmap_image(loaded, ops, &pal), PcmStatus::Ok);
  CHECK(pal.unmap_calls == 1);
  CHECK(!pal.bad_call);
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: test_pcm_layout FIXTURE_DIR\n");
    return 2;
  }
  const std::string dir = argv[1];
  const std::vector<uint8_t> good = read_file(dir + "/good.pcm");
  const std::vector<uint8_t> tail = read_file(dir + "/tail.pcm");
  const std::vector<uint8_t> gap = read_file(dir + "/gap.pcm");
  const std::vector<uint8_t> negzero = read_file(dir + "/negzero.pcm");
  if (good.empty() || tail.empty() || gap.empty() || negzero.empty()) {
    std::fprintf(stderr, "missing fixture packages in %s\n", dir.c_str());
    return 2;
  }

  pcm::PcmPackage good_pkg;
  CHECK_STATUS(pcm::parse_package(good.data(), good.size(), good_pkg),
               PcmStatus::Ok);
  if (good_pkg.images.size() != 1) {
    std::fprintf(stderr, "FAIL good fixture did not yield one image\n");
    return 1;
  }
  pcm::PcmPackage tail_pkg;
  CHECK_STATUS(pcm::parse_package(tail.data(), tail.size(), tail_pkg),
               PcmStatus::Ok);
  pcm::PcmPackage gap_pkg;
  CHECK_STATUS(pcm::parse_package(gap.data(), gap.size(), gap_pkg),
               PcmStatus::Ok);
  pcm::PcmPackage negzero_pkg;
  CHECK_STATUS(pcm::parse_package(negzero.data(), negzero.size(), negzero_pkg),
               PcmStatus::Ok);

  test_layout_good(good_pkg);
  test_partial_tail(tail_pkg);
  test_no_entry_fixture(negzero_pkg);
  test_arguments_and_overflow(good_pkg);
  test_large_page_alignment(negzero_pkg);
  test_validation_and_clearing(good_pkg, gap_pkg);
  test_resolver_failures(good_pkg);
  test_parity_with_map_image(good_pkg);

  if (g_failures != 0) {
    std::fprintf(stderr, "FAIL test_pcm_layout (%d failures, %d checks)\n",
                 g_failures, g_checks);
    return 1;
  }
  std::printf("PASS test_pcm_layout (%d checks)\n", g_checks);
  return 0;
}
