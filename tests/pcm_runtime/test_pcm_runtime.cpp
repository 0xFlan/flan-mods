// Host tests for the rs-pcmod/1 C++ runtime core (package reader + loader).
// Uses fixture packages made by gen_fixture_pkg.py from synthetic PE images.
// No converted code is ever executed; PAL is a plain malloc/free mock.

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

void put_u32(std::vector<uint8_t>& b, size_t off, uint32_t v) {
  std::memcpy(b.data() + off, &v, sizeof(v));
}

void put_u64(std::vector<uint8_t>& b, size_t off, uint64_t v) {
  std::memcpy(b.data() + off, &v, sizeof(v));
}

void recompute_manifest_header(std::vector<uint8_t>& b) {
  const uint64_t msize = get_u64(b.data() + 32);
  const uint32_t crc =
      pcm::pcm_crc32(b.data() + pcm::kManifestOffset, static_cast<size_t>(msize));
  const pcm::PcmSha256Digest sha =
      pcm::pcm_sha256(b.data() + pcm::kManifestOffset, static_cast<size_t>(msize));
  std::memcpy(b.data() + 40, &crc, sizeof(crc));
  std::memcpy(b.data() + 48, sha.bytes, sizeof(sha.bytes));
}

bool rewrite_manifest_same_length(std::vector<uint8_t>& b,
                                  const std::string& from,
                                  const std::string& to) {
  if (from.size() != to.size()) {
    return false;
  }
  const uint64_t msize = get_u64(b.data() + 32);
  const size_t start = static_cast<size_t>(pcm::kManifestOffset);
  const size_t len = static_cast<size_t>(msize);
  std::string manifest(reinterpret_cast<const char*>(b.data() + start), len);
  const size_t pos = manifest.find(from);
  if (pos == std::string::npos) {
    return false;
  }
  manifest.replace(pos, from.size(), to);
  std::memcpy(b.data() + start, manifest.data(), manifest.size());
  recompute_manifest_header(b);
  return true;
}

// ---------------------------------------------------------------------------
// Mock PAL and resolver.

struct PalState {
  uint32_t page_size = 4096;
  int map_calls = 0;
  int protect_calls = 0;
  int unmap_calls = 0;
  bool fail_protect = false;
  bool bad_protect_call = false;
  bool saw_rx = false;
  bool saw_rw = false;
  bool saw_r = false;
  std::vector<uint32_t> prots;
};

void* mock_map(void* ctx, size_t size) {
  PalState* st = static_cast<PalState*>(ctx);
  ++st->map_calls;
  const size_t align = st->page_size;
  const size_t rounded = (size + align - 1) & ~(align - 1);
  void* p = nullptr;
  if (posix_memalign(&p, align, rounded == 0 ? align : rounded) != 0) {
    return nullptr;
  }
  std::memset(p, 0, rounded == 0 ? align : rounded);
  return p;
}

PcmStatus mock_protect(void* ctx, void* base, size_t size, uint32_t prot) {
  PalState* st = static_cast<PalState*>(ctx);
  ++st->protect_calls;
  if (base == nullptr || size == 0 || (size % st->page_size) != 0) {
    st->bad_protect_call = true;
  }
  if ((reinterpret_cast<uintptr_t>(base) % st->page_size) != 0) {
    st->bad_protect_call = true;
  }
  if ((prot & 2u) != 0 && (prot & 4u) != 0) {
    st->bad_protect_call = true;
  }
  if ((prot & ~7u) != 0) {
    st->bad_protect_call = true;
  }
  if ((prot & 1u) != 0) st->saw_r = true;
  if ((prot & 2u) != 0) st->saw_rw = true;
  if ((prot & 4u) != 0) st->saw_rx = true;
  st->prots.push_back(prot);
  if (st->fail_protect) {
    return PcmStatus::IoError;
  }
  return PcmStatus::Ok;
}

void mock_unmap(void* ctx, void* base, size_t size) {
  (void)size;
  PalState* st = static_cast<PalState*>(ctx);
  ++st->unmap_calls;
  std::free(base);
}

struct ResolverState {
  std::vector<std::string> keys;
  bool return_unknown = false;
  bool return_zero = false;
  bool return_error = false;
  PcmStatus fail_status = PcmStatus::IoError;
  uint64_t addr_base = 0x700000000000ULL;
};

PcmStatus mock_resolve(void* ctx, const char* key, uint64_t* out_addr) {
  ResolverState* st = static_cast<ResolverState*>(ctx);
  st->keys.push_back(key != nullptr ? key : "");
  if (st->return_unknown) {
    return PcmStatus::UnknownImport;
  }
  if (st->return_error) {
    return st->fail_status;
  }
  if (st->return_zero) {
    *out_addr = 0;
    return PcmStatus::Ok;
  }
  *out_addr = st->addr_base + (st->keys.size() - 1) * 0x100;
  return PcmStatus::Ok;
}

pcm::PcmMemoryOps make_ops(PalState* st, uint32_t page_size = 4096) {
  pcm::PcmMemoryOps ops{};
  ops.map = &mock_map;
  ops.protect = &mock_protect;
  ops.unmap = &mock_unmap;
  ops.page_size = page_size;
  st->page_size = page_size;
  return ops;
}

bool out_is_zero(const pcm::PcmLoadedImage& img) {
  return img.base == 0 && img.size == 0 && img.page_size == 0 &&
         img.entry_rva == 0 && !img.has_entry && img.tls_callbacks.empty();
}

// ---------------------------------------------------------------------------
// Tests.

void test_parse_good(const std::vector<uint8_t>& bytes, pcm::PcmPackage& pkg) {
  std::string err = "stale";
  CHECK_STATUS(pcm::parse_package(bytes.data(), bytes.size(), pkg, &err),
               pcm::PcmStatus::Ok);
  CHECK(pkg.data == bytes.data());
  CHECK(pkg.size == bytes.size());
  CHECK(pkg.id == "good");
  CHECK(pkg.name == "Good Mod");
  CHECK(pkg.generator == "rs-pcmod 0.1.0");
  CHECK(pkg.images.size() == 1);
  if (pkg.images.size() != 1) {
    return;
  }
  const pcm::PcmImage& img = pkg.images[0];
  CHECK(img.name == "good.asi");
  CHECK(img.image_size == 0x3000u);
  CHECK(img.preferred_base == 0x180000000ULL);
  CHECK(img.entry_rva == 0x1000u);
  CHECK(img.has_entry && img.has_tls && !img.has_exceptions && img.loadable);
  CHECK(img.sections.size() == 3);
  if (img.sections.size() == 3) {
    CHECK(img.sections[0].rva == 0x1000u && img.sections[0].flags == 13u);
    CHECK(img.sections[1].rva == 0x2000u && img.sections[1].flags == 17u);
    CHECK(img.sections[2].rva == 0x2800u && img.sections[2].flags == 19u);
  }
  CHECK(img.relocs.size() == 2);
  if (img.relocs.size() == 2) {
    CHECK(img.relocs[0] == 0x2800u && img.relocs[1] == 0x2808u);
  }
  CHECK(img.tls_callbacks.size() == 1 && img.tls_callbacks[0] == 0x1000u);
  CHECK(img.imports.size() == 2);
  if (img.imports.size() == 2) {
    CHECK(img.imports[0].key == "kernel32!VirtualAlloc");
    CHECK(img.imports[0].group == "win32.memory");
    CHECK(img.imports[0].covered && img.imports[0].iat_rva == 8328u);
    CHECK(img.imports[1].key == "kernel32!GetLastError");
    CHECK(img.imports[1].covered && img.imports[1].iat_rva == 8336u);
  }
  CHECK(img.exports.size() == 1);
  if (img.exports.size() == 1) {
    CHECK(img.exports[0].name == "TestExport");
    CHECK(img.exports[0].rva == 0x1000u);
    CHECK(img.exports[0].ordinal == 1);
  }
  CHECK(img.blob.offset == 1152u);
  CHECK(img.blob.size == 0x3000u);
  const pcm::PcmSha256Digest digest =
      pcm::pcm_sha256(bytes.data() + img.blob.offset, img.image_size);
  CHECK(std::memcmp(digest.bytes, img.blob.sha256, 32) == 0);

  CHECK(pkg.files.size() == 2);
  if (pkg.files.size() == 2) {
    CHECK(pkg.files[0].path == "VISE/test.luau");
    CHECK(pkg.files[0].role == "script");
    CHECK(pkg.files[0].blob.size == 12);
    CHECK(pkg.files[1].path == "data/a.bin");
    CHECK(pkg.files[1].role == "data");
    CHECK(pkg.files[1].blob.size == 5);
    CHECK(pkg.files[1].blob.offset == 13456u);
    const pcm::PcmSha256Digest fdigest =
        pcm::pcm_sha256(bytes.data() + pkg.files[1].blob.offset, 5);
    CHECK(std::memcmp(fdigest.bytes, pkg.files[1].blob.sha256, 32) == 0);
  }
  CHECK_STATUS(pcm::verify_package(bytes.data(), bytes.size(), pkg, &err),
               pcm::PcmStatus::Ok);
}

void test_map_good(const std::vector<uint8_t>& bytes,
                   const pcm::PcmPackage& pkg) {
  PalState pal;
  ResolverState res;
  const pcm::PcmMemoryOps ops = make_ops(&pal);
  pcm::PcmLoadedImage img;
  std::string err;
  CHECK_STATUS(pcm::map_image(pkg, 0, ops, &pal, &mock_resolve, &res, img, &err),
               pcm::PcmStatus::Ok);
  CHECK(img.base != 0);
  CHECK(img.size == 0x3000u);
  CHECK(img.page_size == 4096u);
  CHECK(img.entry_rva == 0x1000u);
  CHECK(img.has_entry);
  CHECK(img.tls_callbacks.size() == 1 && img.tls_callbacks[0] == 0x1000u);
  CHECK(pal.map_calls == 1);
  CHECK(pal.protect_calls == 3);
  CHECK(pal.saw_r && pal.saw_rx && pal.saw_rw && !pal.bad_protect_call);
  CHECK(pal.prots.size() == 3);
  if (pal.prots.size() == 3) {
    CHECK(pal.prots[0] == 1u);
    CHECK(pal.prots[1] == 5u);
    CHECK(pal.prots[2] == 3u);
  }
  CHECK(pal.unmap_calls == 0);

  CHECK(res.keys.size() == 2);
  if (res.keys.size() == 2) {
    CHECK(res.keys[0] == "kernel32!VirtualAlloc");
    CHECK(res.keys[1] == "kernel32!GetLastError");
  }

  const pcm::PcmImage& image = pkg.images[0];
  const uint8_t* mapped =
      reinterpret_cast<const uint8_t*>(static_cast<uintptr_t>(img.base));
  const uint8_t* blob = bytes.data() + image.blob.offset;
  const uint64_t delta = img.base - image.preferred_base;

  for (uint32_t rva : image.relocs) {
    const uint64_t before = get_u64(blob + rva);
    const uint64_t after = get_u64(mapped + rva);
    CHECK(after == before + delta);
  }
  CHECK(get_u64(mapped + 0x2800u) == img.base + 0x1000u);
  CHECK(get_u64(mapped + 0x2808u) == img.base + 0x1000u);

  for (size_t i = 0; i < image.imports.size(); ++i) {
    const uint64_t expected = res.addr_base + i * 0x100;
    CHECK(get_u64(mapped + image.imports[i].iat_rva) == expected);
  }

  // Bytes outside the image's reloc/import slots must be untouched.
  const uint8_t* text = mapped + 0x1000u;
  CHECK(text[0] == 0xC3);

  CHECK_STATUS(pcm::unmap_image(img, ops, &pal), pcm::PcmStatus::Ok);
  CHECK(pal.unmap_calls == 1);
  CHECK(pal.map_calls == pal.unmap_calls);

  // unmap_image rejects an empty image.
  pcm::PcmLoadedImage empty_img;
  CHECK_STATUS(pcm::unmap_image(empty_img, ops, &pal),
               pcm::PcmStatus::NullArgument);
}

void test_not_loadable(const std::vector<uint8_t>& bytes, const char* name) {
  pcm::PcmPackage pkg;
  CHECK_STATUS(pcm::parse_package(bytes.data(), bytes.size(), pkg), pcm::PcmStatus::Ok);
  if (pkg.images.size() != 1) {
    CHECK(false && "expected one image");
    return;
  }
  CHECK(pkg.images[0].loadable == false);
  PalState pal;
  ResolverState res;
  const pcm::PcmMemoryOps ops = make_ops(&pal);
  pcm::PcmLoadedImage img;
  CHECK_STATUS(pcm::map_image(pkg, 0, ops, &pal, &mock_resolve, &res, img),
               pcm::PcmStatus::NotLoadable);
  CHECK(pal.map_calls == 0 && pal.unmap_calls == 0);
  CHECK(out_is_zero(img));
  (void)name;
}

void test_wxload_rejected(const std::vector<uint8_t>& bytes) {
  // A crafted manifest that claims loadable=true while its sections put W and
  // X on the same page is rejected by the reader (MANIFEST_SCHEMA).
  pcm::PcmPackage pkg;
  pkg.id = "stale";
  std::string err;
  CHECK_STATUS(pcm::parse_package(bytes.data(), bytes.size(), pkg, &err),
               pcm::PcmStatus::ManifestSchema);
  CHECK(pkg.id.empty());
  CHECK(pkg.images.empty());
  CHECK(pkg.data == nullptr && pkg.size == 0);
  CHECK(!err.empty());
}

void test_edge_fixtures(const std::vector<uint8_t>& negzero,
                        const std::vector<uint8_t>& depth7,
                        const std::vector<uint8_t>& biguint) {
  {
    pcm::PcmPackage pkg;
    CHECK_STATUS(pcm::parse_package(negzero.data(), negzero.size(), pkg),
                 pcm::PcmStatus::Ok);
    CHECK(pkg.images.size() == 1);
    if (pkg.images.size() == 1) {
      CHECK(pkg.images[0].entry_rva == 0);
      CHECK(!pkg.images[0].has_entry);
    }
    CHECK_STATUS(pcm::verify_package(negzero.data(), negzero.size(), pkg),
                 pcm::PcmStatus::Ok);
  }
  {
    pcm::PcmPackage pkg;
    CHECK_STATUS(pcm::parse_package(depth7.data(), depth7.size(), pkg),
                 pcm::PcmStatus::ManifestSchema);
    CHECK(pkg.data == nullptr && pkg.images.empty());
  }
  {
    pcm::PcmPackage pkg;
    CHECK_STATUS(pcm::parse_package(biguint.data(), biguint.size(), pkg),
                 pcm::PcmStatus::ManifestSchema);
    CHECK(pkg.data == nullptr && pkg.images.empty());
  }
}

void test_empty(const std::vector<uint8_t>& bytes) {
  pcm::PcmPackage pkg;
  CHECK_STATUS(pcm::parse_package(bytes.data(), bytes.size(), pkg), pcm::PcmStatus::Ok);
  CHECK(pkg.id == "empty");
  CHECK(pkg.images.empty());
  CHECK(pkg.files.size() == 1);
  if (pkg.files.size() == 1) {
    CHECK(pkg.files[0].path == "data/readme.txt");
    CHECK(pkg.files[0].role == "data");
    CHECK(pkg.files[0].blob.size == 13);
  }
  CHECK_STATUS(pcm::verify_package(bytes.data(), bytes.size(), pkg),
               pcm::PcmStatus::Ok);
  PalState pal;
  ResolverState res;
  const pcm::PcmMemoryOps ops = make_ops(&pal);
  pcm::PcmLoadedImage img;
  CHECK_STATUS(pcm::map_image(pkg, 0, ops, &pal, &mock_resolve, &res, img),
               pcm::PcmStatus::NullArgument);
  CHECK(pal.map_calls == 0 && out_is_zero(img));
}

void test_resolver_and_protect_failures(const pcm::PcmPackage& pkg,
                                        const std::vector<uint8_t>& bytes) {
  (void)bytes;
  {
    PalState pal;
    ResolverState res;
    res.return_unknown = true;
    const pcm::PcmMemoryOps ops = make_ops(&pal);
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(pkg, 0, ops, &pal, &mock_resolve, &res, img),
                 pcm::PcmStatus::UnknownImport);
    CHECK(pal.map_calls == 1 && pal.unmap_calls == 1);
    CHECK(out_is_zero(img));
  }
  {
    PalState pal;
    ResolverState res;
    res.return_zero = true;
    const pcm::PcmMemoryOps ops = make_ops(&pal);
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(pkg, 0, ops, &pal, &mock_resolve, &res, img),
                 pcm::PcmStatus::ResolverFailed);
    CHECK(pal.map_calls == 1 && pal.unmap_calls == 1);
    CHECK(out_is_zero(img));
  }
  {
    PalState pal;
    ResolverState res;
    res.return_error = true;
    res.fail_status = pcm::PcmStatus::IoError;
    const pcm::PcmMemoryOps ops = make_ops(&pal);
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(pkg, 0, ops, &pal, &mock_resolve, &res, img),
                 pcm::PcmStatus::ResolverFailed);
    CHECK(pal.map_calls == 1 && pal.unmap_calls == 1);
    CHECK(out_is_zero(img));
  }
  {
    PalState pal;
    ResolverState res;
    pal.fail_protect = true;
    const pcm::PcmMemoryOps ops = make_ops(&pal);
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(pkg, 0, ops, &pal, &mock_resolve, &res, img),
                 pcm::PcmStatus::ProtectFailed);
    CHECK(pal.map_calls == 1 && pal.unmap_calls == 1);
    CHECK(out_is_zero(img));
  }
  {
    // Resolver called once for the first import, then fails: only one key.
    PalState pal;
    ResolverState res;
    res.return_unknown = true;
    const pcm::PcmMemoryOps ops = make_ops(&pal);
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(pkg, 0, ops, &pal, &mock_resolve, &res, img),
                 pcm::PcmStatus::UnknownImport);
    CHECK(res.keys.size() == 1 && res.keys[0] == "kernel32!VirtualAlloc");
  }
}

void test_loader_struct_mutations(const pcm::PcmPackage& good) {
  PalState pal;
  ResolverState res;
  const pcm::PcmMemoryOps ops = make_ops(&pal);

  {
    pcm::PcmPackage bad = good;
    bad.images[0].relocs.push_back(bad.images[0].image_size - 4);
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(bad, 0, ops, &pal, &mock_resolve, &res, img),
                 pcm::PcmStatus::BadReloc);
    CHECK(pal.map_calls == 0 && out_is_zero(img));
  }
  {
    pcm::PcmPackage bad = good;
    bad.images[0].blob.sha256[0] ^= 1;
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(bad, 0, ops, &pal, &mock_resolve, &res, img),
                 pcm::PcmStatus::BadBlobHash);
    CHECK(pal.map_calls == 0 && out_is_zero(img));
  }
  {
    pcm::PcmPackage bad = good;
    bad.images[0].blob.offset = bad.size - 10;
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(bad, 0, ops, &pal, &mock_resolve, &res, img),
                 pcm::PcmStatus::BadBlobBounds);
    CHECK(pal.map_calls == 0 && out_is_zero(img));
  }
  {
    pcm::PcmPackage bad = good;
    bad.images[0].loadable = false;
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(bad, 0, ops, &pal, &mock_resolve, &res, img),
                 pcm::PcmStatus::NotLoadable);
    CHECK(pal.map_calls == 0 && out_is_zero(img));
  }
  {
    // Hand-built package with loadable=true but an uncovered import.
    pcm::PcmPackage bad = good;
    bad.images[0].imports[0].covered = false;
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(bad, 0, ops, &pal, &mock_resolve, &res, img),
                 pcm::PcmStatus::NotLoadable);
    CHECK(pal.map_calls == 0 && out_is_zero(img));
  }
  {
    pcm::PcmPackage bad = good;
    bad.images[0].has_entry = false;
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(bad, 0, ops, &pal, &mock_resolve, &res, img),
                 pcm::PcmStatus::ManifestSchema);
    CHECK(pal.map_calls == 0 && out_is_zero(img));
  }
  {
    // Hand-built W/X page conflict: a writable section on the code page.
    pcm::PcmPackage bad = good;
    pcm::PcmSection wx{};
    wx.rva = 0x1200u;
    wx.vsize = 0x200u;
    wx.flags = 3u;  // R | W on the page that already has R | X
    bad.images[0].sections.push_back(wx);
    PalState wpal;
    ResolverState wres;
    const pcm::PcmMemoryOps wops = make_ops(&wpal);
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(bad, 0, wops, &wpal, &mock_resolve, &wres, img),
                 pcm::PcmStatus::WxSection);
    CHECK(wpal.map_calls == 0 && wpal.unmap_calls == 0);
    CHECK(wpal.protect_calls == 0);
    CHECK(out_is_zero(img));
  }
  {
    pcm::PcmPackage bad = good;
    bad.images[0].sections[0].vsize = bad.images[0].image_size;
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(bad, 0, ops, &pal, &mock_resolve, &res, img),
                 pcm::PcmStatus::ManifestSchema);
    CHECK(pal.map_calls == 0 && out_is_zero(img));
  }
  {
    pcm::PcmPackage bad = good;
    bad.images[0].imports[0].iat_rva = bad.images[0].image_size - 4;
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(bad, 0, ops, &pal, &mock_resolve, &res, img),
                 pcm::PcmStatus::ManifestSchema);
    CHECK(pal.map_calls == 0 && out_is_zero(img));
  }
  {
    pcm::PcmPackage bad = good;
    bad.images[0].tls_callbacks.push_back(bad.images[0].image_size);
    pcm::PcmLoadedImage img;
    CHECK_STATUS(pcm::map_image(bad, 0, ops, &pal, &mock_resolve, &res, img),
                 pcm::PcmStatus::ManifestSchema);
    CHECK(pal.map_calls == 0 && out_is_zero(img));
  }

  // Argument errors.
  pcm::PcmLoadedImage img;
  CHECK_STATUS(pcm::map_image(good, 1, ops, &pal, &mock_resolve, &res, img),
               pcm::PcmStatus::NullArgument);
  CHECK(out_is_zero(img));
  const pcm::PcmMemoryOps bad_pages = make_ops(&pal, 3000);
  CHECK_STATUS(pcm::map_image(good, 0, bad_pages, &pal, &mock_resolve, &res, img),
               pcm::PcmStatus::NullArgument);
  const pcm::PcmMemoryOps zero_pages = make_ops(&pal, 0);
  CHECK_STATUS(pcm::map_image(good, 0, zero_pages, &pal, &mock_resolve, &res, img),
               pcm::PcmStatus::NullArgument);
  const pcm::PcmMemoryOps good_ops = make_ops(&pal);
  CHECK_STATUS(pcm::map_image(good, 0, good_ops, &pal, nullptr, &res, img),
               pcm::PcmStatus::NullArgument);
  pcm::PcmPackage no_data = good;
  no_data.data = nullptr;
  CHECK_STATUS(pcm::map_image(no_data, 0, good_ops, &pal, &mock_resolve, &res, img),
               pcm::PcmStatus::NullArgument);
  CHECK(pal.map_calls == 0 && pal.unmap_calls == 0);
}

void test_corrupt_packages(const std::vector<uint8_t>& good) {
  pcm::PcmPackage out;
  std::string err;

  // Null / short inputs.
  CHECK_STATUS(pcm::parse_package(nullptr, 0, out), pcm::PcmStatus::NullArgument);
  const uint8_t dummy = 0;
  CHECK_STATUS(pcm::parse_package(&dummy, 0, out), pcm::PcmStatus::BadMagic);
  std::vector<uint8_t> b(good.begin(), good.begin() + 4);
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadMagic);
  b.assign(good.begin(), good.begin() + 40);
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadHeader);
  b.assign(good.begin(), good.begin() + 79);
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadHeader);
  b.assign(good.begin(), good.begin() + 80);
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadSize);

  // Magic / version / header fields.
  b = good;
  b[0] = 'X';
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadMagic);
  b = good;
  put_u32(b, 8, 2);
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadVersion);
  b = good;
  put_u32(b, 12, 64);
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadHeader);
  b = good;
  put_u64(b, 24, 88);
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadHeader);
  b = good;
  put_u32(b, 44, 1);
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadHeader);
  b = good;
  put_u64(b, 16, static_cast<uint64_t>(good.size()) + 1);
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadSize);

  // Truncation / trailing bytes.
  b.assign(good.begin(), good.end() - 1);
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadSize);
  b = good;
  b.push_back(0);
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadSize);

  // Manifest size limits.
  b = good;
  put_u64(b, 32, pcm::kMaxManifestBytes + 1);
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out),
               pcm::PcmStatus::ManifestTooLarge);
  b = good;
  put_u64(b, 32, 1);
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadHeader);
  b = good;
  put_u64(b, 32, static_cast<uint64_t>(good.size()));
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadSize);
  b = good;
  put_u64(b, 32, static_cast<uint64_t>(good.size()) - 80 + 5);
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadSize);

  // Manifest CRC and SHA.
  b = good;
  b[80 + 10] ^= 0x01;
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadCrc);
  b = good;
  b[48] ^= 0x01;
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadSha256);

  // Schema / JSON errors with valid header hashes.
  b = good;
  CHECK(rewrite_manifest_same_length(b, "\"format\":\"rs-pcmod/1\"",
                                     "\"format\":\"rs-pcmod/2\""));
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out),
               pcm::PcmStatus::ManifestSchema);
  b = good;
  CHECK(rewrite_manifest_same_length(b, "\"files\":[", "\"filez\":["));
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out),
               pcm::PcmStatus::ManifestSchema);
  b = good;
  CHECK(rewrite_manifest_same_length(b, "\"images\":[", "\"images\"#["));
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out),
               pcm::PcmStatus::ManifestJson);
  // Header sizes are readable but manifest JSON is invalid without header
  // updates.
  b = good;
  b[80] = '[';
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadCrc);

  // Blob hash / layout errors.
  b = good;
  b[b.size() - 1] ^= 0x01;
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out),
               pcm::PcmStatus::BadBlobHash);
  b = good;
  b[80 + 80] ^= 0xFF;  // inside the manifest region, keep header hashes stale
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), out), pcm::PcmStatus::BadCrc);

  // Empty output package after a failure.
  pcm::PcmPackage empty_out;
  empty_out.id = "stale";
  CHECK_STATUS(pcm::parse_package(b.data(), b.size(), empty_out),
               pcm::PcmStatus::BadCrc);
  CHECK(empty_out.id.empty());
  CHECK(empty_out.images.empty());
  CHECK(empty_out.data == nullptr && empty_out.size == 0);
  (void)err;
}

void test_layout_and_verify(const std::vector<uint8_t>& good) {
  pcm::PcmPackage pkg2;
  CHECK_STATUS(pcm::parse_package(reinterpret_cast<const uint8_t*>(good.data()),
                                  good.size(), pkg2),
               pcm::PcmStatus::Ok);

  // verify_package detects a flipped byte in the file blob.
  std::vector<uint8_t> bad = good;
  bad[bad.size() - 1] ^= 0x01;
  CHECK_STATUS(pcm::verify_package(bad.data(), bad.size(), pkg2),
               pcm::PcmStatus::BadBlobHash);
  std::vector<uint8_t> bad_img = good;
  const uint64_t img_off = pkg2.images[0].blob.offset;
  bad_img[static_cast<size_t>(img_off) + 5] ^= 0x01;
  CHECK_STATUS(pcm::verify_package(bad_img.data(), bad_img.size(), pkg2),
               pcm::PcmStatus::BadBlobHash);
  CHECK_STATUS(pcm::verify_package(nullptr, 0, pkg2), pcm::PcmStatus::NullArgument);

  {
    pcm::PcmPackage badpkg = pkg2;
    const uint64_t beyond = (static_cast<uint64_t>(badpkg.size) + 15u) & ~15ull;
    badpkg.images[0].blob.offset = beyond;
    CHECK_STATUS(pcm::verify_package(good.data(), good.size(), badpkg),
                 pcm::PcmStatus::BadBlobBounds);
    badpkg = pkg2;
    badpkg.images[0].blob.offset += 1;
    CHECK_STATUS(pcm::verify_package(good.data(), good.size(), badpkg),
                 pcm::PcmStatus::BadBlobAlign);
    badpkg = pkg2;
    badpkg.images[0].blob.offset += 16;
    CHECK_STATUS(pcm::verify_package(good.data(), good.size(), badpkg),
                 pcm::PcmStatus::BadBlobBounds);
    badpkg = pkg2;
    badpkg.images[0].blob.size -= 1;
    CHECK_STATUS(pcm::verify_package(good.data(), good.size(), badpkg),
                 pcm::PcmStatus::BadBlobBounds);
    badpkg = pkg2;
    badpkg.files[0].blob.sha256[0] ^= 0x01;
    CHECK_STATUS(pcm::verify_package(good.data(), good.size(), badpkg),
                 pcm::PcmStatus::BadBlobHash);
  }
  // Standalone layout/header checks: trailing byte and truncation.
  {
    std::vector<uint8_t> extra = good;
    extra.push_back(0);
    CHECK_STATUS(pcm::verify_package(extra.data(), extra.size(), pkg2),
                 pcm::PcmStatus::BadSize);
    CHECK_STATUS(pcm::verify_package(good.data(), good.size() - 1, pkg2),
                 pcm::PcmStatus::BadSize);
    std::vector<uint8_t> bad_magic = good;
    bad_magic[0] = 'X';
    CHECK_STATUS(pcm::verify_package(bad_magic.data(), bad_magic.size(), pkg2),
                 pcm::PcmStatus::BadMagic);
  }
}

}  // namespace

int main(int argc, char** argv) {
  if (argc != 2) {
    std::fprintf(stderr, "usage: test_pcm_runtime FIXTURE_DIR\n");
    return 2;
  }
  const std::string dir = argv[1];
  const std::vector<uint8_t> good = read_file(dir + "/good.pcm");
  const std::vector<uint8_t> gap = read_file(dir + "/gap.pcm");
  const std::vector<uint8_t> wx = read_file(dir + "/wx.pcm");
  const std::vector<uint8_t> empty = read_file(dir + "/empty.pcm");
  const std::vector<uint8_t> wxload = read_file(dir + "/wxload.pcm");
  const std::vector<uint8_t> badalign = read_file(dir + "/badalign.pcm");
  const std::vector<uint8_t> badbounds = read_file(dir + "/badbounds.pcm");
  const std::vector<uint8_t> negzero = read_file(dir + "/negzero.pcm");
  const std::vector<uint8_t> depth7 = read_file(dir + "/depth7.pcm");
  const std::vector<uint8_t> biguint = read_file(dir + "/biguint.pcm");
  if (good.empty() || gap.empty() || wx.empty() || empty.empty() ||
      wxload.empty() || badalign.empty() || badbounds.empty() ||
      negzero.empty() || depth7.empty() || biguint.empty()) {
    std::fprintf(stderr, "missing fixture packages in %s\n", dir.c_str());
    return 2;
  }

  pcm::PcmPackage pkg;
  test_parse_good(good, pkg);
  if (pkg.images.size() == 1) {
    test_map_good(good, pkg);
    test_resolver_and_protect_failures(pkg, good);
    test_loader_struct_mutations(pkg);
    test_layout_and_verify(good);
  }
  test_not_loadable(gap, "gap");
  test_not_loadable(wx, "wx");
  test_wxload_rejected(wxload);
  test_edge_fixtures(negzero, depth7, biguint);
  test_empty(empty);

  {
    pcm::PcmPackage out;
    CHECK_STATUS(pcm::parse_package(badalign.data(), badalign.size(), out),
                 pcm::PcmStatus::BadBlobAlign);
    CHECK(out.images.empty());
    CHECK_STATUS(pcm::parse_package(badbounds.data(), badbounds.size(), out),
                 pcm::PcmStatus::BadBlobBounds);
    CHECK(out.images.empty());
  }
  test_corrupt_packages(good);

  if (g_failures != 0) {
    std::fprintf(stderr, "FAIL test_pcm_runtime (%d failures, %d checks)\n",
                 g_failures, g_checks);
    return 1;
  }
  std::printf("PASS test_pcm_runtime (%d checks)\n", g_checks);
  return 0;
}
