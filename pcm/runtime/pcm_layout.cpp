/* SPDX-License-Identifier: MIT */
#include "pcm_layout.hpp"

#include <cstring>
#include <limits>
#include <new>
#include <utility>
#include <vector>

#include "pcm_exceptions.hpp"
#include "pcm_image_checks.hpp"
#include "pcm_limits.hpp"

namespace pcm {
namespace {

void reset_prepared(PcmPreparedImage& out) {
#if PCM_HAS_EXCEPTIONS
  try {
    out = PcmPreparedImage{};
  } catch (...) {
    // Best effort: clearing must not throw across the API boundary.
  }
#else
  out = PcmPreparedImage{};
#endif
}

}  // namespace

PcmStatus layout_image(const PcmPackage& pkg, size_t index,
                       uint64_t target_base, uint32_t page_size,
                       ImportResolver resolve, void* resolve_ctx,
                       PcmPreparedImage& out, std::string* err) {
  if (err != nullptr) {
#if PCM_HAS_EXCEPTIONS
    try {
      err->clear();
    } catch (...) {
    }
#else
    err->clear();
#endif
  }
  reset_prepared(out);

#if PCM_HAS_EXCEPTIONS
  try {
#endif
    if (pkg.data == nullptr || resolve == nullptr) {
      detail::set_error(err, "null argument");
      return PcmStatus::NullArgument;
    }
    if (!detail::is_power_of_two(page_size) || page_size < 4096) {
      detail::set_error(err, "page_size must be a power of two >= 4096");
      return PcmStatus::NullArgument;
    }
    if (target_base == 0 || (target_base % page_size) != 0) {
      detail::set_error(err, "target base must be non-zero and page aligned");
      return PcmStatus::NullArgument;
    }

    const PcmImage* image_ptr = nullptr;
    const uint8_t* blob_data = nullptr;
    PcmStatus status =
        detail::validate_image(pkg, index, &image_ptr, &blob_data, err);
    if (status != PcmStatus::Ok) {
      return status;
    }
    const PcmImage& image = *image_ptr;

    std::vector<uint8_t> page_prot;
    status = detail::build_page_protection(image, page_size, page_prot, err);
    if (status != PcmStatus::Ok) {
      return status;
    }

    const uint64_t page_count = page_prot.size();
    const uint64_t rounded_size = page_count * static_cast<uint64_t>(page_size);
    if (rounded_size > std::numeric_limits<uint32_t>::max()) {
      detail::set_error(err, "image page range is too large");
      return PcmStatus::BadLimit;
    }
    if (target_base > std::numeric_limits<uint64_t>::max() - rounded_size) {
      detail::set_error(err, "target image range overflows the address space");
      return PcmStatus::BadLimit;
    }

    const uint32_t image_size = image.image_size;
    PcmPreparedImage prepared;
    prepared.target_base = target_base;
    prepared.size = image_size;
    prepared.page_size = page_size;
    prepared.entry_rva = image.entry_rva;
    prepared.has_entry = image.has_entry;
    prepared.tls_callbacks = image.tls_callbacks;
    prepared.bytes.resize(image_size);
    std::memcpy(prepared.bytes.data(), blob_data, image_size);

    // Apply DIR64 relocations against the target base.
    const uint64_t delta = target_base - image.preferred_base;
    for (const uint32_t rva : image.relocs) {
      const uint64_t value =
          detail::read_u64_le(prepared.bytes.data(), rva) + delta;
      detail::write_u64_le(prepared.bytes.data(), rva, value);
    }

    // Bind imports in manifest order. No resolver call happens before full
    // structural validation and protection planning above.
    for (const PcmImport& imp : image.imports) {
      uint64_t address = 0;
      const PcmStatus resolved =
          resolve(resolve_ctx, imp.key.c_str(), &address);
      if (resolved == PcmStatus::Ok && address != 0) {
        detail::write_u64_le(prepared.bytes.data(), imp.iat_rva, address);
        continue;
      }
      if (resolved == PcmStatus::UnknownImport) {
        detail::set_error(err, "unknown import");
        reset_prepared(out);
        return PcmStatus::UnknownImport;
      }
      detail::set_error(err, address == 0 && resolved == PcmStatus::Ok
                                 ? "resolver returned a zero address"
                                 : "import resolver failed");
      reset_prepared(out);
      return PcmStatus::ResolverFailed;
    }

    // Merge consecutive pages with the same protection into one run.
    uint64_t run_start = 0;
    while (run_start < page_count) {
      const uint8_t prot = page_prot[static_cast<size_t>(run_start)];
      if ((prot & kSectionWrite) != 0 && (prot & kSectionExecute) != 0) {
        detail::set_error(err, "a page would be both writable and executable");
        reset_prepared(out);
        return PcmStatus::WxSection;
      }
      uint64_t run_end = run_start + 1;
      while (run_end < page_count &&
             page_prot[static_cast<size_t>(run_end)] == prot) {
        ++run_end;
      }
      const uint64_t byte_offset = run_start * page_size;
      const uint64_t byte_length = (run_end - run_start) * page_size;
      PcmProtectionRun run;
      run.offset = static_cast<uint32_t>(byte_offset);
      run.size = static_cast<uint32_t>(byte_length);
      run.protection = prot;
      prepared.protections.push_back(run);
      run_start = run_end;
    }

    out = std::move(prepared);
    return PcmStatus::Ok;
#if PCM_HAS_EXCEPTIONS
  } catch (const std::bad_alloc&) {
    reset_prepared(out);
    detail::set_error(err, "out of memory");
    return PcmStatus::OutOfMemory;
  } catch (...) {
    reset_prepared(out);
    detail::set_error(err, "internal error");
    return PcmStatus::Internal;
  }
#endif
}

}  // namespace pcm
