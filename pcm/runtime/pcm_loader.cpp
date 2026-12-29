/* SPDX-License-Identifier: MIT */
#include "pcm_loader.hpp"

#include <cstring>
#include <new>
#include <string>
#include <utility>
#include <vector>

#include "pcm_exceptions.hpp"
#include "pcm_image_checks.hpp"
#include "pcm_limits.hpp"

namespace pcm {
namespace {

void reset_loaded(PcmLoadedImage& out) {
#if PCM_HAS_EXCEPTIONS
  try {
    out = PcmLoadedImage{};
  } catch (...) {
    // Best effort: clearing must not throw across the API boundary.
  }
#else
  out = PcmLoadedImage{};
#endif
}

}  // namespace

PcmStatus map_image(const PcmPackage& pkg, size_t index,
                    const PcmMemoryOps& mem, void* mem_ctx,
                    ImportResolver resolve, void* resolve_ctx,
                    PcmLoadedImage& out, std::string* err) {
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
  reset_loaded(out);

  void* mapped = nullptr;
  size_t image_size_for_unmap = 0;
  auto release = [&]() {
    if (mapped != nullptr) {
      void* p = mapped;
      mapped = nullptr;
#if PCM_HAS_EXCEPTIONS
      try {
        mem.unmap(mem_ctx, p, image_size_for_unmap);
      } catch (...) {
        // Unmap failures cannot be reported here; nothing stays referenced.
      }
#else
      mem.unmap(mem_ctx, p, image_size_for_unmap);
#endif
    }
  };

#if PCM_HAS_EXCEPTIONS
  try {
#endif
    if (pkg.data == nullptr || mem.map == nullptr || mem.protect == nullptr ||
        mem.unmap == nullptr || resolve == nullptr) {
      detail::set_error(err, "null argument");
      return PcmStatus::NullArgument;
    }
    if (!detail::is_power_of_two(mem.page_size) || mem.page_size < 4096) {
      detail::set_error(err, "page_size must be a power of two >= 4096");
      return PcmStatus::NullArgument;
    }

    // Validate everything before touching the PAL or calling the resolver.
    const PcmImage* image_ptr = nullptr;
    const uint8_t* blob_data = nullptr;
    const PcmStatus validation =
        detail::validate_image(pkg, index, &image_ptr, &blob_data, err);
    if (validation != PcmStatus::Ok) {
      return validation;
    }
    const PcmImage& image = *image_ptr;
    const uint32_t image_size = image.image_size;

    // Build the page protection plan before mapping.
    const uint32_t page_size = mem.page_size;
    std::vector<uint8_t> page_prot;
    const PcmStatus planned =
        detail::build_page_protection(image, page_size, page_prot, err);
    if (planned != PcmStatus::Ok) {
      return planned;
    }
    const uint64_t page_count = page_prot.size();

    // ---- Map and fill the image. ----
    image_size_for_unmap = image_size;
    mapped = mem.map(mem_ctx, image_size);
    if (mapped == nullptr) {
      detail::set_error(err, "memory map failed");
      return PcmStatus::OutOfMemory;
    }
    const uint64_t base =
        static_cast<uint64_t>(reinterpret_cast<uintptr_t>(mapped));
    if ((base % page_size) != 0) {
      detail::set_error(err, "PAL map returned a misaligned address");
      release();
      return PcmStatus::Internal;
    }
    uint8_t* image_bytes = static_cast<uint8_t*>(mapped);
    std::memcpy(image_bytes, blob_data, image_size);

    // Apply DIR64 relocations.
    const uint64_t delta = base - image.preferred_base;
    for (const uint32_t rva : image.relocs) {
      const uint64_t value = detail::read_u64_le(image_bytes, rva) + delta;
      detail::write_u64_le(image_bytes, rva, value);
    }

    // Bind imports in manifest order.
    for (const PcmImport& imp : image.imports) {
      uint64_t address = 0;
      const PcmStatus resolved =
          resolve(resolve_ctx, imp.key.c_str(), &address);
      if (resolved == PcmStatus::Ok && address != 0) {
        detail::write_u64_le(image_bytes, imp.iat_rva, address);
        continue;
      }
      if (resolved == PcmStatus::UnknownImport) {
        detail::set_error(err, "unknown import");
        release();
        return PcmStatus::UnknownImport;
      }
      detail::set_error(err, address == 0 && resolved == PcmStatus::Ok
                                 ? "resolver returned a zero address"
                                 : "import resolver failed");
      release();
      return PcmStatus::ResolverFailed;
    }

    // Apply protections page run by page run.
    uint64_t run_start = 0;
    while (run_start < page_count) {
      const uint8_t prot = page_prot[static_cast<size_t>(run_start)];
      uint64_t run_end = run_start + 1;
      while (run_end < page_count &&
             page_prot[static_cast<size_t>(run_end)] == prot) {
        ++run_end;
      }
      const uint64_t byte_offset = run_start * page_size;
      const size_t byte_length =
          static_cast<size_t>((run_end - run_start) * page_size);
      const PcmStatus protected_status =
          mem.protect(mem_ctx, image_bytes + byte_offset, byte_length, prot);
      if (protected_status != PcmStatus::Ok) {
        detail::set_error(err, "memory protection failed");
        release();
        return PcmStatus::ProtectFailed;
      }
      run_start = run_end;
    }

    // Build the result fully before publishing it to the caller.
    PcmLoadedImage loaded;
    loaded.base = base;
    loaded.size = image_size;
    loaded.page_size = mem.page_size;
    loaded.entry_rva = image.entry_rva;
    loaded.has_entry = image.has_entry;
    loaded.tls_callbacks = image.tls_callbacks;
    out = std::move(loaded);
    mapped = nullptr;  // ownership moved to out
    return PcmStatus::Ok;
#if PCM_HAS_EXCEPTIONS
  } catch (const std::bad_alloc&) {
    release();
    reset_loaded(out);
    detail::set_error(err, "out of memory");
    return PcmStatus::OutOfMemory;
  } catch (...) {
    release();
    reset_loaded(out);
    detail::set_error(err, "internal error");
    return PcmStatus::Internal;
  }
#endif
}

PcmStatus unmap_image(const PcmLoadedImage& img, const PcmMemoryOps& mem,
                      void* mem_ctx) {
  if (img.base == 0 || img.size == 0 || mem.unmap == nullptr) {
    return PcmStatus::NullArgument;
  }
#if PCM_HAS_EXCEPTIONS
  try {
    mem.unmap(mem_ctx, reinterpret_cast<void*>(static_cast<uintptr_t>(img.base)),
              img.size);
  } catch (...) {
    return PcmStatus::Internal;
  }
#else
  mem.unmap(mem_ctx, reinterpret_cast<void*>(static_cast<uintptr_t>(img.base)),
            img.size);
#endif
  return PcmStatus::Ok;
}

}  // namespace pcm
