/* SPDX-License-Identifier: MIT */
#include "pcm_loader.hpp"

#include <cstring>
#include <new>
#include <string>
#include <utility>
#include <vector>

#include "pcm_limits.hpp"
#include "pcm_sha256.hpp"

namespace pcm {
namespace {

void set_error(std::string* err, const char* message) {
  if (err != nullptr) {
    try {
      *err = message;
    } catch (...) {
      // Error text is optional; never let it escape the API.
    }
  }
}

bool is_power_of_two(uint32_t value) {
  return value != 0 && (value & (value - 1)) == 0;
}

// Explicit little-endian loads/stores for relocation slots and IAT entries.
uint64_t read_u64_le(const uint8_t* base, uint32_t offset) {
  const uint8_t* p = base + offset;
  uint64_t value = 0;
  for (int i = 0; i < 8; ++i) {
    value |= static_cast<uint64_t>(p[i]) << (8 * i);
  }
  return value;
}

void write_u64_le(uint8_t* base, uint32_t offset, uint64_t value) {
  uint8_t* p = base + offset;
  for (int i = 0; i < 8; ++i) {
    p[i] = static_cast<uint8_t>(value >> (8 * i));
  }
}

void reset_loaded(PcmLoadedImage& out) {
  try {
    out = PcmLoadedImage{};
  } catch (...) {
    // Best effort: clearing must not throw across the API boundary.
  }
}

}  // namespace

PcmStatus map_image(const PcmPackage& pkg, size_t index,
                    const PcmMemoryOps& mem, void* mem_ctx,
                    ImportResolver resolve, void* resolve_ctx,
                    PcmLoadedImage& out, std::string* err) {
  if (err != nullptr) {
    try {
      err->clear();
    } catch (...) {
    }
  }
  reset_loaded(out);

  void* mapped = nullptr;
  size_t image_size_for_unmap = 0;
  auto release = [&]() {
    if (mapped != nullptr) {
      void* p = mapped;
      mapped = nullptr;
      try {
        mem.unmap(mem_ctx, p, image_size_for_unmap);
      } catch (...) {
        // Unmap failures cannot be reported here; nothing stays referenced.
      }
    }
  };

  try {
    if (pkg.data == nullptr || mem.map == nullptr || mem.protect == nullptr ||
        mem.unmap == nullptr || resolve == nullptr) {
      set_error(err, "null argument");
      return PcmStatus::NullArgument;
    }
    if (!is_power_of_two(mem.page_size) || mem.page_size < 4096) {
      set_error(err, "page_size must be a power of two >= 4096");
      return PcmStatus::NullArgument;
    }
    if (index >= pkg.images.size()) {
      set_error(err, "image index out of range");
      return PcmStatus::NullArgument;
    }

    const PcmImage& image = pkg.images[index];
    const uint32_t image_size = image.image_size;

    // ---- Validate everything before touching the PAL. ----
    if (image.loadable != true) {
      set_error(err, "image is not marked loadable");
      return PcmStatus::NotLoadable;
    }
    if (image_size == 0) {
      set_error(err, "image_size is zero");
      return PcmStatus::ManifestSchema;
    }
    if (image_size > kMaxImageSize) {
      set_error(err, "image_size exceeds MAX_IMAGE_SIZE");
      return PcmStatus::BadLimit;
    }
    if (image.entry_rva >= image_size) {
      set_error(err, "entry_rva is outside the image");
      return PcmStatus::ManifestSchema;
    }
    if (image.has_entry != (image.entry_rva != 0)) {
      set_error(err, "has_entry does not match entry_rva");
      return PcmStatus::ManifestSchema;
    }
    for (const PcmImport& imp : image.imports) {
      if (!imp.covered) {
        set_error(err, "image has uncovered imports");
        return PcmStatus::NotLoadable;
      }
    }

    const PcmBlobRef& blob = image.blob;
    if (blob.size != image_size || blob.offset > pkg.size ||
        blob.size > pkg.size - blob.offset) {
      set_error(err, "image blob is outside the package or size mismatched");
      return PcmStatus::BadBlobBounds;
    }
    const uint8_t* blob_data =
        pkg.data + static_cast<size_t>(blob.offset);
    const PcmSha256Digest digest = pcm_sha256(blob_data, image_size);
    if (std::memcmp(digest.bytes, blob.sha256, sizeof(digest.bytes)) != 0) {
      set_error(err, "image blob hash does not match the manifest");
      return PcmStatus::BadBlobHash;
    }

    for (const PcmSection& section : image.sections) {
      const uint64_t span =
          section.vsize > 1 ? static_cast<uint64_t>(section.vsize) : 1ull;
      if (static_cast<uint64_t>(section.rva) + span > image_size) {
        set_error(err, "section span is outside the image");
        return PcmStatus::ManifestSchema;
      }
    }
    for (const uint32_t rva : image.relocs) {
      if (image_size < 8 || rva > image_size - 8) {
        set_error(err, "relocation target is outside the image");
        return PcmStatus::BadReloc;
      }
    }
    for (const uint32_t rva : image.tls_callbacks) {
      if (rva >= image_size) {
        set_error(err, "TLS callback is outside the image");
        return PcmStatus::ManifestSchema;
      }
    }
    for (const PcmImport& imp : image.imports) {
      if (imp.key.empty() || imp.key.size() > kMaxKeyBytes) {
        set_error(err, "import key is empty or too long");
        return PcmStatus::ManifestSchema;
      }
      if (image_size < 8 || imp.iat_rva > image_size - 8) {
        set_error(err, "import IAT slot is outside the image");
        return PcmStatus::ManifestSchema;
      }
    }

    // ---- Build the page protection plan before mapping. ----
    const uint64_t page_size = mem.page_size;
    const uint64_t page_count =
        (static_cast<uint64_t>(image_size) + page_size - 1) / page_size;
    if (page_count == 0 || page_count > (1ull << 24)) {
      set_error(err, "invalid page count");
      return PcmStatus::Internal;
    }
    std::vector<uint8_t> page_prot(static_cast<size_t>(page_count),
                                   static_cast<uint8_t>(kSectionRead));
    for (const PcmSection& section : image.sections) {
      const uint64_t span =
          section.vsize > 1 ? static_cast<uint64_t>(section.vsize) : 1ull;
      const uint64_t first = section.rva / page_size;
      const uint64_t last = (section.rva + span - 1) / page_size;
      const uint8_t bits = static_cast<uint8_t>(section.flags & 7u);
      for (uint64_t page = first; page <= last; ++page) {
        page_prot[static_cast<size_t>(page)] |= bits;
      }
    }
    for (uint64_t page = 0; page < page_count; ++page) {
      const uint8_t prot = page_prot[static_cast<size_t>(page)];
      if ((prot & kSectionWrite) != 0 && (prot & kSectionExecute) != 0) {
        set_error(err, "a page would be both writable and executable");
        return PcmStatus::WxSection;
      }
    }

    // ---- Map and fill the image. ----
    image_size_for_unmap = image_size;
    mapped = mem.map(mem_ctx, image_size);
    if (mapped == nullptr) {
      set_error(err, "memory map failed");
      return PcmStatus::OutOfMemory;
    }
    const uint64_t base =
        static_cast<uint64_t>(reinterpret_cast<uintptr_t>(mapped));
    if ((base % page_size) != 0) {
      set_error(err, "PAL map returned a misaligned address");
      release();
      return PcmStatus::Internal;
    }
    uint8_t* image_bytes = static_cast<uint8_t*>(mapped);
    std::memcpy(image_bytes, blob_data, image_size);

    // ---- Apply DIR64 relocations. ----
    const uint64_t delta = base - image.preferred_base;
    for (const uint32_t rva : image.relocs) {
      const uint64_t value = read_u64_le(image_bytes, rva) + delta;
      write_u64_le(image_bytes, rva, value);
    }

    // ---- Bind imports in manifest order. ----
    for (const PcmImport& imp : image.imports) {
      uint64_t address = 0;
      const PcmStatus resolved =
          resolve(resolve_ctx, imp.key.c_str(), &address);
      if (resolved == PcmStatus::Ok && address != 0) {
        write_u64_le(image_bytes, imp.iat_rva, address);
        continue;
      }
      if (resolved == PcmStatus::UnknownImport) {
        set_error(err, "unknown import");
        release();
        return PcmStatus::UnknownImport;
      }
      set_error(err, address == 0 && resolved == PcmStatus::Ok
                         ? "resolver returned a zero address"
                         : "import resolver failed");
      release();
      return PcmStatus::ResolverFailed;
    }

    // ---- Apply protections page run by page run. ----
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
        set_error(err, "memory protection failed");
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
  } catch (const std::bad_alloc&) {
    release();
    reset_loaded(out);
    set_error(err, "out of memory");
    return PcmStatus::OutOfMemory;
  } catch (...) {
    release();
    reset_loaded(out);
    set_error(err, "internal error");
    return PcmStatus::Internal;
  }
}

PcmStatus unmap_image(const PcmLoadedImage& img, const PcmMemoryOps& mem,
                      void* mem_ctx) {
  if (img.base == 0 || img.size == 0 || mem.unmap == nullptr) {
    return PcmStatus::NullArgument;
  }
  mem.unmap(mem_ctx, reinterpret_cast<void*>(static_cast<uintptr_t>(img.base)),
            img.size);
  return PcmStatus::Ok;
}

}  // namespace pcm
