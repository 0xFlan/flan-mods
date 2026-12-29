/* SPDX-License-Identifier: MIT */
#include "pcm_image_checks.hpp"

#include <cstring>

#include "pcm_exceptions.hpp"
#include "pcm_limits.hpp"
#include "pcm_sha256.hpp"

namespace pcm::detail {

bool is_power_of_two(uint32_t value) {
  return value != 0 && (value & (value - 1)) == 0;
}

void set_error(std::string* err, const char* message) {
  if (err != nullptr) {
#if PCM_HAS_EXCEPTIONS
    try {
      *err = message;
    } catch (...) {
      // Error text is optional; never let it escape the API.
    }
#else
    *err = message;
#endif
  }
}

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

PcmStatus validate_image(const PcmPackage& pkg, size_t index,
                         const PcmImage** image_out,
                         const uint8_t** blob_out, std::string* err) {
  if (image_out != nullptr) {
    *image_out = nullptr;
  }
  if (blob_out != nullptr) {
    *blob_out = nullptr;
  }
  if (pkg.data == nullptr) {
    set_error(err, "null argument");
    return PcmStatus::NullArgument;
  }
  if (index >= pkg.images.size()) {
    set_error(err, "image index out of range");
    return PcmStatus::NullArgument;
  }

  const PcmImage& image = pkg.images[index];
  const uint32_t image_size = image.image_size;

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

  if (image_out != nullptr) {
    *image_out = &image;
  }
  if (blob_out != nullptr) {
    *blob_out = blob_data;
  }
  return PcmStatus::Ok;
}

PcmStatus build_page_protection(const PcmImage& image, uint32_t page_size,
                                std::vector<uint8_t>& page_prot,
                                std::string* err) {
  page_prot.clear();
  if (!is_power_of_two(page_size) || page_size < 4096) {
    set_error(err, "page_size must be a power of two >= 4096");
    return PcmStatus::NullArgument;
  }
  const uint32_t image_size = image.image_size;
  const uint64_t page_count =
      (static_cast<uint64_t>(image_size) + page_size - 1) / page_size;
  if (page_count == 0 || page_count > kMaxPagePlanPages) {
    set_error(err, "invalid page count");
    return PcmStatus::Internal;
  }

  page_prot.assign(static_cast<size_t>(page_count),
                   static_cast<uint8_t>(kSectionRead));
  for (const PcmSection& section : image.sections) {
    const uint64_t span =
        section.vsize > 1 ? static_cast<uint64_t>(section.vsize) : 1ull;
    const uint64_t end = static_cast<uint64_t>(section.rva) + span;
    if (section.rva >= image_size || end > image_size) {
      set_error(err, "section span is outside the image");
      page_prot.clear();
      return PcmStatus::ManifestSchema;
    }
    const uint64_t first = section.rva / page_size;
    const uint64_t last = (end - 1) / page_size;
    if (first >= page_count || last >= page_count) {
      set_error(err, "section span is outside the image");
      page_prot.clear();
      return PcmStatus::ManifestSchema;
    }
    const uint8_t bits = static_cast<uint8_t>(section.flags & 7u);
    for (uint64_t page = first; page <= last; ++page) {
      page_prot[static_cast<size_t>(page)] |= bits;
    }
  }
  for (uint32_t page = 0; page < page_count; ++page) {
    const uint8_t prot = page_prot[page];
    if ((prot & kSectionWrite) != 0 && (prot & kSectionExecute) != 0) {
      set_error(err, "a page would be both writable and executable");
      page_prot.clear();
      return PcmStatus::WxSection;
    }
  }
  return PcmStatus::Ok;
}

}  // namespace pcm::detail
