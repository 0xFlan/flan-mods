/* SPDX-License-Identifier: MIT */
// Package reader and verifier for rs-pcmod/1.
// Contract: docs/contracts/RS-PCMOD.md (sections 2-4, 6, 8).
//
// Every value read from the package is checked before use. Arithmetic on
// offsets is overflow-safe. No code is executed and no files are read.

#include "pcm_package.hpp"

#include <cstring>
#include <initializer_list>
#include <limits>
#include <new>
#include <set>
#include <string>
#include <utility>
#include <vector>

#include "pcm_crc32.hpp"
#include "pcm_exceptions.hpp"
#include "pcm_json.hpp"
#include "pcm_limits.hpp"
#include "pcm_sha256.hpp"

namespace pcm {
namespace {

constexpr uint64_t kU64Max = std::numeric_limits<uint64_t>::max();

uint32_t load_u32(const uint8_t* p) {
  return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
         (static_cast<uint32_t>(p[2]) << 16) |
         (static_cast<uint32_t>(p[3]) << 24);
}

uint64_t load_u64(const uint8_t* p) {
  return static_cast<uint64_t>(load_u32(p)) |
         (static_cast<uint64_t>(load_u32(p + 4)) << 32);
}

PcmStatus fail(std::string* err, PcmStatus status, const char* message) {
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
  return status;
}

void reset_package(PcmPackage& pkg) {
  pkg.id.clear();
  pkg.name.clear();
  pkg.generator.clear();
  pkg.images.clear();
  pkg.files.clear();
  pkg.data = nullptr;
  pkg.size = 0;
}

bool ascii_hex64(const std::string& text, uint8_t out[32]) {
  if (text.size() != 64) {
    return false;
  }
  for (size_t i = 0; i < 32; ++i) {
    uint8_t value = 0;
    for (size_t half = 0; half < 2; ++half) {
      const char c = text[i * 2 + half];
      uint8_t nibble = 0;
      if (c >= '0' && c <= '9') {
        nibble = static_cast<uint8_t>(c - '0');
      } else if (c >= 'a' && c <= 'f') {
        nibble = static_cast<uint8_t>(c - 'a' + 10);
      } else {
        return false;
      }
      value = static_cast<uint8_t>((value << 4) | nibble);
    }
    out[i] = value;
  }
  return true;
}

std::string ascii_fold(const std::string& text) {
  std::string folded = text;
  for (char& c : folded) {
    if (c >= 'A' && c <= 'Z') {
      c = static_cast<char>(c - 'A' + 'a');
    }
  }
  return folded;
}

bool bytes_less(const std::string& a, const std::string& b) {
  const size_t common = a.size() < b.size() ? a.size() : b.size();
  if (common != 0) {
    const int cmp = std::memcmp(a.data(), b.data(), common);
    if (cmp != 0) {
      return cmp < 0;
    }
  }
  return a.size() < b.size();
}

bool valid_id(const std::string& id) {
  if (id.size() < 2 || id.size() > 32) {
    return false;
  }
  const auto first_ok = [](unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
  };
  if (!first_ok(static_cast<unsigned char>(id[0]))) {
    return false;
  }
  for (size_t i = 1; i < id.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(id[i]);
    if (!(first_ok(c) || c == '.' || c == '_' || c == '-')) {
      return false;
    }
  }
  return true;
}

bool valid_dll_part(const std::string& dll) {
  if (dll.empty()) {
    return false;
  }
  const auto first_ok = [](unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_';
  };
  const auto rest_ok = [&](unsigned char c) {
    return first_ok(c) || c == '.' || c == '+' || c == '-';
  };
  if (!first_ok(static_cast<unsigned char>(dll[0]))) {
    return false;
  }
  for (size_t i = 1; i < dll.size(); ++i) {
    if (!rest_ok(static_cast<unsigned char>(dll[i]))) {
      return false;
    }
  }
  if (dll.size() >= 4 && dll.compare(dll.size() - 4, 4, ".dll") == 0) {
    return false;
  }
  return true;
}

bool valid_ordinal_part(const std::string& func) {
  // func starts with '#'; match ^#(0|[1-9][0-9]{0,4})$ and value <= 65535.
  const std::string digits = func.substr(1);
  if (digits.empty()) {
    return false;
  }
  if (digits == "0") {
    return true;
  }
  if (digits[0] < '1' || digits[0] > '9' || digits.size() > 5) {
    return false;
  }
  uint32_t value = 0;
  for (char raw : digits) {
    const unsigned char c = static_cast<unsigned char>(raw);
    if (c < '0' || c > '9') {
      return false;
    }
    value = value * 10u + static_cast<uint32_t>(c - '0');
  }
  return value <= 65535u;
}

bool valid_import_key(const std::string& key) {
  if (key.size() < 3 || key.size() > kMaxKeyBytes) {
    return false;
  }
  for (char raw : key) {
    const unsigned char c = static_cast<unsigned char>(raw);
    if (c == 0 || c > 0x7f) {
      return false;
    }
  }
  const size_t bang = key.find('!');
  if (bang == std::string::npos) {
    return false;
  }
  const std::string dll = key.substr(0, bang);
  const std::string func = key.substr(bang + 1);
  if (!valid_dll_part(dll)) {
    return false;
  }
  if (func.empty()) {
    return false;
  }
  if (func[0] == '#') {
    return valid_ordinal_part(func);
  }
  for (char raw : func) {
    const unsigned char c = static_cast<unsigned char>(raw);
    if (c < 0x21 || c > 0x7e || c == '!') {
      return false;
    }
  }
  return true;
}

bool valid_rel_path(const std::string& path) {
  if (path.empty() || path.size() > kMaxPathBytes) {
    return false;
  }
  if (path[0] == '/') {
    return false;
  }
  for (char raw : path) {
    const unsigned char c = static_cast<unsigned char>(raw);
    if (c == 0 || c == '\\' || c == ':') {
      return false;
    }
  }
  size_t start = 0;
  while (true) {
    const size_t slash = path.find('/', start);
    const size_t end = slash == std::string::npos ? path.size() : slash;
    const size_t len = end - start;
    if (len == 0) {
      return false;
    }
    if (len == 1 && path[start] == '.') {
      return false;
    }
    if (len == 2 && path[start] == '.' && path[start + 1] == '.') {
      return false;
    }
    if (slash == std::string::npos) {
      break;
    }
    start = slash + 1;
  }
  return true;
}

PcmStatus check_keys(const PcmJsonValue& obj,
                     std::initializer_list<const char*> required,
                     std::initializer_list<const char*> optional,
                     std::string* err) {
  if (obj.type != PcmJsonValue::Type::Object) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: object expected");
  }
  for (const auto& member : obj.object) {
    bool allowed = false;
    for (const char* key : required) {
      if (member.first == key) {
        allowed = true;
        break;
      }
    }
    if (!allowed) {
      for (const char* key : optional) {
        if (member.first == key) {
          allowed = true;
          break;
        }
      }
    }
    if (!allowed) {
      return fail(err, PcmStatus::ManifestSchema,
                  "manifest schema: unknown key");
    }
  }
  for (const char* key : required) {
    if (obj.find(key) == nullptr) {
      return fail(err, PcmStatus::ManifestSchema,
                  "manifest schema: missing key");
    }
  }
  return PcmStatus::Ok;
}

PcmStatus get_string(const PcmJsonValue* value, const std::string** out,
                     std::string* err) {
  if (value == nullptr || value->type != PcmJsonValue::Type::String) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: string expected");
  }
  *out = &value->string;
  return PcmStatus::Ok;
}

PcmStatus get_bool(const PcmJsonValue* value, bool* out, std::string* err) {
  if (value == nullptr || value->type != PcmJsonValue::Type::Bool) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: boolean expected");
  }
  *out = value->boolean;
  return PcmStatus::Ok;
}

PcmStatus get_u64(const PcmJsonValue* value, uint64_t minimum, uint64_t maximum,
                  uint64_t* out, std::string* err) {
  if (value == nullptr || value->type != PcmJsonValue::Type::Int) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: unsigned integer expected");
  }
  // Accept JSON -0 as 0 (same as the Python reader); other negative values
  // are schema errors.
  if (value->negative && value->number != 0) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: unsigned integer expected");
  }
  if (value->number < minimum || value->number > maximum) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: integer out of range");
  }
  *out = value->number;
  return PcmStatus::Ok;
}

PcmStatus get_sha256(const PcmJsonValue* value, uint8_t out[32],
                     std::string* err) {
  const std::string* text = nullptr;
  PcmStatus status = get_string(value, &text, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  if (!ascii_hex64(*text, out)) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: sha256 must be 64 lowercase hex digits");
  }
  return PcmStatus::Ok;
}

PcmStatus parse_section(const PcmJsonValue& value, uint64_t image_size,
                        PcmSection& out, std::string* err) {
  PcmStatus status = check_keys(value, {"rva", "vsize", "flags"}, {}, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  uint64_t rva = 0;
  uint64_t vsize = 0;
  uint64_t flags = 0;
  status = get_u64(value.find("rva"), 0, image_size - 1, &rva, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  status = get_u64(value.find("vsize"), 0, kU64Max, &vsize, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  status = get_u64(value.find("flags"), 0, kSectionFlagMask, &flags, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  const uint64_t effective = vsize > 1 ? vsize : 1;
  if (effective > image_size - rva) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: section span is outside the image");
  }
  out.rva = static_cast<uint32_t>(rva);
  out.vsize = static_cast<uint32_t>(vsize);
  out.flags = static_cast<uint32_t>(flags);
  return PcmStatus::Ok;
}

PcmStatus parse_import(const PcmJsonValue& value, uint64_t image_size,
                       PcmImport& out, std::string* err) {
  PcmStatus status =
      check_keys(value, {"iat_rva", "key", "group", "covered"}, {}, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  uint64_t iat_rva = 0;
  status = get_u64(value.find("iat_rva"), 0, kU64Max, &iat_rva, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  if (image_size < 8 || iat_rva > image_size - 8) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: import iat_rva out of range");
  }
  const std::string* key = nullptr;
  status = get_string(value.find("key"), &key, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  if (!valid_import_key(*key)) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: invalid import key");
  }
  const std::string* group = nullptr;
  status = get_string(value.find("group"), &group, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  if (group->size() > kMaxGroupBytes) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: import group is too long");
  }
  bool covered = false;
  status = get_bool(value.find("covered"), &covered, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  out.iat_rva = static_cast<uint32_t>(iat_rva);
  out.key = *key;
  out.group = *group;
  out.covered = covered;
  return PcmStatus::Ok;
}

PcmStatus parse_export(const PcmJsonValue& value, uint64_t image_size,
                       PcmExport& out, std::string* err) {
  PcmStatus status = check_keys(value, {"rva", "name", "ordinal"}, {}, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  uint64_t rva = 0;
  uint64_t ordinal = 0;
  status = get_u64(value.find("rva"), 0, image_size - 1, &rva, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  const std::string* name = nullptr;
  status = get_string(value.find("name"), &name, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  if (name->size() > kMaxExportNameBytes) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: export name is too long");
  }
  status = get_u64(value.find("ordinal"), 0, 65535, &ordinal, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  out.rva = static_cast<uint32_t>(rva);
  out.name = *name;
  out.ordinal = static_cast<uint16_t>(ordinal);
  return PcmStatus::Ok;
}

PcmStatus parse_image(const PcmJsonValue& value, PcmImage& out,
                      std::string* err) {
  PcmStatus status = check_keys(
      value,
      {"name", "image_size", "preferred_base", "entry_rva", "flags", "blob",
       "sections", "relocs", "imports", "exports"},
      {"tls_callbacks"}, err);
  if (status != PcmStatus::Ok) {
    return status;
  }

  const std::string* name = nullptr;
  status = get_string(value.find("name"), &name, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  if (name->empty() || name->size() > kMaxNameBytes) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: image name length is out of range");
  }
  for (char raw : *name) {
    const unsigned char c = static_cast<unsigned char>(raw);
    if (c == '/' || c == '\\' || c == 0) {
      return fail(err, PcmStatus::ManifestSchema,
                  "manifest schema: image name has a forbidden character");
    }
  }
  out.name = *name;

  uint64_t image_size = 0;
  status = get_u64(value.find("image_size"), 0, kU64Max, &image_size, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  if (image_size < 1) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: image_size must be positive");
  }
  if (image_size > kMaxImageSize) {
    return fail(err, PcmStatus::BadLimit,
                "image_size exceeds MAX_IMAGE_SIZE");
  }
  out.image_size = static_cast<uint32_t>(image_size);

  uint64_t preferred_base = 0;
  status =
      get_u64(value.find("preferred_base"), 0, kU64Max, &preferred_base, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  out.preferred_base = preferred_base;

  uint64_t entry_rva = 0;
  status = get_u64(value.find("entry_rva"), 0, image_size - 1, &entry_rva, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  out.entry_rva = static_cast<uint32_t>(entry_rva);

  const PcmJsonValue* flags = value.find("flags");
  if (flags == nullptr) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: missing image flags");
  }
  status = check_keys(*flags,
                      {"has_entry", "has_tls", "has_exceptions", "loadable"},
                      {}, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  status = get_bool(flags->find("has_entry"), &out.has_entry, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  status = get_bool(flags->find("has_tls"), &out.has_tls, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  status = get_bool(flags->find("has_exceptions"), &out.has_exceptions, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  status = get_bool(flags->find("loadable"), &out.loadable, err);
  if (status != PcmStatus::Ok) {
    return status;
  }

  const PcmJsonValue* blob = value.find("blob");
  if (blob == nullptr) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: missing image blob");
  }
  status = check_keys(*blob, {"offset", "size", "sha256"}, {}, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  uint64_t blob_offset = 0;
  uint64_t blob_size = 0;
  status = get_u64(blob->find("offset"), 0, kU64Max, &blob_offset, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  status = get_u64(blob->find("size"), 0, kU64Max, &blob_size, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  if (blob_size != image_size) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: image blob size must equal image_size");
  }
  out.blob.offset = blob_offset;
  out.blob.size = blob_size;
  status = get_sha256(blob->find("sha256"), out.blob.sha256, err);
  if (status != PcmStatus::Ok) {
    return status;
  }

  const PcmJsonValue* sections = value.find("sections");
  if (sections == nullptr || sections->type != PcmJsonValue::Type::Array) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: sections must be an array");
  }
  if (sections->array.size() > kMaxSectionsPerImage) {
    return fail(err, PcmStatus::BadLimit, "image has too many sections");
  }
  out.sections.reserve(sections->array.size());
  for (const PcmJsonValue& item : sections->array) {
    PcmSection section;
    status = parse_section(item, image_size, section, err);
    if (status != PcmStatus::Ok) {
      return status;
    }
    out.sections.push_back(section);
  }

  const PcmJsonValue* relocs = value.find("relocs");
  if (relocs == nullptr || relocs->type != PcmJsonValue::Type::Array) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: relocs must be an array");
  }
  if (relocs->array.size() > kMaxRelocsPerImage) {
    return fail(err, PcmStatus::BadLimit, "image has too many relocations");
  }
  out.relocs.reserve(relocs->array.size());
  bool have_previous = false;
  uint64_t previous = 0;
  for (const PcmJsonValue& item : relocs->array) {
    uint64_t rva = 0;
    status = get_u64(&item, 0, kU64Max, &rva, err);
    if (status != PcmStatus::Ok) {
      return fail(err, PcmStatus::ManifestSchema,
                  "manifest schema: relocation RVA is out of range");
    }
    if (rva > image_size || image_size - rva < 8) {
      return fail(err, PcmStatus::ManifestSchema,
                  "manifest schema: relocation RVA is out of range");
    }
    if (have_previous && rva <= previous) {
      return fail(err, PcmStatus::ManifestSchema,
                  "manifest schema: relocs must be strictly ascending");
    }
    previous = rva;
    have_previous = true;
    out.relocs.push_back(static_cast<uint32_t>(rva));
  }

  const PcmJsonValue* callbacks = value.find("tls_callbacks");
  if (callbacks != nullptr) {
    if (callbacks->type != PcmJsonValue::Type::Array) {
      return fail(err, PcmStatus::ManifestSchema,
                  "manifest schema: tls_callbacks must be an array");
    }
    if (callbacks->array.size() > kMaxTlsCallbacks) {
      return fail(err, PcmStatus::BadLimit, "image has too many TLS callbacks");
    }
    out.tls_callbacks.reserve(callbacks->array.size());
    for (const PcmJsonValue& item : callbacks->array) {
      uint64_t rva = 0;
      status = get_u64(&item, 0, image_size - 1, &rva, err);
      if (status != PcmStatus::Ok) {
        return status;
      }
      out.tls_callbacks.push_back(static_cast<uint32_t>(rva));
    }
  }

  const PcmJsonValue* imports = value.find("imports");
  if (imports == nullptr || imports->type != PcmJsonValue::Type::Array) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: imports must be an array");
  }
  if (imports->array.size() > kMaxImportsPerImage) {
    return fail(err, PcmStatus::BadLimit, "image has too many imports");
  }
  out.imports.reserve(imports->array.size());
  for (const PcmJsonValue& item : imports->array) {
    PcmImport import;
    status = parse_import(item, image_size, import, err);
    if (status != PcmStatus::Ok) {
      return status;
    }
    out.imports.push_back(std::move(import));
  }

  const PcmJsonValue* exports = value.find("exports");
  if (exports == nullptr || exports->type != PcmJsonValue::Type::Array) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: exports must be an array");
  }
  if (exports->array.size() > kMaxExportsPerImage) {
    return fail(err, PcmStatus::BadLimit, "image has too many exports");
  }
  out.exports.reserve(exports->array.size());
  for (const PcmJsonValue& item : exports->array) {
    PcmExport exp;
    status = parse_export(item, image_size, exp, err);
    if (status != PcmStatus::Ok) {
      return status;
    }
    out.exports.push_back(std::move(exp));
  }

  // Semantic flag rules from the contract (section 3.1).
  if (out.has_entry != (out.entry_rva != 0)) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: has_entry does not match entry_rva");
  }
  if (out.loadable) {
    for (const PcmImport& imp : out.imports) {
      if (!imp.covered) {
        return fail(err, PcmStatus::ManifestSchema,
                    "manifest schema: loadable image has uncovered imports");
      }
    }
    constexpr uint32_t kPageSize = 4096;
    const uint32_t page_count =
        (out.image_size + kPageSize - 1u) / kPageSize;
    std::vector<uint8_t> page_bits(page_count, 0);
    for (const PcmSection& section : out.sections) {
      const uint32_t prot_bits = section.flags & (kSectionWrite | kSectionExecute);
      if ((prot_bits & kSectionWrite) != 0 &&
          (prot_bits & kSectionExecute) != 0) {
        return fail(err, PcmStatus::ManifestSchema,
                    "manifest schema: loadable image has a W+X section");
      }
      const uint64_t span = section.vsize > 1 ? section.vsize : 1;
      const uint64_t first = section.rva / kPageSize;
      const uint64_t last = (section.rva + span - 1) / kPageSize;
      for (uint64_t page = first; page <= last; ++page) {
        page_bits[static_cast<size_t>(page)] |= static_cast<uint8_t>(prot_bits);
      }
    }
    for (uint8_t bits : page_bits) {
      if ((bits & kSectionWrite) != 0 && (bits & kSectionExecute) != 0) {
        return fail(err, PcmStatus::ManifestSchema,
                    "manifest schema: loadable image has a W+X page");
      }
    }
  }

  return PcmStatus::Ok;
}

PcmStatus parse_file_entry(const PcmJsonValue& value, PcmFile& out,
                           std::string* err) {
  PcmStatus status =
      check_keys(value, {"path", "role", "offset", "size", "sha256"}, {}, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  const std::string* path = nullptr;
  status = get_string(value.find("path"), &path, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  if (!valid_rel_path(*path)) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: unsafe file path");
  }
  const std::string* role = nullptr;
  status = get_string(value.find("role"), &role, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  if (*role != "data" && *role != "script" && *role != "plugin" &&
      *role != "vehicle_pack") {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: unknown file role");
  }
  uint64_t offset = 0;
  uint64_t size = 0;
  status = get_u64(value.find("offset"), 0, kU64Max, &offset, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  status = get_u64(value.find("size"), 0, kU64Max, &size, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  out.path = *path;
  out.role = *role;
  out.blob.offset = offset;
  out.blob.size = size;
  status = get_sha256(value.find("sha256"), out.blob.sha256, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  return PcmStatus::Ok;
}

PcmStatus parse_manifest(const PcmJsonValue& root, PcmPackage& package,
                         std::string* err) {
  PcmStatus status =
      check_keys(root, {"format", "id", "name", "images", "files"},
                 {"generator"}, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  const std::string* format = nullptr;
  status = get_string(root.find("format"), &format, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  if (*format != kFormatString) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: format is not rs-pcmod/1");
  }
  const std::string* id = nullptr;
  status = get_string(root.find("id"), &id, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  if (!valid_id(*id)) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: invalid package id");
  }
  package.id = *id;
  const std::string* name = nullptr;
  status = get_string(root.find("name"), &name, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  if (name->empty() || name->size() > kMaxPackageNameBytes) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: package name length is out of range");
  }
  package.name = *name;
  const PcmJsonValue* generator = root.find("generator");
  if (generator != nullptr) {
    const std::string* text = nullptr;
    status = get_string(generator, &text, err);
    if (status != PcmStatus::Ok) {
      return status;
    }
    package.generator = *text;
  }

  const PcmJsonValue* images = root.find("images");
  const PcmJsonValue* files = root.find("files");
  if (images == nullptr || images->type != PcmJsonValue::Type::Array) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: images must be an array");
  }
  if (files == nullptr || files->type != PcmJsonValue::Type::Array) {
    return fail(err, PcmStatus::ManifestSchema,
                "manifest schema: files must be an array");
  }
  if (images->array.size() > kMaxImages) {
    return fail(err, PcmStatus::BadLimit, "package has too many images");
  }
  if (files->array.size() > kMaxFiles) {
    return fail(err, PcmStatus::BadLimit, "package has too many files");
  }

  package.images.reserve(images->array.size());
  bool have_previous = false;
  std::string previous;
  std::set<std::string> seen_folds;
  for (const PcmJsonValue& item : images->array) {
    PcmImage image;
    status = parse_image(item, image, err);
    if (status != PcmStatus::Ok) {
      return status;
    }
    if (have_previous && !bytes_less(previous, image.name)) {
      return fail(err, PcmStatus::ManifestSchema,
                  "manifest schema: images are not sorted by unique name");
    }
    if (!seen_folds.insert(ascii_fold(image.name)).second) {
      return fail(err, PcmStatus::ManifestSchema,
                  "manifest schema: duplicate image name under case folding");
    }
    previous = image.name;
    have_previous = true;
    package.images.push_back(std::move(image));
  }

  package.files.reserve(files->array.size());
  have_previous = false;
  previous.clear();
  seen_folds.clear();
  for (const PcmJsonValue& item : files->array) {
    PcmFile entry;
    status = parse_file_entry(item, entry, err);
    if (status != PcmStatus::Ok) {
      return status;
    }
    if (have_previous && !bytes_less(previous, entry.path)) {
      return fail(err, PcmStatus::ManifestSchema,
                  "manifest schema: files are not sorted by unique path");
    }
    if (!seen_folds.insert(ascii_fold(entry.path)).second) {
      return fail(err, PcmStatus::ManifestSchema,
                  "manifest schema: duplicate file path under case folding");
    }
    previous = entry.path;
    have_previous = true;
    package.files.push_back(std::move(entry));
  }

  return PcmStatus::Ok;
}

PcmStatus check_blob_layout(const uint8_t* data, uint64_t file_size,
                            uint64_t manifest_size, const PcmPackage& package,
                            std::string* err) {
  const uint64_t manifest_end = kHeaderSize + manifest_size;
  uint64_t cursor = manifest_end;

  const auto check_blob = [&](const PcmBlobRef& blob) -> PcmStatus {
    if (blob.offset % kBlobAlign != 0) {
      return fail(err, PcmStatus::BadBlobAlign,
                  "blob offset is not 16-byte aligned");
    }
    const uint64_t expected = (cursor + (kBlobAlign - 1)) & ~(kBlobAlign - 1);
    if (blob.offset < manifest_end || blob.offset > file_size ||
        blob.size > file_size - blob.offset || blob.offset != expected) {
      return fail(err, PcmStatus::BadBlobBounds,
                  "blob is outside the canonical package layout");
    }
    const PcmSha256Digest digest =
        pcm_sha256(data + static_cast<size_t>(blob.offset),
                   static_cast<size_t>(blob.size));
    if (std::memcmp(digest.bytes, blob.sha256, sizeof(digest.bytes)) != 0) {
      return fail(err, PcmStatus::BadBlobHash,
                  "blob hash does not match the manifest");
    }
    cursor = blob.offset + blob.size;
    return PcmStatus::Ok;
  };

  for (const PcmImage& image : package.images) {
    PcmStatus status = check_blob(image.blob);
    if (status != PcmStatus::Ok) {
      return status;
    }
  }
  for (const PcmFile& file : package.files) {
    PcmStatus status = check_blob(file.blob);
    if (status != PcmStatus::Ok) {
      return status;
    }
  }
  if (cursor != file_size) {
    return fail(err, PcmStatus::BadSize,
                "package has trailing or missing bytes after the last blob");
  }
  return PcmStatus::Ok;
}

PcmStatus parse_impl(const uint8_t* data, size_t size, PcmPackage& out,
                     std::string* err) {
  if (data == nullptr) {
    return fail(err, PcmStatus::NullArgument, "package data is null");
  }
  if (static_cast<uint64_t>(size) > kMaxPackageBytes) {
    return fail(err, PcmStatus::BadLimit, "package exceeds MAX_PACKAGE_BYTES");
  }
  if (size < 8 || std::memcmp(data, kMagic, 8) != 0) {
    return fail(err, PcmStatus::BadMagic, "not an rs-pcmod package");
  }
  if (size < kHeaderSize) {
    return fail(err, PcmStatus::BadHeader, "package header is truncated");
  }

  const uint32_t version = load_u32(data + 8);
  const uint32_t header_size = load_u32(data + 12);
  const uint64_t file_size = load_u64(data + 16);
  const uint64_t manifest_offset = load_u64(data + 24);
  const uint64_t manifest_size = load_u64(data + 32);
  const uint32_t manifest_crc = load_u32(data + 40);
  const uint32_t flags = load_u32(data + 44);
  if (version != kFormatVersion) {
    return fail(err, PcmStatus::BadVersion, "unsupported package version");
  }
  if (header_size != kHeaderSize) {
    return fail(err, PcmStatus::BadHeader, "invalid header size");
  }
  if (manifest_offset != kManifestOffset) {
    return fail(err, PcmStatus::BadHeader, "invalid manifest offset");
  }
  if (flags != 0) {
    return fail(err, PcmStatus::BadHeader, "unsupported header flags");
  }
  if (file_size != static_cast<uint64_t>(size)) {
    return fail(err, PcmStatus::BadSize,
                "header file_size does not match the package length");
  }
  if (manifest_size > kMaxManifestBytes) {
    return fail(err, PcmStatus::ManifestTooLarge,
                "manifest exceeds MAX_MANIFEST_BYTES");
  }
  if (manifest_size < 2) {
    return fail(err, PcmStatus::BadHeader, "invalid manifest size");
  }
  if (manifest_size > file_size - kHeaderSize) {
    return fail(err, PcmStatus::BadSize,
                "manifest extends past the end of the package");
  }
  const size_t manifest_len = static_cast<size_t>(manifest_size);
  const uint8_t* manifest = data + kHeaderSize;
  if (pcm_crc32(manifest, manifest_len) != manifest_crc) {
    return fail(err, PcmStatus::BadCrc,
                "manifest CRC-32 does not match the header");
  }
  const PcmSha256Digest header_sha = pcm_sha256(manifest, manifest_len);
  if (std::memcmp(header_sha.bytes, data + 48, 32) != 0) {
    return fail(err, PcmStatus::BadSha256,
                "manifest SHA-256 does not match the header");
  }

  PcmJsonValue root;
  PcmStatus status = pcm_json_parse(manifest, manifest_len, root, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  PcmPackage package;
  status = parse_manifest(root, package, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  status = check_blob_layout(data, file_size, manifest_size, package, err);
  if (status != PcmStatus::Ok) {
    return status;
  }
  package.data = data;
  package.size = size;
  out = std::move(package);
  return PcmStatus::Ok;
}

PcmStatus verify_impl(const uint8_t* data, size_t size,
                      const PcmPackage& package, std::string* err) {
  if (data == nullptr) {
    return fail(err, PcmStatus::NullArgument, "package data is null");
  }
  if (static_cast<uint64_t>(size) > kMaxPackageBytes) {
    return fail(err, PcmStatus::BadLimit, "package exceeds MAX_PACKAGE_BYTES");
  }
  if (size < kHeaderSize) {
    return fail(err, PcmStatus::BadBlobBounds,
                "package is smaller than the header");
  }
  if (std::memcmp(data, kMagic, 8) != 0) {
    return fail(err, PcmStatus::BadMagic, "not an rs-pcmod package");
  }
  const uint32_t version = load_u32(data + 8);
  const uint32_t header_size = load_u32(data + 12);
  const uint64_t file_size = load_u64(data + 16);
  const uint64_t manifest_offset = load_u64(data + 24);
  const uint64_t manifest_size = load_u64(data + 32);
  const uint32_t manifest_crc = load_u32(data + 40);
  const uint32_t flags = load_u32(data + 44);
  if (version != kFormatVersion) {
    return fail(err, PcmStatus::BadVersion, "unsupported package version");
  }
  if (header_size != kHeaderSize) {
    return fail(err, PcmStatus::BadHeader, "invalid header size");
  }
  if (manifest_offset != kManifestOffset) {
    return fail(err, PcmStatus::BadHeader, "invalid manifest offset");
  }
  if (flags != 0) {
    return fail(err, PcmStatus::BadHeader, "unsupported header flags");
  }
  if (file_size != static_cast<uint64_t>(size)) {
    return fail(err, PcmStatus::BadSize,
                "header file_size does not match the package length");
  }
  if (manifest_size > kMaxManifestBytes) {
    return fail(err, PcmStatus::ManifestTooLarge,
                "manifest exceeds MAX_MANIFEST_BYTES");
  }
  if (manifest_size < 2) {
    return fail(err, PcmStatus::BadHeader, "invalid manifest size");
  }
  if (manifest_size > file_size - kHeaderSize) {
    return fail(err, PcmStatus::BadSize,
                "manifest extends past the end of the package");
  }
  const size_t manifest_len = static_cast<size_t>(manifest_size);
  const uint8_t* manifest = data + kHeaderSize;
  if (pcm_crc32(manifest, manifest_len) != manifest_crc) {
    return fail(err, PcmStatus::BadCrc,
                "manifest CRC-32 does not match the header");
  }
  const PcmSha256Digest header_sha = pcm_sha256(manifest, manifest_len);
  if (std::memcmp(header_sha.bytes, data + 48, 32) != 0) {
    return fail(err, PcmStatus::BadSha256,
                "manifest SHA-256 does not match the header");
  }
  for (const PcmImage& image : package.images) {
    if (image.blob.size != image.image_size) {
      return fail(err, PcmStatus::BadBlobBounds,
                  "image blob size does not match image_size");
    }
  }
  return check_blob_layout(data, file_size, manifest_size, package, err);
}

}  // namespace

PcmStatus parse_package(const uint8_t* data, size_t size, PcmPackage& out,
                        std::string* err) {
  if (err != nullptr) {
    err->clear();
  }
  reset_package(out);
  if (data == nullptr) {
    return fail(err, PcmStatus::NullArgument, "package data is null");
  }
#if PCM_HAS_EXCEPTIONS
  try {
#endif
    PcmStatus status = parse_impl(data, size, out, err);
    if (status != PcmStatus::Ok) {
      reset_package(out);
    }
    return status;
#if PCM_HAS_EXCEPTIONS
  } catch (const std::bad_alloc&) {
    reset_package(out);
    return fail(err, PcmStatus::OutOfMemory, "out of memory");
  } catch (...) {
    reset_package(out);
    return fail(err, PcmStatus::Internal, "internal error");
  }
#endif
}

PcmStatus verify_package(const uint8_t* data, size_t size,
                         const PcmPackage& pkg, std::string* err) {
  if (err != nullptr) {
    err->clear();
  }
  if (data == nullptr) {
    return fail(err, PcmStatus::NullArgument, "package data is null");
  }
#if PCM_HAS_EXCEPTIONS
  try {
#endif
    return verify_impl(data, size, pkg, err);
#if PCM_HAS_EXCEPTIONS
  } catch (const std::bad_alloc&) {
    return fail(err, PcmStatus::OutOfMemory, "out of memory");
  } catch (...) {
    return fail(err, PcmStatus::Internal, "internal error");
  }
#endif
}

}  // namespace pcm
