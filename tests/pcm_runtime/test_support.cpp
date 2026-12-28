/* SPDX-License-Identifier: MIT */
/*
 * Host tests for the pcm runtime support layer: limits, status names,
 * CRC-32, SHA-256 and the strict JSON parser.
 *
 * These tests do not execute converted code and do not need a console.
 */

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#include "pcm_crc32.hpp"
#include "pcm_json.hpp"
#include "pcm_limits.hpp"
#include "pcm_sha256.hpp"
#include "pcm_status.hpp"

namespace {

int g_failures = 0;
int g_checks = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        ++g_checks;                                                          \
        if (!(cond)) {                                                       \
            ++g_failures;                                                    \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__,     \
                         #cond);                                             \
        }                                                                    \
    } while (0)

#define CHECK_EQ_U64(got, want)                                              \
    do {                                                                     \
        ++g_checks;                                                          \
        const uint64_t got_ = static_cast<uint64_t>(got);                    \
        const uint64_t want_ = static_cast<uint64_t>(want);                  \
        if (got_ != want_) {                                                 \
            ++g_failures;                                                    \
            std::fprintf(stderr, "FAIL %s:%d: %s = %llu, want %llu\n",       \
                         __FILE__, __LINE__, #got,                           \
                         static_cast<unsigned long long>(got_),              \
                         static_cast<unsigned long long>(want_));            \
        }                                                                    \
    } while (0)

#define CHECK_EQ_STR(got, want)                                              \
    do {                                                                     \
        ++g_checks;                                                          \
        const std::string got_ = std::string(got);                           \
        const std::string want_ = std::string(want);                         \
        if (got_ != want_) {                                                 \
            ++g_failures;                                                    \
            std::fprintf(stderr, "FAIL %s:%d: %s = '%s', want '%s'\n",       \
                         __FILE__, __LINE__, #got, got_.c_str(),             \
                         want_.c_str());                                     \
        }                                                                    \
    } while (0)

// ---------------------------------------------------------------------------
// Limits

static_assert(pcm::kMaxPackageBytes == (8ull * 1024ull * 1024ull * 1024ull),
              "MAX_PACKAGE_BYTES");
static_assert(pcm::kMaxManifestBytes == (8ull * 1024ull * 1024ull),
              "MAX_MANIFEST_BYTES");
static_assert(pcm::kMaxImageSize == (64ull * 1024ull * 1024ull),
              "MAX_IMAGE_SIZE");
static_assert(pcm::kMaxImages == 16, "MAX_IMAGES");
static_assert(pcm::kMaxSectionsPerImage == 96, "MAX_SECTIONS_PER_IMAGE");
static_assert(pcm::kMaxRelocsPerImage == 1000000, "MAX_RELOCS_PER_IMAGE");
static_assert(pcm::kMaxImportsPerImage == 16384, "MAX_IMPORTS_PER_IMAGE");
static_assert(pcm::kMaxExportsPerImage == 8192, "MAX_EXPORTS_PER_IMAGE");
static_assert(pcm::kMaxTlsCallbacks == 256, "MAX_TLS_CALLBACKS");
static_assert(pcm::kMaxFiles == 32768, "MAX_FILES");
static_assert(pcm::kMaxPathBytes == 240, "MAX_PATH_BYTES");
static_assert(pcm::kMaxKeyBytes == 255, "MAX_KEY_BYTES");
static_assert(pcm::kMaxNameBytes == 255, "MAX_NAME_BYTES");
static_assert(pcm::kMaxInputFiles == 100000, "MAX_INPUT_FILES");
static_assert(pcm::kMaxPeFileBytes == (512ull * 1024ull * 1024ull),
              "MAX_PE_FILE_BYTES");
static_assert(pcm::kHeaderSize == 80, "HEADER_SIZE");
static_assert(pcm::kManifestOffset == 80, "MANIFEST_OFFSET");
static_assert(pcm::kBlobAlign == 16, "BLOB_ALIGN");
static_assert(pcm::kMaxJsonValues == 1500000, "MAX_JSON_VALUES");

// ---------------------------------------------------------------------------
// Status names

void test_status() {
    struct Pair {
        pcm::PcmStatus status;
        const char* name;
    };
    const Pair pairs[] = {
        {pcm::PcmStatus::Ok, "OK"},
        {pcm::PcmStatus::BadMagic, "BAD_MAGIC"},
        {pcm::PcmStatus::BadVersion, "BAD_VERSION"},
        {pcm::PcmStatus::BadHeader, "BAD_HEADER"},
        {pcm::PcmStatus::BadSize, "BAD_SIZE"},
        {pcm::PcmStatus::BadCrc, "BAD_CRC"},
        {pcm::PcmStatus::BadSha256, "BAD_SHA256"},
        {pcm::PcmStatus::ManifestTooLarge, "MANIFEST_TOO_LARGE"},
        {pcm::PcmStatus::ManifestJson, "MANIFEST_JSON"},
        {pcm::PcmStatus::ManifestSchema, "MANIFEST_SCHEMA"},
        {pcm::PcmStatus::BadLimit, "BAD_LIMIT"},
        {pcm::PcmStatus::BadBlobBounds, "BAD_BLOB_BOUNDS"},
        {pcm::PcmStatus::BadBlobAlign, "BAD_BLOB_ALIGN"},
        {pcm::PcmStatus::BadBlobHash, "BAD_BLOB_HASH"},
        {pcm::PcmStatus::BadReloc, "BAD_RELOC"},
        {pcm::PcmStatus::WxSection, "WX_SECTION"},
        {pcm::PcmStatus::NotLoadable, "NOT_LOADABLE"},
        {pcm::PcmStatus::UnknownImport, "UNKNOWN_IMPORT"},
        {pcm::PcmStatus::ResolverFailed, "RESOLVER_FAILED"},
        {pcm::PcmStatus::ProtectFailed, "PROTECT_FAILED"},
        {pcm::PcmStatus::NullArgument, "NULL_ARGUMENT"},
        {pcm::PcmStatus::IoError, "IO_ERROR"},
        {pcm::PcmStatus::OutOfMemory, "OUT_OF_MEMORY"},
        {pcm::PcmStatus::Internal, "INTERNAL"},
    };
    for (const Pair& pair : pairs) {
        const char* got = pcm::pcm_status_name(pair.status);
        CHECK(got != nullptr);
        CHECK_EQ_STR(got != nullptr ? got : "", pair.name);
        CHECK(pcm::pcm_status_ok(pair.status) ==
              (pair.status == pcm::PcmStatus::Ok));
    }
    CHECK(static_cast<int>(pcm::PcmStatus::Ok) == 0);

    const char* unknown =
        pcm::pcm_status_name(static_cast<pcm::PcmStatus>(255));
    CHECK(unknown != nullptr);
    CHECK(unknown != nullptr && std::strlen(unknown) > 0);
    CHECK(unknown != nullptr && std::strcmp(unknown, "OK") != 0);
    CHECK(!pcm::pcm_status_ok(static_cast<pcm::PcmStatus>(255)));
}

// ---------------------------------------------------------------------------
// CRC-32

void test_crc32() {
    CHECK_EQ_U64(pcm::pcm_crc32(nullptr, 0), 0u);
    const char* digits = "123456789";
    CHECK_EQ_U64(pcm::pcm_crc32(reinterpret_cast<const uint8_t*>(digits), 9),
                 0xCBF43926u);

    // Chunked updates must match the one-shot value.
    std::vector<uint8_t> buf(100000);
    uint32_t state = 0x12345678u;
    for (size_t i = 0; i < buf.size(); ++i) {
        state = state * 1664525u + 1013904223u;
        buf[i] = static_cast<uint8_t>(state >> 24);
    }
    const uint32_t one_shot = pcm::pcm_crc32(buf.data(), buf.size());
    pcm::PcmCrc32 chunked;
    size_t pos = 0;
    const size_t steps[] = {1, 7, 4096, 65537};
    size_t step = 0;
    while (pos < buf.size()) {
        size_t n = steps[step % 4];
        if (n > buf.size() - pos) {
            n = buf.size() - pos;
        }
        chunked.update(buf.data() + pos, n);
        pos += n;
        ++step;
    }
    CHECK_EQ_U64(chunked.final(), one_shot);
    CHECK_EQ_U64(pcm::pcm_crc32(nullptr, 0), pcm::PcmCrc32().final());
}

// ---------------------------------------------------------------------------
// SHA-256

std::string hex_digest(const pcm::PcmSha256Digest& digest) {
    char hex[65];
    pcm::pcm_sha256_to_hex(digest, hex);
    return std::string(hex);
}

void test_sha256() {
    const pcm::PcmSha256Digest empty = pcm::pcm_sha256(nullptr, 0);
    CHECK_EQ_STR(hex_digest(empty),
                 "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7"
                 "852b855");

    const char* abc = "abc";
    const pcm::PcmSha256Digest abc_digest =
        pcm::pcm_sha256(reinterpret_cast<const uint8_t*>(abc), 3);
    CHECK_EQ_STR(hex_digest(abc_digest),
                 "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f2"
                 "0015ad");

    // One million 'a' bytes, streamed in uneven chunks.
    pcm::PcmSha256 streamed;
    std::vector<uint8_t> chunk(1000, static_cast<uint8_t>('a'));
    for (int i = 0; i < 1000; ++i) {
        streamed.update(chunk.data(), chunk.size());
    }
    const pcm::PcmSha256Digest million = streamed.final();
    CHECK_EQ_STR(hex_digest(million),
                 "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7"
                 "112cd0");

    // The hex helpers accept lowercase only, exactly 64 characters.
    const char* abc_hex =
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    CHECK(pcm::pcm_sha256_equals_hex(abc_digest, abc_hex));
    CHECK(!pcm::pcm_sha256_equals_hex(
        abc_digest,
        "BA7816BF8F01CFEA414140DE5DAE2223B00361A396177A9CB410FF61F20015AD"));
    CHECK(!pcm::pcm_sha256_equals_hex(
        abc_digest,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015a"));
    CHECK(!pcm::pcm_sha256_equals_hex(
        abc_digest,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad0"));
    CHECK(!pcm::pcm_sha256_equals_hex(abc_digest, nullptr));
    CHECK(!pcm::pcm_sha256_equals_hex(abc_digest, ""));

    // Streamed "abc" in odd chunks matches the one-shot digest.
    pcm::PcmSha256 odd;
    const uint8_t ragged[] = {'a', 'b', 'c'};
    odd.update(ragged, 1);
    odd.update(ragged + 1, 2);
    CHECK(hex_digest(odd.final()) == hex_digest(abc_digest));
}

// ---------------------------------------------------------------------------
// JSON parser

pcm::PcmStatus parse(const std::string& text, pcm::PcmJsonValue& out,
                     std::string* err = nullptr) {
    return pcm::pcm_json_parse(
        reinterpret_cast<const uint8_t*>(text.data()), text.size(), out, err);
}

bool rejects(const std::string& text) {
    pcm::PcmJsonValue value;
    std::string err;
    pcm::PcmStatus status = parse(text, value, &err);
    if (status == pcm::PcmStatus::Ok) {
        std::fprintf(stderr, "unexpectedly accepted JSON: %s\n", text.c_str());
        return false;
    }
    return status != pcm::PcmStatus::Ok;
}

bool accepts(const std::string& text) {
    pcm::PcmJsonValue value;
    std::string err;
    pcm::PcmStatus status = parse(text, value, &err);
    if (status != pcm::PcmStatus::Ok) {
        std::fprintf(stderr, "unexpectedly rejected JSON: %s (%s)\n",
                     text.c_str(), err.c_str());
        return false;
    }
    return true;
}

void test_json_valid() {
    const std::string doc =
        "{"
        "\"format\":\"rs-pcmod/1\","
        "\"n\":18446744073709551615,"
        "\"zero\":0,"
        "\"neg\":-5,"
        "\"t\":true,"
        "\"f\":false,"
        "\"nil\":null,"
        "\"arr\":[1,\"two\",{\"deep\":[true,null]}],"
        "\"s\":\"a\\\"b\\\\c\\/d\\b\\f\\n\\r\\t\\u0041\\u00e9\\ud83d\\ude00\""
        "}";

    pcm::PcmJsonValue root;
    std::string err;
    pcm::PcmStatus status = parse(doc, root, &err);
    CHECK(status == pcm::PcmStatus::Ok);
    CHECK(root.type == pcm::PcmJsonValue::Type::Object);

    const pcm::PcmJsonValue* format = root.find("format");
    CHECK(format != nullptr);
    if (format != nullptr) {
        CHECK(format->type == pcm::PcmJsonValue::Type::String);
        CHECK_EQ_STR(format->string, "rs-pcmod/1");
    }

    const pcm::PcmJsonValue* n = root.find("n");
    CHECK(n != nullptr);
    if (n != nullptr) {
        CHECK(n->type == pcm::PcmJsonValue::Type::Int);
        CHECK(n->negative == false);
        CHECK_EQ_U64(n->number, 18446744073709551615ull);
    }

    const pcm::PcmJsonValue* zero = root.find("zero");
    CHECK(zero != nullptr && zero->type == pcm::PcmJsonValue::Type::Int &&
          !zero->negative && zero->number == 0);

    const pcm::PcmJsonValue* neg = root.find("neg");
    CHECK(neg != nullptr && neg->type == pcm::PcmJsonValue::Type::Int &&
          neg->negative && neg->number == 5);

    const pcm::PcmJsonValue* t = root.find("t");
    CHECK(t != nullptr && t->type == pcm::PcmJsonValue::Type::Bool &&
          t->boolean == true);
    const pcm::PcmJsonValue* f = root.find("f");
    CHECK(f != nullptr && f->type == pcm::PcmJsonValue::Type::Bool &&
          f->boolean == false);
    const pcm::PcmJsonValue* nil = root.find("nil");
    CHECK(nil != nullptr && nil->type == pcm::PcmJsonValue::Type::Null);
    CHECK(root.find("missing") == nullptr);

    const pcm::PcmJsonValue* arr = root.find("arr");
    CHECK(arr != nullptr && arr->type == pcm::PcmJsonValue::Type::Array);
    if (arr != nullptr) {
        CHECK_EQ_U64(arr->array.size(), 3u);
        if (arr->array.size() == 3) {
            CHECK(arr->array[0].type == pcm::PcmJsonValue::Type::Int &&
                  arr->array[0].number == 1);
            CHECK(arr->array[1].type == pcm::PcmJsonValue::Type::String &&
                  arr->array[1].string == "two");
            CHECK(arr->array[2].type == pcm::PcmJsonValue::Type::Object);
            const pcm::PcmJsonValue* deep = arr->array[2].find("deep");
            CHECK(deep != nullptr && deep->type == pcm::PcmJsonValue::Type::Array &&
                  deep->array.size() == 2);
            if (deep != nullptr && deep->array.size() == 2) {
                CHECK(deep->array[0].type == pcm::PcmJsonValue::Type::Bool &&
                      deep->array[0].boolean == true);
                CHECK(deep->array[1].type == pcm::PcmJsonValue::Type::Null);
            }
            // find() on a non-object returns nullptr.
            CHECK(arr->array[0].find("x") == nullptr);
        }
    }

    const pcm::PcmJsonValue* s = root.find("s");
    CHECK(s != nullptr && s->type == pcm::PcmJsonValue::Type::String);
    if (s != nullptr) {
        const std::string expect =
            "a\"b\\c/d\b\f\n\r\tA\xC3\xA9\xF0\x9F\x98\x80";
        CHECK_EQ_STR(s->string, expect);
    }

    // Whitespace around tokens is allowed.
    CHECK(accepts(" \n\t{ \"a\" : [ 1 , 2 ] } \r\n"));
    CHECK(accepts("{\"a\":1} "));
    // Six nested containers of mixed kinds are accepted.
    CHECK(accepts("[[[{\"a\":[{\"b\":1}]}]]]"));
    CHECK(accepts("{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":1}}}}}}"));
    // Empty containers.
    CHECK(accepts("{}"));
    CHECK(accepts("[]"));
    // Escaped solidus and quotes.
    CHECK(accepts("\"\\/\\\"\\\\\""));
    // Boundary depth: six nested containers are accepted.
    CHECK(accepts("[[[[[[0]]]]]]"));
    // Valid unicode escapes produce valid UTF-8.
    if (accepts("\"\\u0000\"")) {
        pcm::PcmJsonValue nul;
        CHECK(parse("\"\\u0000\"", nul) == pcm::PcmStatus::Ok);
        CHECK(nul.type == pcm::PcmJsonValue::Type::String);
        CHECK(nul.string.size() == 1 && nul.string[0] == '\0');
    }
    // Numbers at the top of the uint64 range are accepted.
    CHECK(accepts("{\"a\":9223372036854775808}"));
}

void test_json_invalid() {
    // Duplicate keys.
    CHECK(rejects("{\"a\":1,\"a\":2}"));
    CHECK(rejects("{\"x\":{\"a\":1,\"a\":2}}"));
    CHECK(rejects("{\"a\":1,\"b\":2,\"a\":3}"));

    // Non-integer numbers.
    CHECK(rejects("{\"a\":1.5}"));
    CHECK(rejects("{\"a\":1.0}"));
    CHECK(rejects("{\"a\":1e3}"));
    CHECK(rejects("{\"a\":1E3}"));
    CHECK(rejects("{\"a\":1e+3}"));
    CHECK(rejects("{\"a\":1e-3}"));
    CHECK(rejects("{\"a\":-1.5}"));
    CHECK(rejects("{\"a\":.5}"));
    // Bad integer syntax.
    CHECK(rejects("{\"a\":01}"));
    CHECK(rejects("{\"a\":-01}"));
    CHECK(rejects("{\"a\":+1}"));
    CHECK(rejects("{\"a\":-}"));
    CHECK(rejects("{\"a\":--1}"));
    CHECK(rejects("{\"a\":18446744073709551616}"));
    CHECK(rejects("{\"a\":99999999999999999999999999}"));
    // Bad literals.
    CHECK(rejects("{\"a\":tru}"));
    CHECK(rejects("{\"a\":nul}"));
    CHECK(rejects("{\"a\":fals}"));
    CHECK(rejects("{\"a\":True}"));
    CHECK(rejects("{\"a\":undefined}"));

    // Byte order mark and invalid UTF-8.
    CHECK(rejects(std::string("\xEF\xBB\xBF{}", 5)));
    CHECK(rejects(std::string("{\"a\":\"") + "\xFF" + "\"}"));
    CHECK(rejects(std::string("{\"a\":\"") + "\xC0\x80" + "\"}"));
    CHECK(rejects(std::string("{\"a\":\"") + "\xE2\x82" + "\"}"));
    CHECK(rejects(std::string("{\"a\":\"") + "\xED\xA0\x80" + "\"}"));
    CHECK(rejects(std::string("{\"a\":\"") + "\xF4\x90\x80\x80" + "\"}"));
    CHECK(rejects(std::string("{\"a\":\"") + "\x80" + "\"}"));
    // Raw control characters in strings.
    CHECK(rejects(std::string("{\"a\":\"line\nbreak\"}")));
    CHECK(rejects(std::string("{\"a\":\"tab\there\"}")));
    CHECK(rejects(std::string("{\"a\":\"") + "\x01" + "\"}"));
    // Bad escapes.
    CHECK(rejects("{\"a\":\"\\q\"}"));
    CHECK(rejects("{\"a\":\"\\u12G4\"}"));
    CHECK(rejects("{\"a\":\"\\u12\"}"));
    CHECK(rejects("{\"a\":\"\\u\"}"));
    CHECK(rejects("{\"a\":\"\\ud800\"}"));
    CHECK(rejects("{\"a\":\"\\udc00\"}"));
    CHECK(rejects("{\"a\":\"\\ud800\\u0041\"}"));
    CHECK(rejects("{\"a\":\"\\ud800\\ud800\"}"));
    CHECK(rejects("{\"a\":\"\\\"}"));

    // Depth: seven nested containers exceed the limit of six.
    CHECK(rejects("[[[[[[[0]]]]]]]"));
    CHECK(rejects("{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":{\"g\":1}}}}}}}"));
    // Nested manifests deeper than six.
    CHECK(rejects("[[[[{\"a\":[{\"b\":1}]}]]]]"));

    // Structural errors.
    CHECK(rejects(""));
    CHECK(rejects("   "));
    CHECK(rejects("{"));
    CHECK(rejects("}"));
    CHECK(rejects("{\"a\":1"));
    CHECK(rejects("{\"a\":"));
    CHECK(rejects("{\"a\" 1}"));
    CHECK(rejects("{\"a\":1,}"));
    CHECK(rejects("[1,]"));
    CHECK(rejects("[,1]"));
    CHECK(rejects("[1 2]"));
    CHECK(rejects("{\"a\":1 \"b\":2}"));
    CHECK(rejects("{1:2}"));
    CHECK(rejects("{'a':1}"));
    CHECK(rejects("{\"a\":1}x"));
    CHECK(rejects("{\"a\":1}{}"));
    CHECK(rejects("{\"a\":1} x"));
    CHECK(rejects("[1,2"));
    CHECK(rejects("\"unterminated"));
    CHECK(rejects("{\"a\":\"x}"));
    CHECK(rejects("{\"a\":1}}"));
    CHECK(rejects("[}"));
    CHECK(rejects("null null"));
}

void test_json_null_arguments() {
    pcm::PcmJsonValue value;
    std::string err;
    pcm::PcmStatus status = pcm::pcm_json_parse(nullptr, 0, value, &err);
    CHECK(status != pcm::PcmStatus::Ok);
    status = pcm::pcm_json_parse(nullptr, 5, value, &err);
    CHECK(status != pcm::PcmStatus::Ok);
    const uint8_t x = 'x';
    status = pcm::pcm_json_parse(&x, 1, value, &err);
    CHECK(status != pcm::PcmStatus::Ok);
}

void test_json_edges() {
    pcm::PcmJsonValue value;
    std::string err;

    // Malformed syntax and duplicate keys stay MANIFEST_JSON.
    CHECK(parse("{\"a\":1}", value, &err) == pcm::PcmStatus::Ok);
    CHECK(parse("{\"a\":1,\"a\":2}", value, &err) == pcm::PcmStatus::ManifestJson);
    CHECK(parse("{\"a\":1.5}", value, &err) == pcm::PcmStatus::ManifestJson);
    CHECK(parse("{\"a\":01}", value, &err) == pcm::PcmStatus::ManifestJson);
    CHECK(parse("{\"a\":1}x", value, &err) == pcm::PcmStatus::ManifestJson);

    // Out-of-range integers and nesting deeper than six are MANIFEST_SCHEMA.
    CHECK(parse("{\"a\":18446744073709551616}", value, &err) ==
          pcm::PcmStatus::ManifestSchema);
    CHECK(parse("{\"a\":99999999999999999999999999}", value, &err) ==
          pcm::PcmStatus::ManifestSchema);
    CHECK(parse("[[[[[[[0]]]]]]]", value, &err) == pcm::PcmStatus::ManifestSchema);
    CHECK(parse("{\"a\":{\"b\":{\"c\":{\"d\":{\"e\":{\"f\":{\"g\":1}}}}}}}",
                value, &err) == pcm::PcmStatus::ManifestSchema);
    CHECK(parse("[[[[[[0]]]]]]", value, &err) == pcm::PcmStatus::Ok);

    // Negative numbers parse with a sign flag; -0 is present as negative 0.
    CHECK(parse("{\"a\":-5}", value, &err) == pcm::PcmStatus::Ok);
    const pcm::PcmJsonValue* neg = value.find("a");
    CHECK(neg != nullptr && neg->negative && neg->number == 5);
    CHECK(parse("{\"a\":-0}", value, &err) == pcm::PcmStatus::Ok);
    const pcm::PcmJsonValue* negzero = value.find("a");
    CHECK(negzero != nullptr && negzero->type == pcm::PcmJsonValue::Type::Int &&
          negzero->negative && negzero->number == 0);

    // JSON value budget: [1..11] holds 12 values (the array plus 11 ints).
    const std::string arr = "[1,2,3,4,5,6,7,8,9,10,11]";
    const uint8_t* bytes = reinterpret_cast<const uint8_t*>(arr.data());
    CHECK(pcm::pcm_json_parse(bytes, arr.size(), value, &err, 12) ==
          pcm::PcmStatus::Ok);
    CHECK(pcm::pcm_json_parse(bytes, arr.size(), value, &err, 11) ==
          pcm::PcmStatus::BadLimit);
    CHECK(value.type == pcm::PcmJsonValue::Type::Null && value.array.empty());
    CHECK(pcm::pcm_json_parse(bytes, arr.size(), value, &err, 0) ==
          pcm::PcmStatus::BadLimit);
    CHECK(parse("{\"a\":1}", value, &err) == pcm::PcmStatus::Ok);
    CHECK(value.object.size() == 1 && value.object[0].second.number == 1);
}

}  // namespace

int main() {
    test_status();
    test_crc32();
    test_sha256();
    test_json_valid();
    test_json_invalid();
    test_json_null_arguments();
    test_json_edges();

    if (g_failures != 0) {
        std::fprintf(stderr, "test_support: %d failure(s), %d checks\n",
                     g_failures, g_checks);
        return 1;
    }
    std::printf("PASS test_support (%d checks)\n", g_checks);
    return 0;
}
