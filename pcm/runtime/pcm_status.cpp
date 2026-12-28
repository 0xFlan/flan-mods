/* SPDX-License-Identifier: MIT */
#include "pcm_status.hpp"

namespace pcm {

const char* pcm_status_name(PcmStatus status) {
    switch (status) {
        case PcmStatus::Ok:
            return "OK";
        case PcmStatus::BadMagic:
            return "BAD_MAGIC";
        case PcmStatus::BadVersion:
            return "BAD_VERSION";
        case PcmStatus::BadHeader:
            return "BAD_HEADER";
        case PcmStatus::BadSize:
            return "BAD_SIZE";
        case PcmStatus::BadCrc:
            return "BAD_CRC";
        case PcmStatus::BadSha256:
            return "BAD_SHA256";
        case PcmStatus::ManifestTooLarge:
            return "MANIFEST_TOO_LARGE";
        case PcmStatus::ManifestJson:
            return "MANIFEST_JSON";
        case PcmStatus::ManifestSchema:
            return "MANIFEST_SCHEMA";
        case PcmStatus::BadLimit:
            return "BAD_LIMIT";
        case PcmStatus::BadBlobBounds:
            return "BAD_BLOB_BOUNDS";
        case PcmStatus::BadBlobAlign:
            return "BAD_BLOB_ALIGN";
        case PcmStatus::BadBlobHash:
            return "BAD_BLOB_HASH";
        case PcmStatus::BadReloc:
            return "BAD_RELOC";
        case PcmStatus::WxSection:
            return "WX_SECTION";
        case PcmStatus::NotLoadable:
            return "NOT_LOADABLE";
        case PcmStatus::UnknownImport:
            return "UNKNOWN_IMPORT";
        case PcmStatus::ResolverFailed:
            return "RESOLVER_FAILED";
        case PcmStatus::ProtectFailed:
            return "PROTECT_FAILED";
        case PcmStatus::NullArgument:
            return "NULL_ARGUMENT";
        case PcmStatus::IoError:
            return "IO_ERROR";
        case PcmStatus::OutOfMemory:
            return "OUT_OF_MEMORY";
        case PcmStatus::Internal:
            return "INTERNAL";
        default:
            break;
    }
    return "UNKNOWN";
}

bool pcm_status_ok(PcmStatus status) { return status == PcmStatus::Ok; }

}  // namespace pcm
