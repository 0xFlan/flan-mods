/* SPDX-License-Identifier: MIT */
#pragma once

// Stable runtime status codes shared with docs/contracts/RS-PCMOD.md.
namespace pcm {

enum class PcmStatus : int {
    Ok = 0,
    BadMagic,
    BadVersion,
    BadHeader,
    BadSize,
    BadCrc,
    BadSha256,
    ManifestTooLarge,
    ManifestJson,
    ManifestSchema,
    BadLimit,
    BadBlobBounds,
    BadBlobAlign,
    BadBlobHash,
    BadReloc,
    WxSection,
    NotLoadable,
    UnknownImport,
    ResolverFailed,
    ProtectFailed,
    NullArgument,
    IoError,
    OutOfMemory,
    Internal,
};

// Return the stable uppercase name of a status ("OK", "BAD_MAGIC", ...).
const char* pcm_status_name(PcmStatus status);

// True only for PcmStatus::Ok.
bool pcm_status_ok(PcmStatus status);

}  // namespace pcm
