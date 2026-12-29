"""Format limits and fixed values for rs-pcmod/1 (see docs/contracts/RS-PCMOD.md)."""

import re

# Package header and manifest constants.
FORMAT = "rs-pcmod/1"
PLAN_FORMAT = "rs-pcmod-plan/1"
COMPAT_FORMAT = "rs-pcmod-compat/1"
MAGIC = b"RSPCMOD1"
VERSION = 1
HEADER_SIZE = 80
BLOB_ALIGN = 16

# Limits from the contract (section 4). Keep names and values in sync with
# pcm/runtime/pcm_limits.hpp and the tests.
MAX_PACKAGE_BYTES = 8 * 1024 ** 3
MAX_MANIFEST_BYTES = 8 * 1024 ** 2
MAX_IMAGE_SIZE = 64 * 1024 ** 2
MAX_IMAGES = 16
MAX_SECTIONS_PER_IMAGE = 96
MAX_RELOCS_PER_IMAGE = 1_000_000
MAX_IMPORTS_PER_IMAGE = 16_384
MAX_EXPORTS_PER_IMAGE = 8_192
MAX_TLS_CALLBACKS = 256
MAX_FILES = 32_768
MAX_PATH_BYTES = 240
MAX_KEY_BYTES = 255
MAX_NAME_BYTES = 255
MAX_INPUT_FILES = 100_000
MAX_PE_FILE_BYTES = 512 * 1024 ** 2
MAX_PLAN_CANDIDATES = 64
GAME_PAGE_SIZE = 16384

# Fixed JSON limits stated with the manifest rules.
MAX_GROUP_BYTES = 64
MAX_PACKAGE_NAME_BYTES = 64
MAX_EXPORT_NAME_BYTES = 255
MAX_JSON_VALUES = 1_500_000
MAX_MANIFEST_DEPTH = 6

ID_RE = re.compile(r"^[a-z0-9][a-z0-9_.-]{1,31}$")
FILE_ROLES = ("data", "script", "plugin", "vehicle_pack")
