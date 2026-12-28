/* SPDX-License-Identifier: GPL-3.0-or-later
 * Host-only self-test for the SHA-256 implementation inside
 * rs_wake_supervisor.c.  It never links or runs on the PS5.
 */
#define main rs_wake_supervisor_program_main
#include "../../xom/jailbreak-1442/wake-supervisor/rs_wake_supervisor.c"
#undef main

#include <stdlib.h>
#include <string.h>

static int check_sha256(const void *data, size_t len, const char *expected)
{
    sha256_ctx ctx;
    unsigned char digest[32];
    char got[65];

    sha256_init(&ctx);
    sha256_update(&ctx, (const unsigned char *)data, len);
    sha256_final(&ctx, digest);
    sha256_hex(digest, got);
    if (strcmp(got, expected) != 0) {
        fprintf(stderr, "SHA256 mismatch: got=%s expected=%s\n", got, expected);
        return 1;
    }
    return 0;
}

int main(void)
{
    unsigned char *million;
    int fail = 0;

    fail |= check_sha256("", 0,
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855");
    fail |= check_sha256("abc", 3,
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    fail |= check_sha256("The quick brown fox jumps over the lazy dog", 43,
        "d7a8fbb307d7809469ca9abcb0082e4f8d5651e46d3cdb762d02d0bf37c9e592");
    /* 56-byte boundary case: one block then a full padding block. */
    fail |= check_sha256("abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq", 56,
        "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1");
    million = (unsigned char *)malloc(1000000);
    if (million == NULL) {
        return 2;
    }
    memset(million, 'a', 1000000);
    fail |= check_sha256(million, 1000000,
        "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0");
    free(million);

    if (fail) {
        return 1;
    }
    puts("SHA256 OK");
    return 0;
}
