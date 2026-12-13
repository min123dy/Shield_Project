/* Link against shield_sdk.lib on Windows, or -lshield_sdk on Linux.
   Pass UTF-8 names and a password obtained through the host's secure UI.
   The host owns the password buffer and clears it after the call. */
#include "shield.h"
#include <stdio.h>

int32_t shield_example(const char *source, const char *archive, const char *output_dir,
                       const uint8_t *password, size_t password_bytes) {
    const shield_credentials credentials = {
        password, password_bytes, SHIELD_DEFAULT_PIM, NULL
    };
    if (shield_abi_version() != SHIELD_ABI_VERSION) return SHIELD_INTERNAL;
    int32_t rc = shield_encrypt_utf8(source, archive, &credentials);
    if (rc == SHIELD_OK) rc = shield_verify_utf8(archive, &credentials);
    if (rc == SHIELD_OK) rc = shield_decrypt_utf8(archive, output_dir, &credentials);
    if (rc == SHIELD_OK) {
        printf("%s\n", shield_last_output());
    } else {
        fprintf(stderr, "%d - %s\n", (int)rc, shield_last_message());
    }
    return rc;
}

int main(void) {
    if (shield_abi_version() != SHIELD_ABI_VERSION) return 1;
    printf("Shield %s (ABI %u)\n", shield_version(), (unsigned)shield_abi_version());
#ifdef SHIELD_EXAMPLE_TEST
    /* For the disposable sample.txt used by the SDK test only. Public test
       credential. Never use a password embedded in source for real data. */
    static const uint8_t fixture[] = "Violet9!Harbor37=Maple#Kite";
    return (int)shield_example("sample.txt", "sample.shd", "restored",
                               fixture, sizeof fixture - 1);
#else
    return 0;
#endif
}
