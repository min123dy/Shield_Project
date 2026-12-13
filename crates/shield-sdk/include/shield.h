#ifndef SHIELD_SDK_H
#define SHIELD_SDK_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif

#define SHIELD_ABI_VERSION 1u
#define SHIELD_DEFAULT_PIM 12u
#define SHIELD_MAX_PASSWORD_BYTES 256u
enum shield_status {
    SHIELD_OK = 0, SHIELD_INVALID_ARGUMENT = 1, SHIELD_PASSWORD_POLICY = 2,
    SHIELD_BUSY = 3, SHIELD_AUTH_FAILED = 4, SHIELD_FAILED = 5,
    SHIELD_INTERNAL = 6
};

/* All inputs are borrowed for the call. Zero the password buffer afterwards.
   Use UTF-8 without embedded NUL. Paths, including key_file, are NUL terminated.
   password_len is in bytes, excluding any terminator. PIM ranges from 0 to 64.
   Use NULL for key_file when no key file is required. */
typedef struct shield_credentials {
    const uint8_t *password;
    size_t password_len;
    uint32_t pim;
    const char *key_file;
} shield_credentials;

uint32_t shield_abi_version(void);
const char *shield_version(void);
/* Blocking operations. One job per library instance. No overwrites or source
   deletion. Encrypt a file or directory to a new file, decrypt into an
   existing directory, or authenticate a container without extracting it. */
int32_t shield_encrypt_utf8(const char *source, const char *new_file, const shield_credentials *cred);
/* Optional ABI 1 extension since 3.3.0. Writes v3 instead of v2.
   Both formats use the same decrypt and verify functions. */
int32_t shield_encrypt_serpent_utf8(const char *source, const char *new_file, const shield_credentials *cred);
/* Since 3.4.0. Pass a .shd base path, positive whole KiB in bytes and 0 or 1.
   shield_last_output returns the first part. Decrypt/verify accept any part. */
int32_t shield_encrypt_parts_utf8(const char *source, const char *base, const shield_credentials *cred,
                                  uint64_t part_bytes, uint32_t serpent);
int32_t shield_decrypt_utf8(const char *container, const char *directory, const shield_credentials *cred);
int32_t shield_verify_utf8(const char *container, const shield_credentials *cred);
/* Read-only UTF-8 strings. Copy on the calling thread before the next operation
   or thread exit. Never free. Output is empty on failure and for verify. */
const char *shield_last_message(void);
const char *shield_last_output(void);

#ifdef __cplusplus
}
#endif
#endif
