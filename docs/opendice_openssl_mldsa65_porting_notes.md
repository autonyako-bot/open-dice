# OpenSSL ML-DSA-65 ops porting notes

Phase 0 notes only. Do not treat this file as implementation approval.

## Scope and constraints

- Add an OpenSSL 3.5 ML-DSA-65 backend in a later phase; this phase does not modify production source, tests, public headers, or build files.
- Preserve the public DICE ops ABI. Do not add a public header and do not modify `include/dice/ops.h`.
- Behavior baseline is `src/mbedtls_ops.c` for X.509 certificate shape, DICE extension contents, validity, names, key identifiers, error handling, buffer behavior, and deterministic expectations except where the key/signature algorithm necessarily differs.
- Use ML-DSA-65 for subject/authority keys and certificate signatures; keep SHA-512 and HKDF-SHA512 for CDI, IDs, and extension hashing.

## mbedTLS backend profile summary

Reference: `src/mbedtls_ops.c` and `src/mbedtls_ops_test.cc`.

- Implements `DiceHash`, `DiceKdf`, and `DiceGenerateCertificate` in one backend file.
- Crypto algorithms: SHA-512, HKDF-SHA512, deterministic ECDSA-P256 certificate signing using SHA-256.
- P-256 keypair derivation seeds an HMAC-DRBG directly with `DICE_PRIVATE_KEY_SEED_SIZE` bytes, then generates an EC key.
- Certificate ID derivation hashes the uncompressed EC point without the leading format byte.
- Certificate fields:
  - X.509 v3.
  - Serial number is the 20-byte subject ID.
  - Issuer/subject names are `serialNumber=<40 hex chars>`.
  - Validity is `20180322235959` to `99991231235959`.
  - Authority key identifier wraps the raw authority ID in the RFC 5280 keyIdentifier form.
  - Subject key identifier is an octet string containing the raw subject ID.
  - Key usage is keyCertSign; basic constraints mark the cert as a CA.
  - Critical DICE extension OID is `1.3.6.1.4.1.11129.2.1.24`.
- DICE extension order and tags are the baseline for OpenSSL output: explicit tags 0-7 for code hash, code descriptor, config hash, config descriptor, authority hash, authority descriptor, mode, and profile name.
- Tests compare CDI outputs exactly and compare the X.509 payload bytes after skipping signature-dependent portions. They also rely on fixed offsets for mode/profile fields in this backend.

## BoringSSL ML-DSA-65 reference points

References: `src/boringssl_mldsa65_ops.c`, `src/boringssl_mldsa65_ops_test.cc`, `src/boringssl_cert_op.c`, `src/boringssl_hash_kdf_ops.c`, and `src/boringssl_mldsa_utils.c`.

- ML-DSA-65 backend sizes are compile-time-checked:
  - private key seed: 32 bytes.
  - raw public key: 1952 bytes.
  - stored private key: 32-byte seed.
  - signature: 3309 bytes.
- `DiceGetKeyParam` reports COSE AKP / ML-DSA-65 and the ML-DSA buffer sizes.
- `DiceKeypairFromSeed` stores the seed as the private key, derives the BoringSSL ML-DSA-65 private key from that seed, derives the public key, and marshals the raw public key bytes.
- `DiceSign` and `DiceVerify` use the pure ML-DSA API with empty context (`NULL, 0`).
- `src/boringssl_hash_kdf_ops.c` maps DICE hash/KDF to `SHA512` and `HKDF(..., EVP_sha512(), ...)`.
- `src/boringssl_cert_op.c` is the closest X.509/OpenSSL-style reference:
  - ASN.1 templates encode the DICE extension in forward field order.
  - Certificate fields/extensions are built with `X509`, `X509_NAME`, `ASN1_*`, `X509V3_EXT_i2d`, and `X509_EXTENSION_create_by_OBJ`.
  - For BoringSSL ML-DSA-65, private keys for X.509 are created from seed with `EVP_PKEY_from_private_seed(EVP_pkey_ml_dsa_65(), private_key, 32)`.
  - Public-key IDs are derived from the raw ML-DSA public key buffer, not from DER/SPKI.
  - `X509_sign(x509, authority_key, NULL)` is used for algorithms whose signing API does not take an external digest.
- BoringSSL ML-DSA-65 tests expect the larger X.509 certificate profile and verify partial/full chains using test utilities.

## Expected OpenSSL 3.5 API mapping

OpenSSL in the current environment reports version 3.5.5 and lists `ML-DSA-65` / `MLDSA65` as public-key and signature algorithms. Development headers were not installed in this runtime, so exact constants/macros must be confirmed against the target build headers during implementation.

- SHA-512:
  - Preferred one-shot mapping: `EVP_Q_digest(NULL, NULL, "SHA512", NULL, input, input_size, output, NULL)` or an `EVP_MD_fetch`/`EVP_Digest*` sequence.
  - Simpler legacy-compatible mapping may use `SHA512(input, input_size, output)` if OpenSSL headers expose it and project policy allows low-level digest calls.
- HKDF-SHA512:
  - Prefer `EVP_KDF_fetch(NULL, "HKDF", NULL)`, `EVP_KDF_CTX_new`, and `EVP_KDF_derive` with params for digest `"SHA512"`, key/IKM, salt, and info.
  - If available and accepted by project policy, an `EVP_PKEY_HKDF` derive sequence is an alternative.
- ML-DSA-65 seed keygen:
  - Fetch/create an `EVP_PKEY` for `"ML-DSA-65"`/`"MLDSA65"`.
  - Determine whether OpenSSL 3.5 supports importing a 32-byte seed directly through `EVP_PKEY_fromdata` params, `EVP_PKEY_new_raw_private_key_ex`, or another provider-specific seed/private-key param.
  - The OpenDICE private-key buffer should remain the 32-byte seed if possible, matching BoringSSL behavior and public config sizes.
- Raw public key extraction:
  - Prefer `EVP_PKEY_get_raw_public_key(pkey, public_key, &public_key_len)` if supported for ML-DSA-65 and verify `public_key_len == 1952`.
  - If raw extraction is not supported, use provider gettable params to retrieve the public key bytes and confirm they match the BoringSSL/public FIPS 204 encoding used for certificate ID derivation.
  - Do not derive IDs from SPKI DER unless explicitly approved; BoringSSL ML-DSA-65 derives IDs from raw public-key bytes.
- ML-DSA-65 signing and verification:
  - Use an `EVP_PKEY_CTX` / `EVP_DigestSign*` or `EVP_PKEY_sign*` path appropriate for pure ML-DSA in OpenSSL 3.5.
  - Confirm how OpenSSL exposes ML-DSA context string/prehash parameters. The BoringSSL baseline uses pure ML-DSA with empty context, no prehash.
  - Verify deterministic behavior from the same seed/message before baking known-answer tests.
- X.509 signing:
  - Build an `EVP_PKEY` for the authority seed and set the subject public key on `X509`.
  - Expect `X509_sign(x509, authority_key, NULL)` or `X509_sign_ctx` with a configured context to be needed for pure ML-DSA; do not pass SHA-512 unless OpenSSL documentation/tests prove that is the intended prehash variant.
- X.509 parsing/verify:
  - OpenSSL-side verification should use normal `X509_get_pubkey`, `X509_verify`, and `X509_STORE`/`X509_STORE_CTX` flows once ML-DSA OIDs are recognized by 3.5.
  - Chain test utilities may need OpenSSL 3.5-aware verification if they currently assume BoringSSL EVP names or BoringSSL-only ML-DSA helpers.

## Expected differences vs mbedTLS and BoringSSL

- vs mbedTLS:
  - Key algorithm changes from ECDSA-P256 to ML-DSA-65; public keys, signatures, SPKI/signature AlgorithmIdentifiers, certificate size, and fixed offsets will differ.
  - Certificate IDs must be derived from 1952 raw ML-DSA public-key bytes instead of a 64-byte P-256 affine point.
  - X.509 signing likely uses a pure-signature API with no external digest, unlike mbedTLS P-256/SHA-256.
- vs BoringSSL:
  - OpenSSL 3.5 has provider-based EVP APIs rather than BoringSSL's `openssl/mldsa.h` structs and helpers.
  - Names and import/export params for seed/private/public ML-DSA keys may not match BoringSSL's `EVP_PKEY_from_private_seed` and marshal helpers.
  - ASN.1 and X.509 DER may differ in default string/time/integer/extension encodings unless fields are set deliberately to match the baseline.
  - OpenSSL may require explicit signing parameters for pure vs prehash ML-DSA and context string handling.

## Unresolved risks / blockers for implementation

- OpenSSL development headers are not installed in this runtime, so exact C symbols, parameter names, and compile-time availability must be verified in the real build environment.
- Deterministic final DER is not guaranteed yet. Need prototype tests to confirm X.509 field ordering, extension encoding, AlgorithmIdentifier encoding, signature BIT STRING contents, and serial-number handling match expected stable bytes.
- The OpenSSL 3.5 ML-DSA seed import path is unresolved. If OpenSSL only imports expanded private keys and cannot reconstruct from a 32-byte seed, the backend may need a different internal representation or an approved helper.
- OpenSSL ML-DSA signing parameters are unresolved. Must confirm pure ML-DSA-65 with empty context and no prehash for both `DiceSign` and X.509 `X509_sign`/`X509_sign_ctx`.
- Raw public-key extraction must be validated to produce exactly the 1952-byte encoding used by BoringSSL/FIPS 204 before deriving certificate IDs.
- Chain verification support depends on OpenSSL 3.5 ML-DSA OID/signature support in the test utilities and linked libcrypto.
