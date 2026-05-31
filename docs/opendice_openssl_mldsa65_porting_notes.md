# OpenSSL ML-DSA-65 ops backend

This document describes the OpenDICE OpenSSL ML-DSA-65 backend implemented in
`src/openssl_mldsa65_ops.c` and covered by
`src/openssl_mldsa65_ops_test.cc`.

## Requirements and GN configuration

- Requires OpenSSL 3.5 or newer with the default/provider ML-DSA implementation
  enabled. The Phase 9 evaluation environment used OpenSSL 3.5.5.
- The backend is intentionally kept out of the default build aggregation because
  it links against the host/system OpenSSL instead of the vendored BoringSSL
  used by the rest of this repository.
- Configure non-standard OpenSSL installations with these GN args:
  - `opendice_system_openssl_include_dirs`: include directories for OpenSSL
    headers. Defaults to `/usr/include` and `/usr/include/x86_64-linux-gnu`.
  - `opendice_system_openssl_lib_dir`: directory containing `libcrypto`.
    Defaults to `/usr/lib/x86_64-linux-gnu`.

Example:

```sh
gn gen out/openssl_mldsa65 --args='opendice_system_openssl_include_dirs=["/opt/openssl-3.5/include"] opendice_system_openssl_lib_dir="/opt/openssl-3.5/lib64"'
ninja -C out/openssl_mldsa65 openssl_mldsa65_ops_test_host_debug
./out/openssl_mldsa65/host_debug/obj/test/openssl_mldsa65_ops_test
```

The normal repository build remains:

```sh
gn gen out
ninja -C out
```

## Implemented algorithms and data formats

The backend preserves the public DICE ops ABI; it does not add public headers and
it does not modify `include/dice/ops.h`.

Implemented operations used by the generic DICE flow:

- `DiceHash`: SHA-512 via OpenSSL.
- `DiceKdf`: HKDF-SHA512 via OpenSSL `EVP_KDF`.
- `DiceKeypairFromSeed`: ML-DSA-65 key derivation from the 32-byte DICE
  private-key seed using the OpenSSL `ML-DSA-65` provider keygen path and
  `OSSL_PKEY_PARAM_ML_DSA_SEED`. The raw public key is exported and the private
  key buffer stores the original 32-byte seed for later signing.
- `DiceSign`: pure ML-DSA-65 signing of the supplied message/challenge bytes by
  reconstructing the OpenSSL key from the stored seed and calling
  one-shot `EVP_DigestSign` with a `NULL` digest.
- `DiceVerify`: pure ML-DSA-65 verification by importing the 1952-byte raw
  public key with `EVP_PKEY_fromdata` and `OSSL_PKEY_PARAM_PUB_KEY`, then
  calling one-shot `EVP_DigestVerify` with a `NULL` digest.
- Raw public-key extraction with `OSSL_PKEY_PARAM_PUB_KEY`. The expected raw
  public-key length is 1952 bytes.
- Certificate ID derivation from the full 1952-byte raw ML-DSA-65 public key,
  not from SPKI DER and not from P-256-era stripped/shortened encodings.
- X.509 DICE certificate generation with ML-DSA-65 subject keys and ML-DSA-65
  certificate signatures using `X509_sign(x509, authority_key, NULL)`.

Certificate profile highlights:

- X.509 v3 certificate.
- Serial number is the 20-byte subject certificate ID.
- Issuer and subject names use `serialNumber=<40 hex chars>`.
- Validity is fixed at `20180322235959Z` to `99991231235959Z`.
- Authority key identifier and subject key identifier contain the DICE key IDs.
- Critical key usage (`keyCertSign`) and critical basic constraints (`CA:TRUE`).
- Critical OpenDICE extension OID `1.3.6.1.4.1.11129.2.1.24`.
- DICE extension ASN.1 fields preserve the profile order for code hash,
  optional code descriptor, config hash/config descriptor, authority hash,
  optional authority descriptor, mode, and profile name.

## Determinism policy and Phase 9 findings

The required deterministic boundary is the DICE state, not necessarily every
byte of the final X.509 DER certificate.

- Deterministic and tested as a requirement:
  - CDI outputs from `DiceMainFlow` for identical inputs.
  - SHA-512 and HKDF-SHA512 known-answer outputs.
  - ML-DSA-65 public keys derived from the same 32-byte seed.
  - Raw-public-key-based DICE certificate IDs.
  - X.509 semantic fields generated from deterministic inputs: names, serial,
    validity, public key, extensions, and signature algorithm.
- Verification semantics are the stable certificate requirement:
  - Certificates must parse as X.509.
  - The ML-DSA-65 signature algorithm OID must be present.
  - Certificates and generated chains must verify with OpenSSL's normal
    `X509_verify` / `X509_STORE` APIs.
- Final DER and signature bytes are intentionally **not** required to be stable
  by tests or documentation. OpenSSL owns the ML-DSA signing implementation and
  may choose deterministic or randomized signing behavior. Phase 9 tests compare
  repeated certificates by parse/verify/semantic equivalence instead of
  asserting byte-for-byte DER parity.
- In the Phase 9 OpenSSL 3.5.5 environment, repeated certificates generated from
  the same inputs had the same encoded size but different DER bytes, while
  remaining semantically equivalent and verifying successfully. This is treated
  as valid OpenSSL ML-DSA signing behavior for the backend.

This policy avoids forcing deterministic DER output unless OpenSSL exposes a
safe, documented mechanism and the port requirements explicitly add byte parity
as a requirement.

## Tests

The OpenSSL backend tests are explicit host-toolchain tests:

```sh
gn gen out/openssl_mldsa65
ninja -C out/openssl_mldsa65 openssl_mldsa65_ops_test_host_debug
./out/openssl_mldsa65/host_debug/obj/test/openssl_mldsa65_ops_test
```

Test coverage includes:

- SHA-512 and HKDF-SHA512 known-answer tests.
- Seed-derived ML-DSA-65 key determinism and raw public-key length checks.
- Ops-level `DiceKeypairFromSeed`, `DiceSign`, and `DiceVerify` success checks,
  plus negative checks for modified challenges, modified signatures, and wrong
  public keys.
- Certificate ID derivation from the full raw public key.
- X.509 field, extension, DICE extension, ML-DSA-65 public key, and ML-DSA-65
  signature algorithm checks.
- `DiceMainFlow` known CDI outputs and repeated-run CDI determinism.
- Repeated certificate semantic equivalence without byte-parity requirements.
- Partial and full DICE certificate chain verification through OpenSSL.
- Functional certificate-chain plus challenge-response verification: generate a
  root and layered DICE certificate chain, verify the full chain with OpenSSL,
  derive the leaf keypair through the public ops API, sign a challenge with
  `DiceSign`, extract the leaf public key from the final certificate, and verify
  the challenge response with `DiceVerify`.
- Buffer-too-small and invalid-input behavior for certificate/extension paths.

There are no disabled future/skeleton tests for this backend. The GN target name
keeps the `_host_debug` suffix to make the host OpenSSL dependency explicit.

## Limitations and portability notes

- The backend depends on OpenSSL 3.5 provider parameter names and behavior,
  particularly `OSSL_PKEY_PARAM_ML_DSA_SEED` and `OSSL_PKEY_PARAM_PUB_KEY`.
  Other OpenSSL versions or provider configurations may not expose the same ML-DSA
  functionality.
- The code uses system OpenSSL headers and libcrypto while the repository also
  contains vendored BoringSSL. Keep the OpenSSL test/build target explicit to
  avoid accidental default-build coupling.
- Pure ML-DSA X.509 signing is invoked with a `NULL` digest, and ops-level
  challenge signing/verifying uses one-shot `EVP_DigestSign` /
  `EVP_DigestVerify` with a `NULL` digest on the supplied bytes. Do not change
  these to prehash variants unless OpenSSL documentation and tests show that the
  DICE profile should use that variant.
- Certificate-size and DER-byte outputs may vary across OpenSSL releases even
  when the certificate semantics and verification behavior remain valid.
- The current OpenSSL backend implements the X.509 certificate path used by
  `DiceMainFlow` and the public ops-level keypair/sign/verify APIs. It does not
  alter the public ops API and does not provide a separate public ML-DSA utility
  header.
