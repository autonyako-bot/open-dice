// Copyright 2020 Google LLC
//
// Licensed under the Apache License, Version 2.0 (the "License"); you may not
// use this file except in compliance with the License. You may obtain a copy of
// the License at
//
//     https://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
// WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
// License for the specific language governing permissions and limitations under
// the License.

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "dice/dice.h"
#include "dice/ops.h"
#include "dice/test_framework.h"

extern "C" DiceResult DiceOpenSslMldsa65SetupKeyPairForTesting(
    const uint8_t seed[DICE_PRIVATE_KEY_SEED_SIZE], EVP_PKEY** key);
extern "C" DiceResult DiceOpenSslMldsa65GetRawPublicKeyForTesting(
    EVP_PKEY* key, uint8_t public_key[DICE_PUBLIC_KEY_BUFFER_SIZE],
    size_t* public_key_size);
extern "C" DiceResult DiceOpenSslMldsa65GetIdFromKeyForTesting(
    void* context, EVP_PKEY* key, uint8_t id[DICE_ID_SIZE]);

namespace {

static_assert(DICE_PUBLIC_KEY_BUFFER_SIZE == 1952,
              "ML-DSA-65 public keys are 1952 bytes");

DiceResult RunDiceMainFlow(const DiceInputValues& input_values,
                           size_t certificate_buffer_size, uint8_t* certificate,
                           size_t* certificate_size,
                           uint8_t next_cdi_attest[DICE_CDI_SIZE],
                           uint8_t next_cdi_seal[DICE_CDI_SIZE]) {
  uint8_t current_cdi_attest[DICE_CDI_SIZE] = {};
  uint8_t current_cdi_seal[DICE_CDI_SIZE] = {};
  return DiceMainFlow(/*context=*/nullptr, current_cdi_attest, current_cdi_seal,
                      &input_values, certificate_buffer_size, certificate,
                      certificate_size, next_cdi_attest, next_cdi_seal);
}

void ExpectSkeletonPlatformError(const DiceInputValues& input_values,
                                 size_t certificate_buffer_size) {
  uint8_t certificate[4096] = {};
  size_t certificate_size = 0;
  uint8_t next_cdi_attest[DICE_CDI_SIZE] = {};
  uint8_t next_cdi_seal[DICE_CDI_SIZE] = {};

  EXPECT_EQ(kDiceResultPlatformError,
            RunDiceMainFlow(input_values, certificate_buffer_size, certificate,
                            &certificate_size, next_cdi_attest, next_cdi_seal));
}

DiceInputValues DefaultInputValues() {
  DiceInputValues input_values = {};
  input_values.config_type = kDiceConfigTypeInline;
  input_values.mode = kDiceModeNormal;
  return input_values;
}

void ExpectBytesEqual(const uint8_t* expected, const uint8_t* actual,
                      size_t size) {
  EXPECT_EQ(0, memcmp(expected, actual, size));
}

void ExpectKeyFromSeed(const uint8_t seed[DICE_PRIVATE_KEY_SEED_SIZE],
                       EVP_PKEY** key,
                       uint8_t public_key[DICE_PUBLIC_KEY_BUFFER_SIZE]) {
  ASSERT_EQ(kDiceResultOk, DiceOpenSslMldsa65SetupKeyPairForTesting(seed, key));
  ASSERT_NE(nullptr, *key);
  EXPECT_EQ(1, EVP_PKEY_is_a(*key, "ML-DSA-65"));

  size_t public_key_size = 0;
  EXPECT_EQ(1, EVP_PKEY_get_octet_string_param(
                   *key, OSSL_PKEY_PARAM_PUB_KEY, public_key,
                   DICE_PUBLIC_KEY_BUFFER_SIZE, &public_key_size));
  EXPECT_EQ(static_cast<size_t>(DICE_PUBLIC_KEY_BUFFER_SIZE), public_key_size);
}

TEST(DiceOpsTest, HashEmptyInput) {
  const uint8_t kExpected[DICE_HASH_SIZE] = {
      0xcf, 0x83, 0xe1, 0x35, 0x7e, 0xef, 0xb8, 0xbd, 0xf1, 0x54, 0x28,
      0x50, 0xd6, 0x6d, 0x80, 0x07, 0xd6, 0x20, 0xe4, 0x05, 0x0b, 0x57,
      0x15, 0xdc, 0x83, 0xf4, 0xa9, 0x21, 0xd3, 0x6c, 0xe9, 0xce, 0x47,
      0xd0, 0xd1, 0x3c, 0x5d, 0x85, 0xf2, 0xb0, 0xff, 0x83, 0x18, 0xd2,
      0x87, 0x7e, 0xec, 0x2f, 0x63, 0xb9, 0x31, 0xbd, 0x47, 0x41, 0x7a,
      0x81, 0xa5, 0x38, 0x32, 0x7a, 0xf9, 0x27, 0xda, 0x3e};
  uint8_t output[DICE_HASH_SIZE] = {};

  EXPECT_EQ(kDiceResultOk, DiceHash(/*context=*/nullptr, /*input=*/nullptr,
                                    /*input_size=*/0, output));
  ExpectBytesEqual(kExpected, output, sizeof(kExpected));
}

TEST(DiceOpsTest, HashAbcInput) {
  const uint8_t kInput[] = {'a', 'b', 'c'};
  const uint8_t kExpected[DICE_HASH_SIZE] = {
      0xdd, 0xaf, 0x35, 0xa1, 0x93, 0x61, 0x7a, 0xba, 0xcc, 0x41, 0x73,
      0x49, 0xae, 0x20, 0x41, 0x31, 0x12, 0xe6, 0xfa, 0x4e, 0x89, 0xa9,
      0x7e, 0xa2, 0x0a, 0x9e, 0xee, 0xe6, 0x4b, 0x55, 0xd3, 0x9a, 0x21,
      0x92, 0x99, 0x2a, 0x27, 0x4f, 0xc1, 0xa8, 0x36, 0xba, 0x3c, 0x23,
      0xa3, 0xfe, 0xeb, 0xbd, 0x45, 0x4d, 0x44, 0x23, 0x64, 0x3c, 0xe8,
      0x0e, 0x2a, 0x9a, 0xc9, 0x4f, 0xa5, 0x4c, 0xa4, 0x9f};
  uint8_t output[DICE_HASH_SIZE] = {};

  EXPECT_EQ(kDiceResultOk,
            DiceHash(/*context=*/nullptr, kInput, sizeof(kInput), output));
  ExpectBytesEqual(kExpected, output, sizeof(kExpected));
}

TEST(DiceOpsTest, HashFixed256ByteInput) {
  uint8_t input[256] = {};
  for (size_t i = 0; i < sizeof(input); ++i) {
    input[i] = static_cast<uint8_t>(i);
  }
  const uint8_t kExpected[DICE_HASH_SIZE] = {
      0x1e, 0x7b, 0x80, 0xbc, 0x8e, 0xdc, 0x55, 0x2c, 0x8f, 0xee, 0xb2,
      0x78, 0x0e, 0x11, 0x14, 0x77, 0xe5, 0xbc, 0x70, 0x46, 0x5f, 0xac,
      0x1a, 0x77, 0xb2, 0x9b, 0x35, 0x98, 0x0c, 0x3f, 0x0c, 0xe4, 0xa0,
      0x36, 0xa6, 0xc9, 0x46, 0x20, 0x36, 0x82, 0x4b, 0xd5, 0x68, 0x01,
      0xe6, 0x2a, 0xf7, 0xe9, 0xfe, 0xba, 0x5c, 0x22, 0xed, 0x8a, 0x5a,
      0xf8, 0x77, 0xbf, 0x7d, 0xe1, 0x17, 0xdc, 0xac, 0x6d};
  uint8_t output[DICE_HASH_SIZE] = {};

  EXPECT_EQ(kDiceResultOk,
            DiceHash(/*context=*/nullptr, input, sizeof(input), output));
  ExpectBytesEqual(kExpected, output, sizeof(kExpected));
}

TEST(DiceOpsTest, KdfRepresentativeInput) {
  uint8_t ikm[32] = {};
  for (size_t i = 0; i < sizeof(ikm); ++i) {
    ikm[i] = static_cast<uint8_t>(i);
  }
  uint8_t salt[16] = {};
  for (size_t i = 0; i < sizeof(salt); ++i) {
    salt[i] = static_cast<uint8_t>(0xa0 + i);
  }
  const uint8_t kInfo[] = "OpenDICE OpenSSL ML-DSA-65 KDF test";
  const uint8_t kExpected[64] = {
      0xe5, 0xf3, 0xde, 0x2f, 0x29, 0xa1, 0xa4, 0x08, 0x6b, 0xf4, 0x68,
      0x96, 0x3e, 0xd4, 0x1b, 0x7e, 0xf4, 0x51, 0x52, 0x39, 0x77, 0x7b,
      0x68, 0xe2, 0x20, 0x75, 0x4a, 0xc3, 0xbb, 0x56, 0xe7, 0x5a, 0xbd,
      0x36, 0x07, 0x7b, 0x25, 0x0d, 0xfe, 0xac, 0x34, 0x13, 0x2a, 0x4c,
      0x85, 0xc4, 0x31, 0xa1, 0xea, 0x1e, 0x3e, 0xa2, 0xc9, 0xe8, 0x56,
      0xf1, 0xfd, 0xfa, 0xc4, 0x48, 0xd0, 0x88, 0xc1, 0x94};
  uint8_t output[sizeof(kExpected)] = {};

  EXPECT_EQ(kDiceResultOk,
            DiceKdf(/*context=*/nullptr, sizeof(output), ikm, sizeof(ikm), salt,
                    sizeof(salt), kInfo, sizeof(kInfo) - 1, output));
  ExpectBytesEqual(kExpected, output, sizeof(kExpected));
}

TEST(DiceOpsTest, KdfEmptyInputs) {
  const uint8_t kExpected[64] = {
      0x9d, 0x73, 0xc9, 0x8e, 0x79, 0x1e, 0x80, 0xeb, 0xe5, 0xb4, 0xcb,
      0x45, 0x69, 0x3a, 0xa3, 0x2f, 0xdd, 0x44, 0xb5, 0xfa, 0x3e, 0xda,
      0xb3, 0xec, 0x82, 0xf9, 0xd0, 0xf4, 0xd6, 0x69, 0x05, 0xe2, 0x21,
      0x5a, 0xd0, 0xd4, 0xac, 0x20, 0xfe, 0x57, 0x0d, 0xa5, 0x9a, 0x5d,
      0x18, 0x9f, 0xdd, 0xe6, 0x0e, 0x55, 0xf2, 0x83, 0x70, 0x3c, 0xd1,
      0x9b, 0xc9, 0x5e, 0xbb, 0x16, 0xfc, 0x1c, 0x86, 0x8e};
  uint8_t output[sizeof(kExpected)] = {};

  EXPECT_EQ(kDiceResultOk,
            DiceKdf(/*context=*/nullptr, sizeof(output), /*ikm=*/nullptr,
                    /*ikm_size=*/0, /*salt=*/nullptr, /*salt_size=*/0,
                    /*info=*/nullptr, /*info_size=*/0, output));
  ExpectBytesEqual(kExpected, output, sizeof(kExpected));
}

TEST(DiceOpsTest, SetupKeyPairDerivesDeterministicMldsa65Key) {
  uint8_t seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  for (size_t i = 0; i < sizeof(seed); ++i) {
    seed[i] = static_cast<uint8_t>(i);
  }

  EVP_PKEY* first_key = nullptr;
  uint8_t first_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  ExpectKeyFromSeed(seed, &first_key, first_public_key);

  EVP_PKEY* second_key = nullptr;
  uint8_t second_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  ExpectKeyFromSeed(seed, &second_key, second_public_key);

  ExpectBytesEqual(first_public_key, second_public_key,
                   sizeof(first_public_key));

  EVP_PKEY_free(first_key);
  EVP_PKEY_free(second_key);
}

TEST(DiceOpsTest, SetupKeyPairChangesPublicKeyForDifferentSeeds) {
  uint8_t first_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  uint8_t second_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  for (size_t i = 0; i < sizeof(first_seed); ++i) {
    first_seed[i] = static_cast<uint8_t>(i);
    second_seed[i] = static_cast<uint8_t>(0xa0 + i);
  }

  EVP_PKEY* first_key = nullptr;
  uint8_t first_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  ExpectKeyFromSeed(first_seed, &first_key, first_public_key);

  EVP_PKEY* second_key = nullptr;
  uint8_t second_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  ExpectKeyFromSeed(second_seed, &second_key, second_public_key);

  EXPECT_NE(
      0, memcmp(first_public_key, second_public_key, sizeof(first_public_key)));

  EVP_PKEY_free(first_key);
  EVP_PKEY_free(second_key);
}

TEST(DiceOpsTest, RawPublicKeyExtractionReportsFullMldsa65Length) {
  uint8_t seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  for (size_t i = 0; i < sizeof(seed); ++i) {
    seed[i] = static_cast<uint8_t>(0x40 + i);
  }
  EVP_PKEY* key = nullptr;
  uint8_t expected_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  ExpectKeyFromSeed(seed, &key, expected_public_key);

  uint8_t public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  size_t public_key_size = 0;
  ASSERT_EQ(kDiceResultOk, DiceOpenSslMldsa65GetRawPublicKeyForTesting(
                               key, public_key, &public_key_size));
  EXPECT_EQ(static_cast<size_t>(1952), public_key_size);
  ExpectBytesEqual(expected_public_key, public_key, public_key_size);

  EVP_PKEY_free(key);
}

TEST(DiceOpsTest, GetIdFromKeyIsDeterministicForSameSeed) {
  uint8_t seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  for (size_t i = 0; i < sizeof(seed); ++i) {
    seed[i] = static_cast<uint8_t>(0x20 + i);
  }

  EVP_PKEY* first_key = nullptr;
  uint8_t first_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  ExpectKeyFromSeed(seed, &first_key, first_public_key);
  EVP_PKEY* second_key = nullptr;
  uint8_t second_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  ExpectKeyFromSeed(seed, &second_key, second_public_key);

  uint8_t first_id[DICE_ID_SIZE] = {};
  uint8_t second_id[DICE_ID_SIZE] = {};
  ASSERT_EQ(kDiceResultOk, DiceOpenSslMldsa65GetIdFromKeyForTesting(
                               /*context=*/nullptr, first_key, first_id));
  ASSERT_EQ(kDiceResultOk, DiceOpenSslMldsa65GetIdFromKeyForTesting(
                               /*context=*/nullptr, second_key, second_id));
  ExpectBytesEqual(first_id, second_id, sizeof(first_id));

  EVP_PKEY_free(first_key);
  EVP_PKEY_free(second_key);
}

TEST(DiceOpsTest, GetIdFromKeyChangesForDifferentSeeds) {
  uint8_t first_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  uint8_t second_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  for (size_t i = 0; i < sizeof(first_seed); ++i) {
    first_seed[i] = static_cast<uint8_t>(i);
    second_seed[i] = static_cast<uint8_t>(0x80 + i);
  }

  EVP_PKEY* first_key = nullptr;
  uint8_t first_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  ExpectKeyFromSeed(first_seed, &first_key, first_public_key);
  EVP_PKEY* second_key = nullptr;
  uint8_t second_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  ExpectKeyFromSeed(second_seed, &second_key, second_public_key);

  uint8_t first_id[DICE_ID_SIZE] = {};
  uint8_t second_id[DICE_ID_SIZE] = {};
  ASSERT_EQ(kDiceResultOk, DiceOpenSslMldsa65GetIdFromKeyForTesting(
                               /*context=*/nullptr, first_key, first_id));
  ASSERT_EQ(kDiceResultOk, DiceOpenSslMldsa65GetIdFromKeyForTesting(
                               /*context=*/nullptr, second_key, second_id));
  EXPECT_NE(0, memcmp(first_id, second_id, sizeof(first_id)));

  EVP_PKEY_free(first_key);
  EVP_PKEY_free(second_key);
}

TEST(DiceOpsTest, GetIdFromKeyDerivesFromFullRawPublicKey) {
  uint8_t seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  for (size_t i = 0; i < sizeof(seed); ++i) {
    seed[i] = static_cast<uint8_t>(0xc0 + i);
  }

  EVP_PKEY* key = nullptr;
  uint8_t unused_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  ExpectKeyFromSeed(seed, &key, unused_public_key);

  uint8_t raw_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  size_t raw_public_key_size = 0;
  ASSERT_EQ(kDiceResultOk, DiceOpenSslMldsa65GetRawPublicKeyForTesting(
                               key, raw_public_key, &raw_public_key_size));
  ASSERT_EQ(static_cast<size_t>(1952), raw_public_key_size);

  uint8_t id_from_key[DICE_ID_SIZE] = {};
  uint8_t id_from_raw_public_key[DICE_ID_SIZE] = {};
  ASSERT_EQ(kDiceResultOk, DiceOpenSslMldsa65GetIdFromKeyForTesting(
                               /*context=*/nullptr, key, id_from_key));
  ASSERT_EQ(kDiceResultOk, DiceDeriveCdiCertificateId(
                               /*context=*/nullptr, raw_public_key,
                               raw_public_key_size, id_from_raw_public_key));
  ExpectBytesEqual(id_from_raw_public_key, id_from_key, sizeof(id_from_key));

  // P-256-era EC stripping would hash only 64 bytes. The ML-DSA-65 path must
  // hash the whole 1952-byte raw public key.
  uint8_t id_from_stripped_prefix[DICE_ID_SIZE] = {};
  ASSERT_EQ(kDiceResultOk,
            DiceDeriveCdiCertificateId(/*context=*/nullptr, raw_public_key, 64,
                                       id_from_stripped_prefix));
  EXPECT_NE(0,
            memcmp(id_from_stripped_prefix, id_from_key, sizeof(id_from_key)));

  EVP_PKEY_free(key);
}

TEST(DiceOpsTest, SkeletonReturnsPlatformError) {
  ExpectSkeletonPlatformError(DefaultInputValues(), 4096);
}

TEST(DiceOpsTest, SkeletonPropagatesPlatformErrorBeforeCertificateChecks) {
  ExpectSkeletonPlatformError(DefaultInputValues(), 1);
}

// The following disabled tests preserve the Phase 1 semantic coverage map while
// the OpenSSL ML-DSA-65 backend remains a Phase 2 skeleton. They intentionally
// avoid fixed DER payloads and byte offsets; when the backend is implemented,
// re-enable them with parser- and property-based assertions over generated
// certificates and signatures.

TEST(DiceOpsFutureTest, DISABLED_KnownAnswerZeroInput) {
  // Intent: all-zero/default inputs should produce a stable certificate shape
  // and CDI outputs for a fixed implementation profile.
  ExpectSkeletonPlatformError(DefaultInputValues(), 4096);
}

TEST(DiceOpsFutureTest, DISABLED_KnownAnswerHashOnlyInput) {
  // Intent: changing only code_hash should affect the derived CDI/certificate.
  DiceInputValues input_values = DefaultInputValues();
  input_values.code_hash[0] = 0x01;
  ExpectSkeletonPlatformError(input_values, 4096);
}

TEST(DiceOpsFutureTest, DISABLED_KnownAnswerDescriptorInput) {
  // Intent: descriptor-mode inputs should be represented without assuming DER
  // offsets or exact payload bytes.
  static const uint8_t kDescriptor[] = {0x01, 0x02, 0x03};
  DiceInputValues input_values = DefaultInputValues();
  input_values.config_type = kDiceConfigTypeDescriptor;
  input_values.config_descriptor = kDescriptor;
  input_values.config_descriptor_size = sizeof(kDescriptor);
  ExpectSkeletonPlatformError(input_values, 4096);
}

TEST(DiceOpsFutureTest, DISABLED_NonZeroMode) {
  // Intent: non-normal DICE modes should be encoded and signed correctly.
  DiceInputValues input_values = DefaultInputValues();
  input_values.mode = kDiceModeDebug;
  ExpectSkeletonPlatformError(input_values, 4096);
}

TEST(DiceOpsFutureTest, DISABLED_ProfileName) {
  // Intent: the selected DICE profile name should be reflected in the parsed
  // certificate/profile extension when applicable.
  ExpectSkeletonPlatformError(DefaultInputValues(), 4096);
}

TEST(DiceOpsFutureTest, DISABLED_LargeInputs) {
  // Intent: large opaque descriptors should be handled via length-aware
  // parsing, not fixed offsets.
  static const uint8_t kLargeDescriptor[1024] = {};
  DiceInputValues input_values = DefaultInputValues();
  input_values.code_descriptor = kLargeDescriptor;
  input_values.code_descriptor_size = sizeof(kLargeDescriptor);
  ExpectSkeletonPlatformError(input_values, 4096);
}

TEST(DiceOpsFutureTest, DISABLED_InvalidConfigType) {
  // Intent: invalid config_type values should fail cleanly.
  DiceInputValues input_values = DefaultInputValues();
  input_values.config_type = static_cast<DiceConfigType>(0xff);
  ExpectSkeletonPlatformError(input_values, 4096);
}

TEST(DiceOpsFutureTest, DISABLED_PartialCertChain) {
  // Intent: generated leaf certificates should be verifiable with an explicitly
  // supplied authority key/certificate when the chain is incomplete.
  ExpectSkeletonPlatformError(DefaultInputValues(), 4096);
}

TEST(DiceOpsFutureTest, DISABLED_FullCertChain) {
  // Intent: a complete generated DICE certificate chain should verify end to
  // end using parsed X.509 relationships.
  ExpectSkeletonPlatformError(DefaultInputValues(), 4096);
}

TEST(DiceOpsFutureTest, DISABLED_CertificateParsesAsX509) {
  // Intent: generated certificates should parse as X.509 using OpenSSL APIs.
  ExpectSkeletonPlatformError(DefaultInputValues(), 4096);
}

TEST(DiceOpsFutureTest, DISABLED_CertificateUsesMldsa65PublicKey) {
  // Intent: the parsed SubjectPublicKeyInfo should identify an ML-DSA-65 public
  // key without depending on encoded byte offsets.
  ExpectSkeletonPlatformError(DefaultInputValues(), 4096);
}

TEST(DiceOpsFutureTest, DISABLED_CertificateUsesMldsa65Signature) {
  // Intent: the parsed certificate signature algorithm and signature should be
  // ML-DSA-65 and verify against the issuer public key.
  ExpectSkeletonPlatformError(DefaultInputValues(), 4096);
}

TEST(DiceOpsFutureTest, DISABLED_BufferTooSmall) {
  // Intent: implemented certificate generation should report the required size
  // when the caller's output buffer is too small.
  ExpectSkeletonPlatformError(DefaultInputValues(), 1);
}

}  // namespace
