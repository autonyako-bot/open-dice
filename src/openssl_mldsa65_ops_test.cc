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

#include <openssl/asn1.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/objects.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509_vfy.h>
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
extern "C" DiceResult DiceOpenSslMldsa65GetDiceExtensionDataForTesting(
    const DiceInputValues* input_values, size_t buffer_size, uint8_t* buffer,
    size_t* actual_size);
extern "C" DiceResult DiceOpenSslMldsa65AddStandardFieldsForTesting(
    X509* x509, const uint8_t subject_id[DICE_ID_SIZE],
    const uint8_t authority_id[DICE_ID_SIZE]);
extern "C" DiceResult DiceOpenSslMldsa65AddStandardExtensionsForTesting(
    X509* x509, const uint8_t subject_id[DICE_ID_SIZE],
    const uint8_t authority_id[DICE_ID_SIZE]);
extern "C" DiceResult DiceOpenSslMldsa65AddDiceExtensionForTesting(
    const DiceInputValues* input_values, X509* x509);

namespace {

static_assert(DICE_PUBLIC_KEY_BUFFER_SIZE == 1952,
              "ML-DSA-65 public keys are 1952 bytes");

constexpr uint8_t kExpectedOpenSslCdiAttestZeroInput[DICE_CDI_SIZE] = {
    0xe0, 0x74, 0x79, 0xa6, 0xd2, 0xc0, 0x61, 0x36,
    0x15, 0x71, 0x7f, 0x72, 0x69, 0xb2, 0xfa, 0xd6,
    0x0e, 0xc8, 0x16, 0x6f, 0xdb, 0x03, 0x48, 0xec,
    0x2e, 0x2f, 0x91, 0xc6, 0x9e, 0x00, 0xe4, 0xb7};

constexpr uint8_t kExpectedOpenSslCdiSealZeroInput[DICE_CDI_SIZE] = {
    0x22, 0x55, 0x5a, 0xde, 0x74, 0x64, 0xfe, 0xcd,
    0x62, 0x1a, 0x9b, 0xa0, 0x0a, 0x92, 0x08, 0xc8,
    0xae, 0xac, 0x2a, 0xa5, 0x81, 0x42, 0x76, 0x44,
    0x1a, 0x61, 0x1b, 0x5b, 0xd1, 0x21, 0x92, 0xee};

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

void GetSeeds(uint8_t subject_seed[DICE_PRIVATE_KEY_SEED_SIZE],
              uint8_t authority_seed[DICE_PRIVATE_KEY_SEED_SIZE]) {
  for (size_t i = 0; i < DICE_PRIVATE_KEY_SEED_SIZE; ++i) {
    subject_seed[i] = static_cast<uint8_t>(i);
    authority_seed[i] = static_cast<uint8_t>(0x80 + i);
  }
}

void GenerateTestCertificate(uint8_t* certificate, size_t certificate_size,
                             size_t* actual_size) {
  uint8_t subject_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  uint8_t authority_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  GetSeeds(subject_seed, authority_seed);
  DiceInputValues input_values = DefaultInputValues();
  ASSERT_EQ(kDiceResultOk,
            DiceGenerateCertificate(/*context=*/nullptr, subject_seed,
                                    authority_seed, &input_values,
                                    certificate_size, certificate,
                                    actual_size));
}

struct TestState {
  uint8_t cdi_attest[DICE_CDI_SIZE];
  uint8_t cdi_seal[DICE_CDI_SIZE];
  uint8_t certificate[8192];
  size_t certificate_size;
};

void FillChainInput(size_t layer, DiceInputValues* input_values) {
  *input_values = DefaultInputValues();
  for (size_t i = 0; i < DICE_HASH_SIZE; ++i) {
    input_values->code_hash[i] = static_cast<uint8_t>(0x10 + layer + i);
    input_values->authority_hash[i] = static_cast<uint8_t>(0x80 + layer + i);
    input_values->config_value[i] = static_cast<uint8_t>(0x40 + layer + i);
  }
}

void GenerateCertificateChain(TestState* states, size_t num_layers) {
  DiceInputValues input_values = {};
  for (size_t i = 0; i < num_layers; ++i) {
    FillChainInput(i, &input_values);
    ASSERT_EQ(kDiceResultOk,
              DiceMainFlow(/*context=*/nullptr, states[i].cdi_attest,
                           states[i].cdi_seal, &input_values,
                           sizeof(states[i + 1].certificate),
                           states[i + 1].certificate,
                           &states[i + 1].certificate_size,
                           states[i + 1].cdi_attest, states[i + 1].cdi_seal));
    ASSERT_GT(states[i + 1].certificate_size, static_cast<size_t>(0));
  }
}

void GenerateSelfSignedRootFromCdi(
    const uint8_t cdi_attest[DICE_CDI_SIZE], uint8_t* certificate,
    size_t certificate_buffer_size, size_t* certificate_size) {
  uint8_t root_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  ASSERT_EQ(kDiceResultOk, DiceDeriveCdiPrivateKeySeed(/*context=*/nullptr,
                                                       cdi_attest, root_seed));
  DiceInputValues input_values = DefaultInputValues();
  ASSERT_EQ(kDiceResultOk,
            DiceGenerateCertificate(/*context=*/nullptr, root_seed, root_seed,
                                    &input_values, certificate_buffer_size,
                                    certificate, certificate_size));
}

X509* ParseCertificate(const uint8_t* certificate, size_t certificate_size) {
  const uint8_t* in = certificate;
  return d2i_X509(nullptr, &in, certificate_size);
}

bool VerifyCertificateChainWithOpenSsl(X509* trust_anchor, X509* leaf,
                                       STACK_OF(X509)* untrusted_certs,
                                       bool is_partial_chain) {
  X509_STORE* store = X509_STORE_new();
  X509_STORE_CTX* store_ctx = X509_STORE_CTX_new();
  X509_VERIFY_PARAM* param = X509_VERIFY_PARAM_new();
  if (store == nullptr || store_ctx == nullptr || param == nullptr) {
    X509_VERIFY_PARAM_free(param);
    X509_STORE_CTX_free(store_ctx);
    X509_STORE_free(store);
    return false;
  }

  bool ok = false;
  if (X509_STORE_add_cert(store, trust_anchor) != 1) {
    goto out;
  }
  if (X509_STORE_CTX_init(store_ctx, store, leaf, untrusted_certs) != 1) {
    goto out;
  }
  X509_VERIFY_PARAM_set_time(param, 1577923199 /* 2020-01-01T23:59:59Z */);
  X509_VERIFY_PARAM_set_depth(param, 10);
  X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_IGNORE_CRITICAL);
  if (is_partial_chain) {
    X509_VERIFY_PARAM_set_flags(param, X509_V_FLAG_PARTIAL_CHAIN);
  }
  X509_STORE_CTX_set0_param(store_ctx, param);
  param = nullptr;
  ok = X509_verify_cert(store_ctx) == 1;

out:
  X509_VERIFY_PARAM_free(param);
  X509_STORE_CTX_free(store_ctx);
  X509_STORE_free(store);
  return ok;
}

void ExpectOpenSslVerifiesDiceChain(const TestState* states, size_t first_state,
                                    size_t num_states, bool is_partial_chain) {
  ASSERT_GE(num_states, static_cast<size_t>(2));
  X509* trust_anchor = ParseCertificate(states[first_state].certificate,
                                        states[first_state].certificate_size);
  ASSERT_NE(nullptr, trust_anchor);
  X509* leaf = ParseCertificate(
      states[first_state + num_states - 1].certificate,
      states[first_state + num_states - 1].certificate_size);
  ASSERT_NE(nullptr, leaf);
  STACK_OF(X509)* untrusted_certs = sk_X509_new_null();
  ASSERT_NE(nullptr, untrusted_certs);

  for (size_t i = first_state + 1; i < first_state + num_states - 1; ++i) {
    X509* cert = ParseCertificate(states[i].certificate, states[i].certificate_size);
    ASSERT_NE(nullptr, cert);
    ASSERT_GT(sk_X509_push(untrusted_certs, cert), 0);
  }

  EXPECT_TRUE(VerifyCertificateChainWithOpenSsl(
      trust_anchor, leaf, untrusted_certs, is_partial_chain));

  sk_X509_pop_free(untrusted_certs, X509_free);
  X509_free(leaf);
  X509_free(trust_anchor);
}

void ExpectSameRawPublicKey(EVP_PKEY* first_key, EVP_PKEY* second_key) {
  uint8_t first_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  uint8_t second_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  size_t first_public_key_size = 0;
  size_t second_public_key_size = 0;
  ASSERT_EQ(1, EVP_PKEY_get_octet_string_param(
                   first_key, OSSL_PKEY_PARAM_PUB_KEY, first_public_key,
                   sizeof(first_public_key), &first_public_key_size));
  ASSERT_EQ(1, EVP_PKEY_get_octet_string_param(
                   second_key, OSSL_PKEY_PARAM_PUB_KEY, second_public_key,
                   sizeof(second_public_key), &second_public_key_size));
  ASSERT_EQ(first_public_key_size, second_public_key_size);
  ExpectBytesEqual(first_public_key, second_public_key, first_public_key_size);
}

void ExpectCertificatesSemanticallyEquivalent(X509* first, X509* second) {
  ASSERT_NE(nullptr, first);
  ASSERT_NE(nullptr, second);

  EXPECT_EQ(X509_get_version(first), X509_get_version(second));
  EXPECT_EQ(0, ASN1_INTEGER_cmp(X509_get0_serialNumber(first),
                                X509_get0_serialNumber(second)));
  EXPECT_EQ(0, X509_NAME_cmp(X509_get_issuer_name(first),
                             X509_get_issuer_name(second)));
  EXPECT_EQ(0, X509_NAME_cmp(X509_get_subject_name(first),
                             X509_get_subject_name(second)));
  EXPECT_EQ(0, ASN1_STRING_cmp(X509_get0_notBefore(first),
                               X509_get0_notBefore(second)));
  EXPECT_EQ(0, ASN1_STRING_cmp(X509_get0_notAfter(first),
                               X509_get0_notAfter(second)));

  EVP_PKEY* first_key = X509_get_pubkey(first);
  EVP_PKEY* second_key = X509_get_pubkey(second);
  ASSERT_NE(nullptr, first_key);
  ASSERT_NE(nullptr, second_key);
  EXPECT_EQ(1, EVP_PKEY_is_a(first_key, "ML-DSA-65"));
  EXPECT_EQ(1, EVP_PKEY_is_a(second_key, "ML-DSA-65"));
  ExpectSameRawPublicKey(first_key, second_key);
  EVP_PKEY_free(second_key);
  EVP_PKEY_free(first_key);

  ASSERT_EQ(X509_get_ext_count(first), X509_get_ext_count(second));
  for (int i = 0; i < X509_get_ext_count(first); ++i) {
    X509_EXTENSION* first_ext = X509_get_ext(first, i);
    X509_EXTENSION* second_ext = X509_get_ext(second, i);
    ASSERT_NE(nullptr, first_ext);
    ASSERT_NE(nullptr, second_ext);
    EXPECT_EQ(0, OBJ_cmp(X509_EXTENSION_get_object(first_ext),
                         X509_EXTENSION_get_object(second_ext)));
    EXPECT_EQ(X509_EXTENSION_get_critical(first_ext),
              X509_EXTENSION_get_critical(second_ext));
    const ASN1_OCTET_STRING* first_data = X509_EXTENSION_get_data(first_ext);
    const ASN1_OCTET_STRING* second_data = X509_EXTENSION_get_data(second_ext);
    ASSERT_EQ(ASN1_STRING_length(first_data),
              ASN1_STRING_length(second_data));
    ExpectBytesEqual(ASN1_STRING_get0_data(first_data),
                     ASN1_STRING_get0_data(second_data),
                     ASN1_STRING_length(first_data));
  }

  const ASN1_BIT_STRING* first_signature = nullptr;
  const X509_ALGOR* first_signature_algorithm = nullptr;
  const ASN1_BIT_STRING* second_signature = nullptr;
  const X509_ALGOR* second_signature_algorithm = nullptr;
  X509_get0_signature(&first_signature, &first_signature_algorithm, first);
  X509_get0_signature(&second_signature, &second_signature_algorithm, second);
  ASSERT_NE(nullptr, first_signature);
  ASSERT_NE(nullptr, first_signature_algorithm);
  ASSERT_NE(nullptr, second_signature);
  ASSERT_NE(nullptr, second_signature_algorithm);
  EXPECT_EQ(0, OBJ_cmp(first_signature_algorithm->algorithm,
                       second_signature_algorithm->algorithm));
}

void ExpectMldsa65Algorithm(const ASN1_OBJECT* object) {
  char oid[80] = {};
  ASSERT_GT(OBJ_obj2txt(oid, sizeof(oid), object, /*no_name=*/1), 0);
  EXPECT_STREQ("2.16.840.1.101.3.4.3.18", oid);
}

struct Asn1Reader {
  const uint8_t* pos;
  const uint8_t* end;
};

bool ReadTagAndLength(Asn1Reader* reader, uint8_t* tag, Asn1Reader* value) {
  if (reader->pos >= reader->end) {
    return false;
  }
  *tag = *reader->pos++;
  if (reader->pos >= reader->end) {
    return false;
  }
  size_t length = *reader->pos++;
  if ((length & 0x80) != 0) {
    const size_t length_bytes = length & 0x7f;
    if (length_bytes == 0 || length_bytes > sizeof(size_t) ||
        static_cast<size_t>(reader->end - reader->pos) < length_bytes) {
      return false;
    }
    length = 0;
    for (size_t i = 0; i < length_bytes; ++i) {
      length = (length << 8) | *reader->pos++;
    }
  }
  if (static_cast<size_t>(reader->end - reader->pos) < length) {
    return false;
  }
  value->pos = reader->pos;
  value->end = reader->pos + length;
  reader->pos += length;
  return true;
}

void ExpectAsn1OctetStringEquals(Asn1Reader field, const uint8_t* expected,
                                 size_t expected_size) {
  uint8_t tag = 0;
  Asn1Reader value = {};
  ASSERT_TRUE(ReadTagAndLength(&field, &tag, &value));
  ASSERT_EQ(0x04, tag);
  ASSERT_EQ(expected_size, static_cast<size_t>(value.end - value.pos));
  ExpectBytesEqual(expected, value.pos, expected_size);
  EXPECT_EQ(field.pos, field.end);
}

void ExpectAsn1EnumeratedEquals(Asn1Reader field, int expected) {
  uint8_t tag = 0;
  Asn1Reader value = {};
  ASSERT_TRUE(ReadTagAndLength(&field, &tag, &value));
  ASSERT_EQ(0x0a, tag);
  ASSERT_EQ(static_cast<size_t>(1), static_cast<size_t>(value.end - value.pos));
  EXPECT_EQ(expected, value.pos[0]);
  EXPECT_EQ(field.pos, field.end);
}

void GetIds(uint8_t subject_id[DICE_ID_SIZE],
            uint8_t authority_id[DICE_ID_SIZE]) {
  for (size_t i = 0; i < DICE_ID_SIZE; ++i) {
    subject_id[i] = static_cast<uint8_t>(0x10 + i);
    authority_id[i] = static_cast<uint8_t>(0xa0 + i);
  }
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

TEST(DiceOpsTest, KeypairFromSeedSignsAndVerifiesChallenge) {
  uint8_t seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  for (size_t i = 0; i < sizeof(seed); ++i) {
    seed[i] = static_cast<uint8_t>(0x30 + i);
  }
  const uint8_t challenge[] = "OpenDICE ML-DSA-65 challenge";

  uint8_t public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  uint8_t private_key[DICE_PRIVATE_KEY_BUFFER_SIZE] = {};
  ASSERT_EQ(kDiceResultOk,
            DiceKeypairFromSeed(/*context=*/nullptr, kDicePrincipalSubject,
                                seed, public_key, private_key));
  ExpectBytesEqual(seed, private_key, sizeof(seed));

  uint8_t signature[DICE_SIGNATURE_BUFFER_SIZE] = {};
  ASSERT_EQ(kDiceResultOk,
            DiceSign(/*context=*/nullptr, challenge, sizeof(challenge),
                     private_key, signature));
  EXPECT_EQ(kDiceResultOk,
            DiceVerify(/*context=*/nullptr, challenge, sizeof(challenge),
                       signature, public_key));
}

TEST(DiceOpsTest, VerifyRejectsModifiedChallengeSignatureAndWrongKey) {
  uint8_t first_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  uint8_t second_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  for (size_t i = 0; i < sizeof(first_seed); ++i) {
    first_seed[i] = static_cast<uint8_t>(0x50 + i);
    second_seed[i] = static_cast<uint8_t>(0xa0 + i);
  }
  uint8_t public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  uint8_t private_key[DICE_PRIVATE_KEY_BUFFER_SIZE] = {};
  ASSERT_EQ(kDiceResultOk,
            DiceKeypairFromSeed(/*context=*/nullptr, kDicePrincipalSubject,
                                first_seed, public_key, private_key));
  uint8_t wrong_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  uint8_t wrong_private_key[DICE_PRIVATE_KEY_BUFFER_SIZE] = {};
  ASSERT_EQ(kDiceResultOk,
            DiceKeypairFromSeed(/*context=*/nullptr, kDicePrincipalSubject,
                                second_seed, wrong_public_key,
                                wrong_private_key));

  uint8_t challenge[] = "OpenDICE ML-DSA-65 negative challenge";
  uint8_t signature[DICE_SIGNATURE_BUFFER_SIZE] = {};
  ASSERT_EQ(kDiceResultOk,
            DiceSign(/*context=*/nullptr, challenge, sizeof(challenge),
                     private_key, signature));
  ASSERT_EQ(kDiceResultOk,
            DiceVerify(/*context=*/nullptr, challenge, sizeof(challenge),
                       signature, public_key));

  uint8_t modified_challenge[sizeof(challenge)] = {};
  memcpy(modified_challenge, challenge, sizeof(challenge));
  modified_challenge[0] ^= 0x01;
  EXPECT_NE(kDiceResultOk,
            DiceVerify(/*context=*/nullptr, modified_challenge,
                       sizeof(modified_challenge), signature, public_key));

  uint8_t modified_signature[DICE_SIGNATURE_BUFFER_SIZE] = {};
  memcpy(modified_signature, signature, sizeof(signature));
  modified_signature[0] ^= 0x01;
  EXPECT_NE(kDiceResultOk,
            DiceVerify(/*context=*/nullptr, challenge, sizeof(challenge),
                       modified_signature, public_key));

  EXPECT_NE(kDiceResultOk,
            DiceVerify(/*context=*/nullptr, challenge, sizeof(challenge),
                       signature, wrong_public_key));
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

TEST(DiceOpsTest, X509StandardFieldsUseDiceProfileMetadata) {
  uint8_t subject_id[DICE_ID_SIZE] = {};
  uint8_t authority_id[DICE_ID_SIZE] = {};
  GetIds(subject_id, authority_id);

  X509* x509 = X509_new();
  ASSERT_NE(nullptr, x509);
  ASSERT_EQ(kDiceResultOk, DiceOpenSslMldsa65AddStandardFieldsForTesting(
                               x509, subject_id, authority_id));

  EXPECT_EQ(2, X509_get_version(x509));

  BIGNUM* serial_bn = ASN1_INTEGER_to_BN(X509_get0_serialNumber(x509), nullptr);
  ASSERT_NE(nullptr, serial_bn);
  uint8_t serial[DICE_ID_SIZE] = {};
  ASSERT_EQ(DICE_ID_SIZE, BN_bn2binpad(serial_bn, serial, sizeof(serial)));
  ExpectBytesEqual(subject_id, serial, sizeof(serial));
  BN_free(serial_bn);

  char issuer[2 * DICE_ID_SIZE + 1] = {};
  char subject[2 * DICE_ID_SIZE + 1] = {};
  ASSERT_EQ(2 * DICE_ID_SIZE,
            X509_NAME_get_text_by_NID(X509_get_issuer_name(x509),
                                      NID_serialNumber, issuer,
                                      sizeof(issuer)));
  ASSERT_EQ(2 * DICE_ID_SIZE,
            X509_NAME_get_text_by_NID(X509_get_subject_name(x509),
                                      NID_serialNumber, subject,
                                      sizeof(subject)));
  EXPECT_EQ(0, strcmp("a0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3",
                      issuer));
  EXPECT_EQ(0, strcmp("101112131415161718191a1b1c1d1e1f20212223",
                      subject));

  const ASN1_TIME* not_before = X509_get0_notBefore(x509);
  const ASN1_TIME* not_after = X509_get0_notAfter(x509);
  ASSERT_EQ(V_ASN1_GENERALIZEDTIME, ASN1_STRING_type(not_before));
  ASSERT_EQ(V_ASN1_GENERALIZEDTIME, ASN1_STRING_type(not_after));
  EXPECT_EQ(0, memcmp("20180322235959Z", ASN1_STRING_get0_data(not_before),
                      ASN1_STRING_length(not_before)));
  EXPECT_EQ(0, memcmp("99991231235959Z", ASN1_STRING_get0_data(not_after),
                      ASN1_STRING_length(not_after)));

  X509_free(x509);
}

TEST(DiceOpsTest, X509StandardExtensionsUseDiceKeyIdsAndCaUsage) {
  uint8_t subject_id[DICE_ID_SIZE] = {};
  uint8_t authority_id[DICE_ID_SIZE] = {};
  GetIds(subject_id, authority_id);

  X509* x509 = X509_new();
  ASSERT_NE(nullptr, x509);
  ASSERT_EQ(kDiceResultOk, DiceOpenSslMldsa65AddStandardExtensionsForTesting(
                               x509, subject_id, authority_id));

  int ext_index = X509_get_ext_by_NID(x509, NID_authority_key_identifier, -1);
  ASSERT_NE(-1, ext_index);
  X509_EXTENSION* ext = X509_get_ext(x509, ext_index);
  EXPECT_EQ(0, X509_EXTENSION_get_critical(ext));
  const ASN1_OCTET_STRING* data = X509_EXTENSION_get_data(ext);
  const uint8_t expected_authority[] = {0x30, 0x16, 0x80, 0x14,
                                        0xa0, 0xa1, 0xa2, 0xa3,
                                        0xa4, 0xa5, 0xa6, 0xa7,
                                        0xa8, 0xa9, 0xaa, 0xab,
                                        0xac, 0xad, 0xae, 0xaf,
                                        0xb0, 0xb1, 0xb2, 0xb3};
  ASSERT_EQ(sizeof(expected_authority),
            static_cast<size_t>(ASN1_STRING_length(data)));
  ExpectBytesEqual(expected_authority, ASN1_STRING_get0_data(data),
                   sizeof(expected_authority));

  ext_index = X509_get_ext_by_NID(x509, NID_subject_key_identifier, -1);
  ASSERT_NE(-1, ext_index);
  ext = X509_get_ext(x509, ext_index);
  EXPECT_EQ(0, X509_EXTENSION_get_critical(ext));
  data = X509_EXTENSION_get_data(ext);
  ASSERT_EQ(static_cast<size_t>(2 + DICE_ID_SIZE),
            static_cast<size_t>(ASN1_STRING_length(data)));
  EXPECT_EQ(0x04, ASN1_STRING_get0_data(data)[0]);
  EXPECT_EQ(0x14, ASN1_STRING_get0_data(data)[1]);
  ExpectBytesEqual(subject_id, ASN1_STRING_get0_data(data) + 2, DICE_ID_SIZE);

  ext_index = X509_get_ext_by_NID(x509, NID_key_usage, -1);
  ASSERT_NE(-1, ext_index);
  ext = X509_get_ext(x509, ext_index);
  EXPECT_EQ(1, X509_EXTENSION_get_critical(ext));
  data = X509_EXTENSION_get_data(ext);
  const uint8_t expected_key_usage[] = {0x03, 0x02, 0x02, 0x04};
  ASSERT_EQ(sizeof(expected_key_usage),
            static_cast<size_t>(ASN1_STRING_length(data)));
  ExpectBytesEqual(expected_key_usage, ASN1_STRING_get0_data(data),
                   sizeof(expected_key_usage));

  ext_index = X509_get_ext_by_NID(x509, NID_basic_constraints, -1);
  ASSERT_NE(-1, ext_index);
  ext = X509_get_ext(x509, ext_index);
  EXPECT_EQ(1, X509_EXTENSION_get_critical(ext));
  data = X509_EXTENSION_get_data(ext);
  const uint8_t expected_basic_constraints[] = {0x30, 0x03, 0x01, 0x01, 0xff};
  ASSERT_EQ(sizeof(expected_basic_constraints),
            static_cast<size_t>(ASN1_STRING_length(data)));
  ExpectBytesEqual(expected_basic_constraints, ASN1_STRING_get0_data(data),
                   sizeof(expected_basic_constraints));

  X509_free(x509);
}

TEST(DiceOpsTest, DiceExtensionDataEncodesInputsInProfileOrder) {
  DiceInputValues input_values = DefaultInputValues();
  for (size_t i = 0; i < DICE_HASH_SIZE; ++i) {
    input_values.code_hash[i] = static_cast<uint8_t>(i);
    input_values.authority_hash[i] = static_cast<uint8_t>(0x80 + i);
    input_values.config_value[i] = static_cast<uint8_t>(0x40 + i);
  }
  input_values.mode = kDiceModeDebug;

  uint8_t extension[512] = {};
  size_t extension_size = 0;
  ASSERT_EQ(kDiceResultOk, DiceOpenSslMldsa65GetDiceExtensionDataForTesting(
                               &input_values, sizeof(extension), extension,
                               &extension_size));

  Asn1Reader reader = {extension, extension + extension_size};
  uint8_t tag = 0;
  Asn1Reader sequence = {};
  ASSERT_TRUE(ReadTagAndLength(&reader, &tag, &sequence));
  ASSERT_EQ(0x30, tag);
  EXPECT_EQ(reader.pos, reader.end);

  Asn1Reader field = {};
  ASSERT_TRUE(ReadTagAndLength(&sequence, &tag, &field));
  ASSERT_EQ(0xa0, tag);
  ExpectAsn1OctetStringEquals(field, input_values.code_hash, DICE_HASH_SIZE);

  ASSERT_TRUE(ReadTagAndLength(&sequence, &tag, &field));
  ASSERT_EQ(0xa3, tag);
  ExpectAsn1OctetStringEquals(field, input_values.config_value,
                              DICE_INLINE_CONFIG_SIZE);

  ASSERT_TRUE(ReadTagAndLength(&sequence, &tag, &field));
  ASSERT_EQ(0xa4, tag);
  ExpectAsn1OctetStringEquals(field, input_values.authority_hash,
                              DICE_HASH_SIZE);

  ASSERT_TRUE(ReadTagAndLength(&sequence, &tag, &field));
  ASSERT_EQ(0xa6, tag);
  ExpectAsn1EnumeratedEquals(field, kDiceModeDebug);

  ASSERT_TRUE(ReadTagAndLength(&sequence, &tag, &field));
  ASSERT_EQ(0xa7, tag);
  ASSERT_TRUE(ReadTagAndLength(&field, &tag, &reader));
  ASSERT_EQ(0x0c, tag);
  EXPECT_EQ(0, memcmp("opendice.example", reader.pos,
                      static_cast<size_t>(reader.end - reader.pos)));
  EXPECT_EQ(sequence.pos, sequence.end);
}

TEST(DiceOpsTest, DiceExtensionOnX509UsesDiceOidAndCriticalFlag) {
  DiceInputValues input_values = DefaultInputValues();
  X509* x509 = X509_new();
  ASSERT_NE(nullptr, x509);
  ASSERT_EQ(kDiceResultOk,
            DiceOpenSslMldsa65AddDiceExtensionForTesting(&input_values, x509));

  ASN1_OBJECT* oid = OBJ_txt2obj("1.3.6.1.4.1.11129.2.1.24", 1);
  ASSERT_NE(nullptr, oid);
  int ext_index = X509_get_ext_by_OBJ(x509, oid, -1);
  ASN1_OBJECT_free(oid);
  ASSERT_NE(-1, ext_index);
  X509_EXTENSION* ext = X509_get_ext(x509, ext_index);
  EXPECT_EQ(1, X509_EXTENSION_get_critical(ext));

  uint8_t expected_extension[512] = {};
  size_t expected_extension_size = 0;
  ASSERT_EQ(kDiceResultOk, DiceOpenSslMldsa65GetDiceExtensionDataForTesting(
                               &input_values, sizeof(expected_extension),
                               expected_extension, &expected_extension_size));
  const ASN1_OCTET_STRING* data = X509_EXTENSION_get_data(ext);
  ASSERT_EQ(expected_extension_size,
            static_cast<size_t>(ASN1_STRING_length(data)));
  ExpectBytesEqual(expected_extension, ASN1_STRING_get0_data(data),
                   expected_extension_size);

  X509_free(x509);
}

TEST(DiceOpsTest, DiceExtensionRejectsInvalidConfigType) {
  DiceInputValues input_values = DefaultInputValues();
  input_values.config_type = static_cast<DiceConfigType>(0xff);
  uint8_t extension[512] = {};
  size_t extension_size = 0;
  EXPECT_EQ(kDiceResultInvalidInput,
            DiceOpenSslMldsa65GetDiceExtensionDataForTesting(
                &input_values, sizeof(extension), extension, &extension_size));
}

TEST(DiceOpsTest, DiceExtensionReportsBufferTooSmall) {
  DiceInputValues input_values = DefaultInputValues();
  uint8_t extension[1] = {};
  size_t extension_size = 0;
  EXPECT_EQ(kDiceResultBufferTooSmall,
            DiceOpenSslMldsa65GetDiceExtensionDataForTesting(
                &input_values, sizeof(extension), extension, &extension_size));
  EXPECT_NE(static_cast<size_t>(0), extension_size);
}

TEST(DiceOpsTest, DiceMainFlowGeneratesCertificateAndKnownCdis) {
  uint8_t certificate[8192] = {};
  size_t certificate_size = 0;
  uint8_t next_cdi_attest[DICE_CDI_SIZE] = {};
  uint8_t next_cdi_seal[DICE_CDI_SIZE] = {};

  ASSERT_EQ(kDiceResultOk,
            RunDiceMainFlow(DefaultInputValues(), sizeof(certificate),
                            certificate, &certificate_size, next_cdi_attest,
                            next_cdi_seal));
  EXPECT_GT(certificate_size, static_cast<size_t>(0));
  ExpectBytesEqual(kExpectedOpenSslCdiAttestZeroInput, next_cdi_attest,
                   DICE_CDI_SIZE);
  ExpectBytesEqual(kExpectedOpenSslCdiSealZeroInput, next_cdi_seal,
                   DICE_CDI_SIZE);

  X509* x509 = ParseCertificate(certificate, certificate_size);
  ASSERT_NE(nullptr, x509);
  X509_free(x509);
}

TEST(DiceOpsTest, DiceMainFlowCdisAreDeterministicForSameInput) {
  uint8_t first_certificate[8192] = {};
  uint8_t second_certificate[8192] = {};
  size_t first_certificate_size = 0;
  size_t second_certificate_size = 0;
  uint8_t first_cdi_attest[DICE_CDI_SIZE] = {};
  uint8_t first_cdi_seal[DICE_CDI_SIZE] = {};
  uint8_t second_cdi_attest[DICE_CDI_SIZE] = {};
  uint8_t second_cdi_seal[DICE_CDI_SIZE] = {};

  ASSERT_EQ(kDiceResultOk,
            RunDiceMainFlow(DefaultInputValues(), sizeof(first_certificate),
                            first_certificate, &first_certificate_size,
                            first_cdi_attest, first_cdi_seal));
  ASSERT_EQ(kDiceResultOk,
            RunDiceMainFlow(DefaultInputValues(), sizeof(second_certificate),
                            second_certificate, &second_certificate_size,
                            second_cdi_attest, second_cdi_seal));

  ExpectBytesEqual(kExpectedOpenSslCdiAttestZeroInput, first_cdi_attest,
                   DICE_CDI_SIZE);
  ExpectBytesEqual(kExpectedOpenSslCdiSealZeroInput, first_cdi_seal,
                   DICE_CDI_SIZE);
  ExpectBytesEqual(first_cdi_attest, second_cdi_attest, DICE_CDI_SIZE);
  ExpectBytesEqual(first_cdi_seal, second_cdi_seal, DICE_CDI_SIZE);

  X509* first_x509 = ParseCertificate(first_certificate, first_certificate_size);
  X509* second_x509 = ParseCertificate(second_certificate,
                                       second_certificate_size);
  ASSERT_NE(nullptr, first_x509);
  ASSERT_NE(nullptr, second_x509);
  ExpectCertificatesSemanticallyEquivalent(first_x509, second_x509);
  X509_free(second_x509);
  X509_free(first_x509);
}

TEST(DiceOpsTest, CertificateParsesAsX509) {
  uint8_t certificate[8192] = {};
  size_t certificate_size = 0;
  GenerateTestCertificate(certificate, sizeof(certificate), &certificate_size);

  const uint8_t* in = certificate;
  X509* x509 = d2i_X509(nullptr, &in, certificate_size);
  ASSERT_NE(nullptr, x509);
  EXPECT_EQ(certificate + certificate_size, in);
  EXPECT_EQ(2, X509_get_version(x509));
  EXPECT_NE(0, X509_NAME_cmp(X509_get_subject_name(x509),
                             X509_get_issuer_name(x509)));
  X509_free(x509);
}

TEST(DiceOpsTest, PartialCertChain) {
  constexpr size_t kNumLayers = 7;
  TestState states[kNumLayers + 1] = {};
  GenerateCertificateChain(states, kNumLayers);

  // Use the first CDI certificate as a trusted non-self-signed anchor and let
  // OpenSSL build to it using X509_V_FLAG_PARTIAL_CHAIN.
  ExpectOpenSslVerifiesDiceChain(states, /*first_state=*/1,
                                 /*num_states=*/kNumLayers,
                                 /*is_partial_chain=*/true);
}

TEST(DiceOpsTest, FullCertChain) {
  constexpr size_t kNumLayers = 7;
  TestState states[kNumLayers + 1] = {};
  GenerateCertificateChain(states, kNumLayers);
  GenerateSelfSignedRootFromCdi(states[0].cdi_attest, states[0].certificate,
                                sizeof(states[0].certificate),
                                &states[0].certificate_size);

  // Use a self-signed UDS/root certificate generated from the initial CDI as
  // the trust anchor and verify the entire generated DICE chain below it.
  ExpectOpenSslVerifiesDiceChain(states, /*first_state=*/0,
                                 /*num_states=*/kNumLayers + 1,
                                 /*is_partial_chain=*/false);
}

TEST(DiceOpsTest, CertificateChainAndChallengeResponseVerify) {
  constexpr size_t kNumLayers = 7;
  TestState states[kNumLayers + 1] = {};
  GenerateCertificateChain(states, kNumLayers);
  GenerateSelfSignedRootFromCdi(states[0].cdi_attest, states[0].certificate,
                                sizeof(states[0].certificate),
                                &states[0].certificate_size);

  ExpectOpenSslVerifiesDiceChain(states, /*first_state=*/0,
                                 /*num_states=*/kNumLayers + 1,
                                 /*is_partial_chain=*/false);

  uint8_t leaf_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  ASSERT_EQ(kDiceResultOk,
            DiceDeriveCdiPrivateKeySeed(/*context=*/nullptr,
                                        states[kNumLayers].cdi_attest,
                                        leaf_seed));
  uint8_t leaf_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  uint8_t leaf_private_key[DICE_PRIVATE_KEY_BUFFER_SIZE] = {};
  ASSERT_EQ(kDiceResultOk,
            DiceKeypairFromSeed(/*context=*/nullptr, kDicePrincipalSubject,
                                leaf_seed, leaf_public_key, leaf_private_key));

  X509* leaf = ParseCertificate(states[kNumLayers].certificate,
                                states[kNumLayers].certificate_size);
  ASSERT_NE(nullptr, leaf);
  EVP_PKEY* leaf_cert_key = X509_get_pubkey(leaf);
  ASSERT_NE(nullptr, leaf_cert_key);
  uint8_t leaf_cert_public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {};
  size_t leaf_cert_public_key_size = 0;
  ASSERT_EQ(1, EVP_PKEY_get_octet_string_param(
                   leaf_cert_key, OSSL_PKEY_PARAM_PUB_KEY,
                   leaf_cert_public_key, sizeof(leaf_cert_public_key),
                   &leaf_cert_public_key_size));
  ASSERT_EQ(sizeof(leaf_cert_public_key), leaf_cert_public_key_size);
  ExpectBytesEqual(leaf_public_key, leaf_cert_public_key,
                   sizeof(leaf_public_key));

  const uint8_t challenge[] =
      "OpenDICE OpenSSL ML-DSA-65 challenge-response test";
  uint8_t signature[DICE_SIGNATURE_BUFFER_SIZE] = {};
  ASSERT_EQ(kDiceResultOk,
            DiceSign(/*context=*/nullptr, challenge, sizeof(challenge),
                     leaf_private_key, signature));
  EXPECT_EQ(kDiceResultOk,
            DiceVerify(/*context=*/nullptr, challenge, sizeof(challenge),
                       signature, leaf_cert_public_key));

  EVP_PKEY_free(leaf_cert_key);
  X509_free(leaf);
}

TEST(DiceOpsTest, RepeatedCertificatesAreSemanticallyEquivalentAndVerify) {
  uint8_t first_certificate[8192] = {};
  uint8_t second_certificate[8192] = {};
  size_t first_certificate_size = 0;
  size_t second_certificate_size = 0;
  GenerateTestCertificate(first_certificate, sizeof(first_certificate),
                          &first_certificate_size);
  GenerateTestCertificate(second_certificate, sizeof(second_certificate),
                          &second_certificate_size);

  X509* first_x509 = ParseCertificate(first_certificate, first_certificate_size);
  X509* second_x509 = ParseCertificate(second_certificate,
                                       second_certificate_size);
  ASSERT_NE(nullptr, first_x509);
  ASSERT_NE(nullptr, second_x509);
  ExpectCertificatesSemanticallyEquivalent(first_x509, second_x509);

  uint8_t subject_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  uint8_t authority_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  GetSeeds(subject_seed, authority_seed);
  EVP_PKEY* authority_key = nullptr;
  ASSERT_EQ(kDiceResultOk,
            DiceOpenSslMldsa65SetupKeyPairForTesting(authority_seed,
                                                     &authority_key));
  ASSERT_NE(nullptr, authority_key);
  EXPECT_EQ(1, X509_verify(first_x509, authority_key));
  EXPECT_EQ(1, X509_verify(second_x509, authority_key));

  EVP_PKEY_free(authority_key);
  X509_free(second_x509);
  X509_free(first_x509);
}

TEST(DiceOpsTest, CertificateUsesMldsa65PublicKey) {
  uint8_t certificate[8192] = {};
  size_t certificate_size = 0;
  GenerateTestCertificate(certificate, sizeof(certificate), &certificate_size);

  X509* x509 = ParseCertificate(certificate, certificate_size);
  ASSERT_NE(nullptr, x509);
  EVP_PKEY* subject_key = X509_get_pubkey(x509);
  ASSERT_NE(nullptr, subject_key);
  EXPECT_EQ(1, EVP_PKEY_is_a(subject_key, "ML-DSA-65"));

  EVP_PKEY_free(subject_key);
  X509_free(x509);
}

TEST(DiceOpsTest, CertificateUsesMldsa65Signature) {
  uint8_t certificate[8192] = {};
  size_t certificate_size = 0;
  uint8_t subject_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  uint8_t authority_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  GetSeeds(subject_seed, authority_seed);
  DiceInputValues input_values = DefaultInputValues();
  ASSERT_EQ(kDiceResultOk,
            DiceGenerateCertificate(/*context=*/nullptr, subject_seed,
                                    authority_seed, &input_values,
                                    sizeof(certificate), certificate,
                                    &certificate_size));

  X509* x509 = ParseCertificate(certificate, certificate_size);
  ASSERT_NE(nullptr, x509);

  const ASN1_BIT_STRING* signature = nullptr;
  const X509_ALGOR* signature_algorithm = nullptr;
  X509_get0_signature(&signature, &signature_algorithm, x509);
  ASSERT_NE(nullptr, signature);
  ASSERT_NE(nullptr, signature_algorithm);
  ExpectMldsa65Algorithm(signature_algorithm->algorithm);

  EVP_PKEY* authority_key = nullptr;
  ASSERT_EQ(kDiceResultOk,
            DiceOpenSslMldsa65SetupKeyPairForTesting(authority_seed,
                                                     &authority_key));
  ASSERT_NE(nullptr, authority_key);
  EXPECT_EQ(1, X509_verify(x509, authority_key));

  EVP_PKEY_free(authority_key);
  X509_free(x509);
}

TEST(DiceOpsTest, CertificateReportsBufferTooSmall) {
  uint8_t subject_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  uint8_t authority_seed[DICE_PRIVATE_KEY_SEED_SIZE] = {};
  GetSeeds(subject_seed, authority_seed);
  DiceInputValues input_values = DefaultInputValues();
  uint8_t certificate[1] = {};
  size_t certificate_size = 0;

  EXPECT_EQ(kDiceResultBufferTooSmall,
            DiceGenerateCertificate(/*context=*/nullptr, subject_seed,
                                    authority_seed, &input_values,
                                    sizeof(certificate), certificate,
                                    &certificate_size));
  EXPECT_GT(certificate_size, sizeof(certificate));
}

TEST(DiceOpsTest, InvalidConfigTypeFailsCleanly) {
  uint8_t certificate[8192] = {};
  size_t certificate_size = 0;
  uint8_t next_cdi_attest[DICE_CDI_SIZE] = {};
  uint8_t next_cdi_seal[DICE_CDI_SIZE] = {};
  DiceInputValues input_values = DefaultInputValues();
  input_values.config_type = static_cast<DiceConfigType>(0xff);

  EXPECT_EQ(kDiceResultInvalidInput,
            RunDiceMainFlow(input_values, sizeof(certificate), certificate,
                            &certificate_size, next_cdi_attest, next_cdi_seal));
}

}  // namespace
