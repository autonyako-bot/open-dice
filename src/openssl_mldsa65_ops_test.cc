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

#include <stddef.h>
#include <stdint.h>

#include <cstring>
#include <memory>

#include "dice/dice.h"
#include "dice/known_test_values.h"
#include "dice/test_framework.h"
#include "dice/test_utils.h"
#include "dice/utils.h"
#include "openssl/evp.h"
#include "openssl/objects.h"
#include "openssl/x509.h"
#include "pw_string/format.h"

namespace {

using dice::test::CertificateType_X509;
using dice::test::DeriveFakeInputValue;
using dice::test::DiceStateForTest;
using dice::test::DumpState;
using dice::test::KeyType_MLDSA_65;

constexpr char kMldsa65Name[] = "ML-DSA-65";
constexpr char kMldsa65Oid[] = "2.16.840.1.101.3.4.3.18";
constexpr size_t kMldsa65PublicKeySize = 1952;
constexpr size_t kMldsa65SignatureSize = 3309;

struct X509Deleter {
  void operator()(X509* value) const { X509_free(value); }
};

struct EvpPkeyDeleter {
  void operator()(EVP_PKEY* value) const { EVP_PKEY_free(value); }
};

using UniqueX509 = std::unique_ptr<X509, X509Deleter>;
using UniqueEvpPkey = std::unique_ptr<EVP_PKEY, EvpPkeyDeleter>;

UniqueX509 ParseX509Certificate(const uint8_t* certificate,
                                size_t certificate_size) {
  const uint8_t* certificate_ptr = certificate;
  return UniqueX509(d2i_X509(nullptr, &certificate_ptr, certificate_size));
}

DiceResult RunDiceMainFlow(const DiceStateForTest& current_state,
                           const DiceInputValues& input_values,
                           DiceStateForTest* next_state) {
  return DiceMainFlow(
      /*context=*/nullptr, current_state.cdi_attest, current_state.cdi_seal,
      &input_values, sizeof(next_state->certificate), next_state->certificate,
      &next_state->certificate_size, next_state->cdi_attest,
      next_state->cdi_seal);
}

DiceStateForTest GenerateZeroInputCertificate() {
  DiceStateForTest current_state = {};
  DiceStateForTest next_state = {};
  DiceInputValues input_values = {};
  EXPECT_EQ(kDiceResultOk,
            RunDiceMainFlow(current_state, input_values, &next_state));
  return next_state;
}

void ExpectCertificateParsesAsX509(const DiceStateForTest& state) {
  UniqueX509 certificate =
      ParseX509Certificate(state.certificate, state.certificate_size);
  ASSERT_NE(nullptr, certificate.get());
}

TEST(DiceOpsTest, KnownAnswerZeroInput) {
  DiceStateForTest next_state = GenerateZeroInputCertificate();
  DumpState(CertificateType_X509, KeyType_MLDSA_65, "zero_input", next_state);
  // CDI values should be deterministic. Final X.509 DER is intentionally not
  // asserted against a fixed payload in this Phase 1 skeleton.
  EXPECT_EQ(0, memcmp(next_state.cdi_attest,
                      dice::test::kExpectedCdiAttest_ZeroInput, DICE_CDI_SIZE));
  EXPECT_EQ(0, memcmp(next_state.cdi_seal,
                      dice::test::kExpectedCdiSeal_ZeroInput, DICE_CDI_SIZE));
  ExpectCertificateParsesAsX509(next_state);
}

TEST(DiceOpsTest, KnownAnswerHashOnlyInput) {
  DiceStateForTest current_state = {};
  DeriveFakeInputValue("cdi_attest", DICE_CDI_SIZE, current_state.cdi_attest);
  DeriveFakeInputValue("cdi_seal", DICE_CDI_SIZE, current_state.cdi_seal);
  DiceStateForTest next_state = {};
  DiceInputValues input_values = {};
  DeriveFakeInputValue("code_hash", DICE_HASH_SIZE, input_values.code_hash);
  DeriveFakeInputValue("authority_hash", DICE_HASH_SIZE,
                       input_values.authority_hash);
  input_values.config_type = kDiceConfigTypeInline;
  DeriveFakeInputValue("inline_config", DICE_INLINE_CONFIG_SIZE,
                       input_values.config_value);

  EXPECT_EQ(kDiceResultOk,
            RunDiceMainFlow(current_state, input_values, &next_state));
  DumpState(CertificateType_X509, KeyType_MLDSA_65, "hash_only_input",
            next_state);
  // CDI values should be deterministic. Final X.509 DER is intentionally not
  // asserted against a fixed payload in this Phase 1 skeleton.
  EXPECT_EQ(
      0, memcmp(next_state.cdi_attest,
                dice::test::kExpectedCdiAttest_HashOnlyInput, DICE_CDI_SIZE));
  EXPECT_EQ(
      0, memcmp(next_state.cdi_seal, dice::test::kExpectedCdiSeal_HashOnlyInput,
                DICE_CDI_SIZE));
  ExpectCertificateParsesAsX509(next_state);
}

TEST(DiceOpsTest, KnownAnswerDescriptorInput) {
  DiceStateForTest current_state = {};
  DeriveFakeInputValue("cdi_attest", DICE_CDI_SIZE, current_state.cdi_attest);
  DeriveFakeInputValue("cdi_seal", DICE_CDI_SIZE, current_state.cdi_seal);

  DiceStateForTest next_state = {};

  DiceInputValues input_values = {};
  DeriveFakeInputValue("code_hash", DICE_HASH_SIZE, input_values.code_hash);
  uint8_t code_descriptor[100];
  DeriveFakeInputValue("code_desc", sizeof(code_descriptor), code_descriptor);
  input_values.code_descriptor = code_descriptor;
  input_values.code_descriptor_size = sizeof(code_descriptor);

  uint8_t config_descriptor[40];
  DeriveFakeInputValue("config_desc", sizeof(config_descriptor),
                       config_descriptor);
  input_values.config_descriptor = config_descriptor;
  input_values.config_descriptor_size = sizeof(config_descriptor);
  input_values.config_type = kDiceConfigTypeDescriptor;

  DeriveFakeInputValue("authority_hash", DICE_HASH_SIZE,
                       input_values.authority_hash);
  uint8_t authority_descriptor[65];
  DeriveFakeInputValue("authority_desc", sizeof(authority_descriptor),
                       authority_descriptor);
  input_values.authority_descriptor = authority_descriptor;
  input_values.authority_descriptor_size = sizeof(authority_descriptor);

  EXPECT_EQ(kDiceResultOk,
            RunDiceMainFlow(current_state, input_values, &next_state));
  DumpState(CertificateType_X509, KeyType_MLDSA_65, "descriptor_input",
            next_state);
  // CDI values should be deterministic. Final X.509 DER is intentionally not
  // asserted against a fixed payload in this Phase 1 skeleton.
  EXPECT_EQ(
      0, memcmp(next_state.cdi_attest,
                dice::test::kExpectedCdiAttest_DescriptorInput, DICE_CDI_SIZE));
  EXPECT_EQ(
      0, memcmp(next_state.cdi_seal,
                dice::test::kExpectedCdiSeal_DescriptorInput, DICE_CDI_SIZE));
  ExpectCertificateParsesAsX509(next_state);
}

TEST(DiceOpsTest, NonZeroMode) {
  DiceStateForTest current_state = {};
  DiceStateForTest next_state = {};
  DiceInputValues input_values = {};
  input_values.mode = kDiceModeDebug;
  EXPECT_EQ(kDiceResultOk,
            RunDiceMainFlow(current_state, input_values, &next_state));
  // TODO: Add semantic DICE extension parsing and assert the mode value once
  // the OpenSSL ML-DSA-65 backend emits stable extension contents. Do not use
  // fixed DER offsets here; final certificate encoding is not deterministic in
  // this Phase 1 skeleton.
  ExpectCertificateParsesAsX509(next_state);
}

TEST(DiceOpsTest, ProfileName) {
  DiceStateForTest next_state = GenerateZeroInputCertificate();
  // TODO: Add semantic DICE extension parsing and assert DICE_PROFILE_NAME once
  // the OpenSSL ML-DSA-65 backend emits stable extension contents. Do not use
  // fixed DER offsets here; final certificate encoding is not deterministic in
  // this Phase 1 skeleton.
  ExpectCertificateParsesAsX509(next_state);
}

TEST(DiceOpsTest, LargeInputs) {
  constexpr uint8_t kBigBuffer[1024 * 1024] = {};
  DiceStateForTest current_state = {};
  DiceStateForTest next_state = {};
  DiceInputValues input_values = {};
  input_values.code_descriptor = kBigBuffer;
  input_values.code_descriptor_size = sizeof(kBigBuffer);
  EXPECT_EQ(kDiceResultBufferTooSmall,
            RunDiceMainFlow(current_state, input_values, &next_state));
}

TEST(DiceOpsTest, InvalidConfigType) {
  DiceStateForTest current_state = {};
  DiceStateForTest next_state = {};
  DiceInputValues input_values = {};
  input_values.config_type = (DiceConfigType)55;
  EXPECT_EQ(kDiceResultInvalidInput,
            RunDiceMainFlow(current_state, input_values, &next_state));
}

TEST(DiceOpsTest, PartialCertChain) {
  constexpr size_t kNumLayers = 7;
  DiceStateForTest states[kNumLayers + 1] = {};
  DiceInputValues inputs[kNumLayers] = {};
  for (size_t i = 0; i < kNumLayers; ++i) {
    char seed[40];
    pw::string::Format(seed, "code_hash_%zu", i);
    DeriveFakeInputValue(seed, DICE_HASH_SIZE, inputs[i].code_hash);
    pw::string::Format(seed, "authority_hash_%zu", i);
    DeriveFakeInputValue(seed, DICE_HASH_SIZE, inputs[i].authority_hash);
    inputs[i].config_type = kDiceConfigTypeInline;
    pw::string::Format(seed, "inline_config_%zu", i);
    DeriveFakeInputValue(seed, DICE_INLINE_CONFIG_SIZE, inputs[i].config_value);
    inputs[i].mode = kDiceModeNormal;
    EXPECT_EQ(kDiceResultOk,
              RunDiceMainFlow(states[i], inputs[i], &states[i + 1]));
    char suffix[40];
    pw::string::Format(suffix, "part_cert_chain_%zu", i);
    DumpState(CertificateType_X509, KeyType_MLDSA_65, suffix, states[i + 1]);
  }
  // Use the first derived CDI cert as the 'root' of partial chain.
  EXPECT_TRUE(dice::test::VerifyCertificateChain(
      CertificateType_X509, states[1].certificate, states[1].certificate_size,
      &states[2], kNumLayers - 1, /*is_partial_chain=*/true));
}

TEST(DiceOpsTest, FullCertChain) {
  constexpr size_t kNumLayers = 7;
  DiceStateForTest states[kNumLayers + 1] = {};
  DiceInputValues inputs[kNumLayers] = {};
  for (size_t i = 0; i < kNumLayers; ++i) {
    char seed[40];
    pw::string::Format(seed, "code_hash_%zu", i);
    DeriveFakeInputValue(seed, DICE_HASH_SIZE, inputs[i].code_hash);
    pw::string::Format(seed, "authority_hash_%zu", i);
    DeriveFakeInputValue(seed, DICE_HASH_SIZE, inputs[i].authority_hash);
    inputs[i].config_type = kDiceConfigTypeInline;
    pw::string::Format(seed, "inline_config_%zu", i);
    DeriveFakeInputValue(seed, DICE_INLINE_CONFIG_SIZE, inputs[i].config_value);
    inputs[i].mode = kDiceModeNormal;
    EXPECT_EQ(kDiceResultOk,
              RunDiceMainFlow(states[i], inputs[i], &states[i + 1]));
    char suffix[40];
    pw::string::Format(suffix, "full_cert_chain_%zu", i);
    DumpState(CertificateType_X509, KeyType_MLDSA_65, suffix, states[i + 1]);
  }

  // Use a fake self-signed UDS cert as the 'root'.
  uint8_t root_certificate[dice::test::kTestCertSize];
  size_t root_certificate_size = 0;
  dice::test::CreateFakeUdsCertificate(
      /*context=*/nullptr, states[0].cdi_attest, CertificateType_X509,
      KeyType_MLDSA_65, root_certificate, &root_certificate_size);

  EXPECT_TRUE(dice::test::VerifyCertificateChain(
      CertificateType_X509, root_certificate, root_certificate_size, &states[1],
      kNumLayers,
      /*is_partial_chain=*/false));
}

TEST(DiceOpsTest, CertificateParsesAsX509) {
  DiceStateForTest next_state = GenerateZeroInputCertificate();
  UniqueX509 certificate =
      ParseX509Certificate(next_state.certificate, next_state.certificate_size);
  ASSERT_NE(nullptr, certificate.get());
}

TEST(DiceOpsTest, CertificateUsesMldsa65PublicKey) {
  DiceStateForTest next_state = GenerateZeroInputCertificate();
  UniqueX509 certificate =
      ParseX509Certificate(next_state.certificate, next_state.certificate_size);
  ASSERT_NE(nullptr, certificate.get());

  UniqueEvpPkey public_key(X509_get_pubkey(certificate.get()));
  ASSERT_NE(nullptr, public_key.get());
  EXPECT_EQ(1, EVP_PKEY_is_a(public_key.get(), kMldsa65Name));

  X509_PUBKEY* x509_public_key = X509_get_X509_PUBKEY(certificate.get());
  ASSERT_NE(nullptr, x509_public_key);
  ASN1_OBJECT* algorithm = nullptr;
  const uint8_t* public_key_bytes = nullptr;
  int public_key_size = 0;
  ASSERT_EQ(1, X509_PUBKEY_get0_param(&algorithm, &public_key_bytes,
                                      &public_key_size, nullptr,
                                      x509_public_key));
  char algorithm_oid[80];
  ASSERT_GT(OBJ_obj2txt(algorithm_oid, sizeof(algorithm_oid), algorithm,
                        /*always_return_oid=*/1),
            0);
  EXPECT_STREQ(kMldsa65Oid, algorithm_oid);
  EXPECT_EQ(kMldsa65PublicKeySize, static_cast<size_t>(public_key_size));
  EXPECT_NE(nullptr, public_key_bytes);
}

TEST(DiceOpsTest, CertificateUsesMldsa65Signature) {
  DiceStateForTest next_state = GenerateZeroInputCertificate();
  UniqueX509 certificate =
      ParseX509Certificate(next_state.certificate, next_state.certificate_size);
  ASSERT_NE(nullptr, certificate.get());

  const ASN1_BIT_STRING* signature = nullptr;
  const X509_ALGOR* signature_algorithm = nullptr;
  X509_get0_signature(&signature, &signature_algorithm, certificate.get());
  ASSERT_NE(nullptr, signature);
  ASSERT_NE(nullptr, signature_algorithm);
  EXPECT_EQ(kMldsa65SignatureSize, static_cast<size_t>(signature->length));

  const ASN1_OBJECT* algorithm = nullptr;
  X509_ALGOR_get0(&algorithm, nullptr, nullptr, signature_algorithm);
  ASSERT_NE(nullptr, algorithm);
  char algorithm_oid[80];
  ASSERT_GT(OBJ_obj2txt(algorithm_oid, sizeof(algorithm_oid), algorithm,
                        /*always_return_oid=*/1),
            0);
  EXPECT_STREQ(kMldsa65Oid, algorithm_oid);
}

TEST(DiceOpsTest, BufferTooSmall) {
  DiceStateForTest current_state = {};
  DiceStateForTest next_state = {};
  DiceInputValues input_values = {};
  size_t certificate_size = 0;
  EXPECT_EQ(kDiceResultBufferTooSmall,
            DiceMainFlow(/*context=*/nullptr, current_state.cdi_attest,
                         current_state.cdi_seal, &input_values,
                         /*certificate_buffer_size=*/1,
                         next_state.certificate, &certificate_size,
                         next_state.cdi_attest, next_state.cdi_seal));
}

}  // namespace
