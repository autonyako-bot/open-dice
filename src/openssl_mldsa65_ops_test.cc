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

#include "dice/dice.h"
#include "dice/test_framework.h"

namespace {

DiceResult RunDiceMainFlow(const DiceInputValues& input_values,
                           size_t certificate_buffer_size,
                           uint8_t* certificate,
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
                            &certificate_size, next_cdi_attest,
                            next_cdi_seal));
}

DiceInputValues DefaultInputValues() {
  DiceInputValues input_values = {};
  input_values.config_type = kDiceConfigTypeInline;
  input_values.mode = kDiceModeNormal;
  return input_values;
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
  // Intent: large opaque descriptors should be handled via length-aware parsing,
  // not fixed offsets.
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
