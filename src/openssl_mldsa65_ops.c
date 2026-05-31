// Copyright 2026 Google LLC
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

// OpenSSL ML-DSA-65 implementation of the DICE ops interface.
//
// Phase 3 implements the hash/KDF portions used by the generic DICE flow. The
// certificate-generation operation remains a skeleton until the ML-DSA-65 X.509
// work lands.
//
#include <limits.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/params.h>
#include <openssl/sha.h>
#include <stddef.h>
#include <stdint.h>

#include "dice/dice.h"
#include "dice/ops.h"

#if DICE_PUBLIC_KEY_BUFFER_SIZE != 1952
#error "ML-DSA-65 needs 1952 bytes to store the public key."
#endif

static void* ConstDataToOsslParamData(const uint8_t* data) {
  // OSSL_PARAM carries input octet strings as mutable void*, but EVP_KDF_derive
  // treats the HKDF key/salt/info parameters as input-only.
  return (void*)(uintptr_t)data;
}

static DiceResult SetupKeyPair(const uint8_t seed[DICE_PRIVATE_KEY_SEED_SIZE],
                               EVP_PKEY** key) {
  if (seed == NULL || key == NULL) {
    return kDiceResultInvalidInput;
  }
  *key = NULL;

  DiceResult result = kDiceResultPlatformError;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
  if (ctx == NULL) {
    return result;
  }
  if (EVP_PKEY_keygen_init(ctx) != 1) {
    goto out;
  }

  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED,
                                        ConstDataToOsslParamData(seed),
                                        DICE_PRIVATE_KEY_SEED_SIZE),
      OSSL_PARAM_construct_end(),
  };
  if (EVP_PKEY_CTX_set_params(ctx, params) != 1) {
    goto out;
  }
  if (EVP_PKEY_keygen(ctx, key) != 1) {
    goto out;
  }

  result = kDiceResultOk;

out:
  if (result != kDiceResultOk) {
    EVP_PKEY_free(*key);
    *key = NULL;
  }
  EVP_PKEY_CTX_free(ctx);
  return result;
}

static DiceResult GetRawPublicKey(
    EVP_PKEY* key, uint8_t public_key[DICE_PUBLIC_KEY_BUFFER_SIZE],
    size_t* public_key_size) {
  if (key == NULL || public_key == NULL || public_key_size == NULL) {
    return kDiceResultInvalidInput;
  }
  *public_key_size = 0;
  if (EVP_PKEY_get_octet_string_param(key, OSSL_PKEY_PARAM_PUB_KEY, public_key,
                                      DICE_PUBLIC_KEY_BUFFER_SIZE,
                                      public_key_size) != 1) {
    return kDiceResultPlatformError;
  }
  if (*public_key_size != DICE_PUBLIC_KEY_BUFFER_SIZE) {
    return kDiceResultPlatformError;
  }
  return kDiceResultOk;
}

static DiceResult GetIdFromKey(void* context, EVP_PKEY* key,
                               uint8_t id[DICE_ID_SIZE]) {
  if (id == NULL) {
    return kDiceResultInvalidInput;
  }
  uint8_t public_key[DICE_PUBLIC_KEY_BUFFER_SIZE] = {0};
  size_t public_key_size = 0;
  DiceResult result = GetRawPublicKey(key, public_key, &public_key_size);
  if (result != kDiceResultOk) {
    return result;
  }
  return DiceDeriveCdiCertificateId(context, public_key, public_key_size, id);
}

#if defined(DICE_OPENSSL_MLDSA65_TESTING)
DiceResult DiceOpenSslMldsa65SetupKeyPairForTesting(
    const uint8_t seed[DICE_PRIVATE_KEY_SEED_SIZE], EVP_PKEY** key) {
  return SetupKeyPair(seed, key);
}

DiceResult DiceOpenSslMldsa65GetRawPublicKeyForTesting(
    EVP_PKEY* key, uint8_t public_key[DICE_PUBLIC_KEY_BUFFER_SIZE],
    size_t* public_key_size) {
  return GetRawPublicKey(key, public_key, public_key_size);
}

DiceResult DiceOpenSslMldsa65GetIdFromKeyForTesting(void* context,
                                                    EVP_PKEY* key,
                                                    uint8_t id[DICE_ID_SIZE]) {
  return GetIdFromKey(context, key, id);
}
#endif

DiceResult DiceHash(void* context, const uint8_t* input, size_t input_size,
                    uint8_t output[DICE_HASH_SIZE]) {
  (void)context;
  if (SHA512(input, input_size, output) == NULL) {
    return kDiceResultPlatformError;
  }
  return kDiceResultOk;
}

DiceResult DiceKdf(void* context, size_t length, const uint8_t* ikm,
                   size_t ikm_size, const uint8_t* salt, size_t salt_size,
                   const uint8_t* info, size_t info_size, uint8_t* output) {
  (void)context;
  if (ikm_size > INT_MAX || salt_size > INT_MAX || info_size > INT_MAX) {
    return kDiceResultInvalidInput;
  }
  static const uint8_t kEmptyBuffer[1] = {0};
  if (ikm == NULL && ikm_size == 0) {
    ikm = kEmptyBuffer;
  }
  if (salt == NULL && salt_size == 0) {
    salt = kEmptyBuffer;
  }
  if (info == NULL && info_size == 0) {
    info = kEmptyBuffer;
  }

  DiceResult result = kDiceResultPlatformError;
  EVP_KDF* kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
  if (kdf == NULL) {
    return result;
  }
  EVP_KDF_CTX* kctx = EVP_KDF_CTX_new(kdf);
  EVP_KDF_free(kdf);
  if (kctx == NULL) {
    return result;
  }

  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA512", 0),
      OSSL_PARAM_construct_octet_string(
          OSSL_KDF_PARAM_KEY, ConstDataToOsslParamData(ikm), ikm_size),
      OSSL_PARAM_construct_octet_string(
          OSSL_KDF_PARAM_SALT, ConstDataToOsslParamData(salt), salt_size),
      OSSL_PARAM_construct_octet_string(
          OSSL_KDF_PARAM_INFO, ConstDataToOsslParamData(info), info_size),
      OSSL_PARAM_construct_end(),
  };

  if (EVP_KDF_derive(kctx, output, length, params) != 1) {
    goto out;
  }

  result = kDiceResultOk;

out:
  EVP_KDF_CTX_free(kctx);
  return result;
}

DiceResult DiceGenerateCertificate(
    void* context,
    const uint8_t subject_private_key_seed[DICE_PRIVATE_KEY_SEED_SIZE],
    const uint8_t authority_private_key_seed[DICE_PRIVATE_KEY_SEED_SIZE],
    const DiceInputValues* input_values, size_t certificate_buffer_size,
    uint8_t* certificate, size_t* certificate_actual_size) {
  (void)context;
  (void)subject_private_key_seed;
  (void)authority_private_key_seed;
  (void)input_values;
  (void)certificate_buffer_size;
  (void)certificate;
  (void)certificate_actual_size;
  return kDiceResultPlatformError;
}
