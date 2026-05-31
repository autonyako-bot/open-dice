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
// Implements hash/KDF/key generation and X.509 certificate generation for the
// generic DICE flow using OpenSSL's ML-DSA-65 support.
//
#include <limits.h>
#include <openssl/asn1.h>
#include <openssl/asn1t.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/objects.h>
#include <openssl/params.h>
#include <openssl/sha.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "dice/dice.h"
#include "dice/ops.h"
#include "dice/profile_name.h"
#include "dice/utils.h"

#define DICE_MAX_EXTENSION_SIZE 2048

typedef struct DiceExtensionAsn1 {
  ASN1_OCTET_STRING* code_hash;
  ASN1_OCTET_STRING* code_descriptor;
  ASN1_OCTET_STRING* config_hash;
  ASN1_OCTET_STRING* config_descriptor;
  ASN1_OCTET_STRING* authority_hash;
  ASN1_OCTET_STRING* authority_descriptor;
  ASN1_ENUMERATED* mode;
  ASN1_UTF8STRING* profile_name;
} DiceExtensionAsn1;

// clang-format off
ASN1_SEQUENCE(DiceExtensionAsn1) = {
    ASN1_EXP_OPT(DiceExtensionAsn1, code_hash, ASN1_OCTET_STRING, 0),
    ASN1_EXP_OPT(DiceExtensionAsn1, code_descriptor, ASN1_OCTET_STRING, 1),
    ASN1_EXP_OPT(DiceExtensionAsn1, config_hash, ASN1_OCTET_STRING, 2),
    ASN1_EXP_OPT(DiceExtensionAsn1, config_descriptor, ASN1_OCTET_STRING, 3),
    ASN1_EXP_OPT(DiceExtensionAsn1, authority_hash, ASN1_OCTET_STRING, 4),
    ASN1_EXP_OPT(DiceExtensionAsn1, authority_descriptor, ASN1_OCTET_STRING, 5),
    ASN1_EXP_OPT(DiceExtensionAsn1, mode, ASN1_ENUMERATED, 6),
    ASN1_EXP_OPT(DiceExtensionAsn1, profile_name, ASN1_UTF8STRING, 7),
} ASN1_SEQUENCE_END(DiceExtensionAsn1)
DECLARE_ASN1_FUNCTIONS(DiceExtensionAsn1)
IMPLEMENT_ASN1_FUNCTIONS(DiceExtensionAsn1)
// clang-format on

#if DICE_PUBLIC_KEY_BUFFER_SIZE != 1952
#error "ML-DSA-65 needs 1952 bytes to store the public key."
#endif
#if DICE_PRIVATE_KEY_BUFFER_SIZE != 32
#error \
    "This ML-DSA-65 implementation uses 32 bytes from seed for the private key."
#endif
#if DICE_SIGNATURE_BUFFER_SIZE != 3309
#error "ML-DSA-65 needs 3309 bytes to store the signature."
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

static DiceResult ImportRawPublicKey(
    const uint8_t public_key[DICE_PUBLIC_KEY_BUFFER_SIZE], EVP_PKEY** key) {
  if (public_key == NULL || key == NULL) {
    return kDiceResultInvalidInput;
  }
  *key = NULL;

  DiceResult result = kDiceResultPlatformError;
  EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(NULL, "ML-DSA-65", NULL);
  if (ctx == NULL) {
    return result;
  }
  if (EVP_PKEY_fromdata_init(ctx) != 1) {
    goto out;
  }

  OSSL_PARAM params[] = {
      OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_PUB_KEY,
                                        ConstDataToOsslParamData(public_key),
                                        DICE_PUBLIC_KEY_BUFFER_SIZE),
      OSSL_PARAM_construct_end(),
  };
  if (EVP_PKEY_fromdata(ctx, key, EVP_PKEY_PUBLIC_KEY, params) != 1) {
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

static DiceResult AddStandardFields(X509* x509,
                                    const uint8_t subject_id[DICE_ID_SIZE],
                                    const uint8_t authority_id[DICE_ID_SIZE]) {
  if (x509 == NULL || subject_id == NULL || authority_id == NULL) {
    return kDiceResultInvalidInput;
  }

  DiceResult result = kDiceResultPlatformError;
  ASN1_INTEGER* serial = NULL;
  BIGNUM* serial_bn = NULL;
  X509_NAME* issuer_name = NULL;
  X509_NAME* subject_name = NULL;
  ASN1_TIME* not_before = NULL;
  ASN1_TIME* not_after = NULL;

  serial = ASN1_INTEGER_new();
  issuer_name = X509_NAME_new();
  subject_name = X509_NAME_new();
  not_before = ASN1_TIME_new();
  not_after = ASN1_TIME_new();
  if (serial == NULL || issuer_name == NULL || subject_name == NULL ||
      not_before == NULL || not_after == NULL) {
    goto out;
  }

  if (X509_set_version(x509, 2) != 1) {
    goto out;
  }

  serial_bn = BN_bin2bn(subject_id, DICE_ID_SIZE, NULL);
  if (serial_bn == NULL || BN_to_ASN1_INTEGER(serial_bn, serial) == NULL ||
      X509_set_serialNumber(x509, serial) != 1) {
    goto out;
  }

  uint8_t id_hex[2 * DICE_ID_SIZE];
  DiceHexEncode(authority_id, DICE_ID_SIZE, id_hex, sizeof(id_hex));
  if (X509_NAME_add_entry_by_NID(issuer_name, NID_serialNumber, MBSTRING_UTF8,
                                 id_hex, sizeof(id_hex), -1, 0) != 1 ||
      X509_set_issuer_name(x509, issuer_name) != 1) {
    goto out;
  }

  DiceHexEncode(subject_id, DICE_ID_SIZE, id_hex, sizeof(id_hex));
  if (X509_NAME_add_entry_by_NID(subject_name, NID_serialNumber, MBSTRING_UTF8,
                                 id_hex, sizeof(id_hex), -1, 0) != 1 ||
      X509_set_subject_name(x509, subject_name) != 1) {
    goto out;
  }

  if (ASN1_TIME_set_string(not_before, "20180322235959Z") != 1 ||
      X509_set_notBefore(x509, not_before) != 1) {
    goto out;
  }
  if (ASN1_TIME_set_string(not_after, "99991231235959Z") != 1 ||
      X509_set_notAfter(x509, not_after) != 1) {
    goto out;
  }

  result = kDiceResultOk;

out:
  ASN1_TIME_free(not_after);
  ASN1_TIME_free(not_before);
  X509_NAME_free(subject_name);
  X509_NAME_free(issuer_name);
  BN_free(serial_bn);
  ASN1_INTEGER_free(serial);
  return result;
}

static DiceResult AddRawExtension(X509* x509, int nid, int critical,
                                  const uint8_t* der, size_t der_size) {
  DiceResult result = kDiceResultPlatformError;
  ASN1_OCTET_STRING* octets = ASN1_OCTET_STRING_new();
  X509_EXTENSION* extension = NULL;
  if (octets == NULL ||
      ASN1_OCTET_STRING_set(octets, der, (int)der_size) != 1) {
    goto out;
  }
  extension = X509_EXTENSION_create_by_NID(NULL, nid, critical, octets);
  if (extension == NULL || X509_add_ext(x509, extension, -1) != 1) {
    goto out;
  }
  result = kDiceResultOk;

out:
  X509_EXTENSION_free(extension);
  ASN1_OCTET_STRING_free(octets);
  return result;
}

static DiceResult AddStandardExtensions(
    X509* x509, const uint8_t subject_id[DICE_ID_SIZE],
    const uint8_t authority_id[DICE_ID_SIZE]) {
  if (x509 == NULL || subject_id == NULL || authority_id == NULL) {
    return kDiceResultInvalidInput;
  }

  uint8_t authority_key_id[2 + 2 + DICE_ID_SIZE] = {
      0x30, 0x16, 0x80, 0x14,
  };
  memcpy(&authority_key_id[4], authority_id, DICE_ID_SIZE);
  DiceResult result =
      AddRawExtension(x509, NID_authority_key_identifier, /*critical=*/0,
                      authority_key_id, sizeof(authority_key_id));
  if (result != kDiceResultOk) {
    return result;
  }

  uint8_t subject_key_id[2 + DICE_ID_SIZE] = {0x04, 0x14};
  memcpy(&subject_key_id[2], subject_id, DICE_ID_SIZE);
  result = AddRawExtension(x509, NID_subject_key_identifier, /*critical=*/0,
                           subject_key_id, sizeof(subject_key_id));
  if (result != kDiceResultOk) {
    return result;
  }

  X509_EXTENSION* key_usage = X509V3_EXT_conf_nid(
      NULL, NULL, NID_key_usage, "critical,keyCertSign");
  if (key_usage == NULL || X509_add_ext(x509, key_usage, -1) != 1) {
    X509_EXTENSION_free(key_usage);
    return kDiceResultPlatformError;
  }
  X509_EXTENSION_free(key_usage);

  X509_EXTENSION* basic_constraints = X509V3_EXT_conf_nid(
      NULL, NULL, NID_basic_constraints, "critical,CA:TRUE");
  if (basic_constraints == NULL ||
      X509_add_ext(x509, basic_constraints, -1) != 1) {
    X509_EXTENSION_free(basic_constraints);
    return kDiceResultPlatformError;
  }
  X509_EXTENSION_free(basic_constraints);

  return kDiceResultOk;
}

static DiceResult GetDiceExtensionData(const DiceInputValues* input_values,
                                       size_t buffer_size, uint8_t* buffer,
                                       size_t* actual_size) {
  if (input_values == NULL || actual_size == NULL ||
      (buffer == NULL && buffer_size != 0)) {
    return kDiceResultInvalidInput;
  }

  DiceResult result = kDiceResultPlatformError;
  DiceExtensionAsn1* asn1 = DiceExtensionAsn1_new();
  if (asn1 == NULL) {
    return result;
  }

  asn1->code_hash = ASN1_OCTET_STRING_new();
  asn1->config_descriptor = ASN1_OCTET_STRING_new();
  asn1->authority_hash = ASN1_OCTET_STRING_new();
  asn1->mode = ASN1_ENUMERATED_new();
  if (asn1->code_hash == NULL || asn1->config_descriptor == NULL ||
      asn1->authority_hash == NULL || asn1->mode == NULL) {
    goto out;
  }

  if (ASN1_OCTET_STRING_set(asn1->code_hash, input_values->code_hash,
                            DICE_HASH_SIZE) != 1) {
    goto out;
  }
  if (input_values->code_descriptor_size > 0) {
    asn1->code_descriptor = ASN1_OCTET_STRING_new();
    if (asn1->code_descriptor == NULL ||
        ASN1_OCTET_STRING_set(asn1->code_descriptor,
                              input_values->code_descriptor,
                              input_values->code_descriptor_size) != 1) {
      goto out;
    }
  }

  if (input_values->config_type == kDiceConfigTypeDescriptor) {
    uint8_t hash[DICE_HASH_SIZE];
    asn1->config_hash = ASN1_OCTET_STRING_new();
    if (asn1->config_hash == NULL ||
        SHA512(input_values->config_descriptor,
               input_values->config_descriptor_size, hash) == NULL ||
        ASN1_OCTET_STRING_set(asn1->config_hash, hash, DICE_HASH_SIZE) != 1 ||
        ASN1_OCTET_STRING_set(asn1->config_descriptor,
                              input_values->config_descriptor,
                              input_values->config_descriptor_size) != 1) {
      goto out;
    }
  } else if (input_values->config_type == kDiceConfigTypeInline) {
    if (ASN1_OCTET_STRING_set(asn1->config_descriptor,
                              input_values->config_value,
                              DICE_INLINE_CONFIG_SIZE) != 1) {
      goto out;
    }
  } else {
    result = kDiceResultInvalidInput;
    goto out;
  }

  if (ASN1_OCTET_STRING_set(asn1->authority_hash, input_values->authority_hash,
                            DICE_HASH_SIZE) != 1) {
    goto out;
  }
  if (input_values->authority_descriptor_size > 0) {
    asn1->authority_descriptor = ASN1_OCTET_STRING_new();
    if (asn1->authority_descriptor == NULL ||
        ASN1_OCTET_STRING_set(asn1->authority_descriptor,
                              input_values->authority_descriptor,
                              input_values->authority_descriptor_size) != 1) {
      goto out;
    }
  }

  if (ASN1_ENUMERATED_set(asn1->mode, input_values->mode) != 1) {
    goto out;
  }
  if (DICE_PROFILE_NAME) {
    asn1->profile_name = ASN1_UTF8STRING_new();
    if (asn1->profile_name == NULL ||
        ASN1_STRING_set(asn1->profile_name, DICE_PROFILE_NAME,
                        strlen(DICE_PROFILE_NAME)) != 1) {
      goto out;
    }
  }

  int encoded_size = i2d_DiceExtensionAsn1(asn1, NULL);
  if (encoded_size < 0) {
    goto out;
  }
  *actual_size = (size_t)encoded_size;
  if (buffer_size < *actual_size) {
    result = kDiceResultBufferTooSmall;
    goto out;
  }
  uint8_t* out_pos = buffer;
  if (i2d_DiceExtensionAsn1(asn1, &out_pos) != encoded_size) {
    goto out;
  }
  result = kDiceResultOk;

out:
  DiceExtensionAsn1_free(asn1);
  return result;
}

static DiceResult AddDiceExtension(const DiceInputValues* input_values,
                                   X509* x509) {
  if (input_values == NULL || x509 == NULL) {
    return kDiceResultInvalidInput;
  }

  static const char kDiceExtensionOid[] = "1.3.6.1.4.1.11129.2.1.24";
  DiceResult result = kDiceResultPlatformError;
  ASN1_OBJECT* oid = NULL;
  ASN1_OCTET_STRING* octets = NULL;
  X509_EXTENSION* extension = NULL;

  uint8_t extension_buffer[DICE_MAX_EXTENSION_SIZE];
  size_t extension_size = 0;
  result = GetDiceExtensionData(input_values, sizeof(extension_buffer),
                                extension_buffer, &extension_size);
  if (result != kDiceResultOk) {
    goto out;
  }

  oid = OBJ_txt2obj(kDiceExtensionOid, 1);
  octets = ASN1_OCTET_STRING_new();
  if (oid == NULL || octets == NULL ||
      ASN1_OCTET_STRING_set(octets, extension_buffer,
                            (int)extension_size) != 1) {
    result = kDiceResultPlatformError;
    goto out;
  }
  extension = X509_EXTENSION_create_by_OBJ(NULL, oid, /*crit=*/1, octets);
  if (extension == NULL || X509_add_ext(x509, extension, -1) != 1) {
    result = kDiceResultPlatformError;
    goto out;
  }
  result = kDiceResultOk;

out:
  X509_EXTENSION_free(extension);
  ASN1_OCTET_STRING_free(octets);
  ASN1_OBJECT_free(oid);
  return result;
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

DiceResult DiceOpenSslMldsa65GetDiceExtensionDataForTesting(
    const DiceInputValues* input_values, size_t buffer_size, uint8_t* buffer,
    size_t* actual_size) {
  return GetDiceExtensionData(input_values, buffer_size, buffer, actual_size);
}

DiceResult DiceOpenSslMldsa65AddStandardFieldsForTesting(
    X509* x509, const uint8_t subject_id[DICE_ID_SIZE],
    const uint8_t authority_id[DICE_ID_SIZE]) {
  return AddStandardFields(x509, subject_id, authority_id);
}

DiceResult DiceOpenSslMldsa65AddStandardExtensionsForTesting(
    X509* x509, const uint8_t subject_id[DICE_ID_SIZE],
    const uint8_t authority_id[DICE_ID_SIZE]) {
  return AddStandardExtensions(x509, subject_id, authority_id);
}

DiceResult DiceOpenSslMldsa65AddDiceExtensionForTesting(
    const DiceInputValues* input_values, X509* x509) {
  return AddDiceExtension(input_values, x509);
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

DiceResult DiceKeypairFromSeed(
    void* context, DicePrincipal principal,
    const uint8_t seed[DICE_PRIVATE_KEY_SEED_SIZE],
    uint8_t public_key[DICE_PUBLIC_KEY_BUFFER_SIZE],
    uint8_t private_key[DICE_PRIVATE_KEY_BUFFER_SIZE]) {
  (void)context;
  (void)principal;
  if (seed == NULL || public_key == NULL || private_key == NULL) {
    return kDiceResultInvalidInput;
  }

  EVP_PKEY* key = NULL;
  DiceResult result = SetupKeyPair(seed, &key);
  if (result != kDiceResultOk) {
    return result;
  }

  size_t public_key_size = 0;
  result = GetRawPublicKey(key, public_key, &public_key_size);
  if (result == kDiceResultOk) {
    memcpy(private_key, seed, DICE_PRIVATE_KEY_BUFFER_SIZE);
  }

  EVP_PKEY_free(key);
  return result;
}

DiceResult DiceSign(void* context, const uint8_t* message, size_t message_size,
                    const uint8_t private_key[DICE_PRIVATE_KEY_BUFFER_SIZE],
                    uint8_t signature[DICE_SIGNATURE_BUFFER_SIZE]) {
  (void)context;
  if ((message == NULL && message_size != 0) || private_key == NULL ||
      signature == NULL) {
    return kDiceResultInvalidInput;
  }

  DiceResult result = kDiceResultPlatformError;
  EVP_PKEY* key = NULL;
  EVP_MD_CTX* sign_ctx = NULL;

  result = SetupKeyPair(private_key, &key);
  if (result != kDiceResultOk) {
    goto out;
  }
  sign_ctx = EVP_MD_CTX_new();
  if (sign_ctx == NULL) {
    result = kDiceResultPlatformError;
    goto out;
  }
  if (EVP_DigestSignInit(sign_ctx, NULL, NULL, NULL, key) != 1) {
    result = kDiceResultPlatformError;
    goto out;
  }

  size_t signature_size = DICE_SIGNATURE_BUFFER_SIZE;
  if (EVP_DigestSign(sign_ctx, signature, &signature_size, message,
                     message_size) != 1 ||
      signature_size != DICE_SIGNATURE_BUFFER_SIZE) {
    result = kDiceResultPlatformError;
    goto out;
  }

  result = kDiceResultOk;

out:
  EVP_MD_CTX_free(sign_ctx);
  EVP_PKEY_free(key);
  return result;
}

DiceResult DiceVerify(void* context, const uint8_t* message,
                      size_t message_size,
                      const uint8_t signature[DICE_SIGNATURE_BUFFER_SIZE],
                      const uint8_t public_key[DICE_PUBLIC_KEY_BUFFER_SIZE]) {
  (void)context;
  if ((message == NULL && message_size != 0) || signature == NULL ||
      public_key == NULL) {
    return kDiceResultInvalidInput;
  }

  DiceResult result = kDiceResultPlatformError;
  EVP_PKEY* key = NULL;
  EVP_MD_CTX* verify_ctx = NULL;

  result = ImportRawPublicKey(public_key, &key);
  if (result != kDiceResultOk) {
    goto out;
  }
  verify_ctx = EVP_MD_CTX_new();
  if (verify_ctx == NULL) {
    result = kDiceResultPlatformError;
    goto out;
  }
  if (EVP_DigestVerifyInit(verify_ctx, NULL, NULL, NULL, key) != 1) {
    result = kDiceResultPlatformError;
    goto out;
  }
  if (EVP_DigestVerify(verify_ctx, signature, DICE_SIGNATURE_BUFFER_SIZE,
                       message, message_size) != 1) {
    result = kDiceResultPlatformError;
    goto out;
  }

  result = kDiceResultOk;

out:
  EVP_MD_CTX_free(verify_ctx);
  EVP_PKEY_free(key);
  return result;
}

DiceResult DiceGenerateCertificate(
    void* context,
    const uint8_t subject_private_key_seed[DICE_PRIVATE_KEY_SEED_SIZE],
    const uint8_t authority_private_key_seed[DICE_PRIVATE_KEY_SEED_SIZE],
    const DiceInputValues* input_values, size_t certificate_buffer_size,
    uint8_t* certificate, size_t* certificate_actual_size) {
  if (subject_private_key_seed == NULL || authority_private_key_seed == NULL ||
      input_values == NULL || certificate_actual_size == NULL ||
      (certificate == NULL && certificate_buffer_size != 0)) {
    return kDiceResultInvalidInput;
  }

  DiceResult result = kDiceResultPlatformError;
  EVP_PKEY* authority_key = NULL;
  EVP_PKEY* subject_key = NULL;
  X509* x509 = NULL;

  result = SetupKeyPair(authority_private_key_seed, &authority_key);
  if (result != kDiceResultOk) {
    goto out;
  }
  uint8_t authority_id[DICE_ID_SIZE] = {0};
  result = GetIdFromKey(context, authority_key, authority_id);
  if (result != kDiceResultOk) {
    goto out;
  }

  result = SetupKeyPair(subject_private_key_seed, &subject_key);
  if (result != kDiceResultOk) {
    goto out;
  }
  uint8_t subject_id[DICE_ID_SIZE] = {0};
  result = GetIdFromKey(context, subject_key, subject_id);
  if (result != kDiceResultOk) {
    goto out;
  }

  x509 = X509_new();
  if (x509 == NULL) {
    result = kDiceResultPlatformError;
    goto out;
  }

  if (X509_set_pubkey(x509, subject_key) != 1) {
    result = kDiceResultPlatformError;
    goto out;
  }

  result = AddStandardFields(x509, subject_id, authority_id);
  if (result != kDiceResultOk) {
    goto out;
  }
  result = AddStandardExtensions(x509, subject_id, authority_id);
  if (result != kDiceResultOk) {
    goto out;
  }
  result = AddDiceExtension(input_values, x509);
  if (result != kDiceResultOk) {
    goto out;
  }

  if (X509_sign(x509, authority_key, NULL) <= 0) {
    result = kDiceResultPlatformError;
    goto out;
  }

  int encoded_size = i2d_X509(x509, NULL);
  if (encoded_size < 0) {
    result = kDiceResultPlatformError;
    goto out;
  }
  *certificate_actual_size = (size_t)encoded_size;
  if (certificate_buffer_size < *certificate_actual_size) {
    result = kDiceResultBufferTooSmall;
    goto out;
  }

  uint8_t* out_pos = certificate;
  if (i2d_X509(x509, &out_pos) != encoded_size) {
    result = kDiceResultPlatformError;
    goto out;
  }
  result = kDiceResultOk;

out:
  X509_free(x509);
  EVP_PKEY_free(subject_key);
  EVP_PKEY_free(authority_key);
  return result;
}
