# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Tests for the AES keyring."""

import json
import os
from io import BytesIO

import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_wrap
from cryptography.hazmat.primitives.padding import PKCS7

from s3_encryption.exceptions import S3EncryptionClientError
from s3_encryption.materials import AesKeyring
from s3_encryption.materials.crypto_materials_manager import DefaultCryptoMaterialsManager
from s3_encryption.materials.encrypted_data_key import EncryptedDataKey
from s3_encryption.materials.keyring import S3Keyring
from s3_encryption.materials.materials import (
    AlgorithmSuite,
    CommitmentPolicy,
    DecryptionMaterials,
    EncryptionMaterials,
)
from s3_encryption.pipelines import GetEncryptedObjectPipeline, PutEncryptedObjectPipeline

GCM = AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF
KC_GCM = AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY
CBC = AlgorithmSuite.ALG_AES_256_CBC_IV16_NO_KDF


def _edk(key_provider_info, ciphertext):
    return EncryptedDataKey(
        key_provider_id=b"S3Keyring",
        key_provider_info=key_provider_info,
        encrypted_data_key=ciphertext,
    )


def _dec_materials(edk, algorithm_suite=GCM, materials_description=None):
    return DecryptionMaterials(
        encrypted_data_keys=[edk],
        algorithm_suite=algorithm_suite,
        materials_description=materials_description or {},
    )


def _aes_ecb_encrypt(key, data):
    padder = PKCS7(128).padder()
    padded = padder.update(data) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # noqa: S305
    return encryptor.update(padded) + encryptor.finalize()


class TestInitialization:
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##= type=test
    ##% On initialization, the caller MUST provide an AES wrapping key.
    def test_wrapping_key_is_required(self):
        with pytest.raises(TypeError):
            AesKeyring()  # pylint: disable=no-value-for-parameter

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##= type=test
    ##% If the caller provides a null wrapping key, the AesKeyring MUST throw an exception.
    # Local only: every test server builds the key from the aesKey bytes, so none can send None.
    def test_none_wrapping_key_throws(self):
        with pytest.raises(S3EncryptionClientError, match="cannot be None"):
            AesKeyring(None)

    # Local only: the test server model sends the key as bytes, so it cannot send another type.
    def test_non_bytes_wrapping_key_throws(self):
        with pytest.raises(S3EncryptionClientError, match="must be bytes"):
            AesKeyring("a" * 32)

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##= type=test
    ##% The wrapping key MUST contain 128, 192, or 256 bits of key material.
    @pytest.mark.parametrize("length", [16, 24, 32])
    def test_valid_key_lengths(self, length):
        key = os.urandom(length)
        keyring = AesKeyring(key)
        materials = keyring.on_encrypt(EncryptionMaterials(encryption_algorithm=GCM))
        edk = materials.encrypted_data_key
        decrypted = keyring.on_decrypt(_dec_materials(edk))
        assert decrypted.plaintext_data_key == materials.plaintext_data_key

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##= type=test
    ##% If the wrapping key has any other length, the AesKeyring MUST throw an exception.
    @pytest.mark.parametrize("length", [0, 15, 17, 31, 33, 64])
    def test_invalid_key_lengths_throw(self, length):
        with pytest.raises(S3EncryptionClientError, match="128, 192, or 256 bits"):
            AesKeyring(os.urandom(length))

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##= type=test
    ##% On initialization, the caller MAY provide a Materials Description, a map of string keys to string values which describes the wrapping key.
    # Local only: the test server model sends a map of strings, so it cannot send a bad one.
    def test_materials_description_must_map_strings_to_strings(self):
        AesKeyring(os.urandom(32), materials_description={"version": "1"})
        with pytest.raises(S3EncryptionClientError, match="must be strings"):
            AesKeyring(os.urandom(32), materials_description={"version": 1})
        with pytest.raises(S3EncryptionClientError, match="must be a dictionary"):
            AesKeyring(os.urandom(32), materials_description=[("version", "1")])

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##= type=test
    ##% If the caller does not provide the option to enable legacy wrapping algorithms, legacy wrapping algorithms MUST be disabled.
    def test_legacy_wrapping_algorithms_disabled_by_default(self):
        key = os.urandom(32)
        edk = _edk("AESWrap", aes_key_wrap(key, os.urandom(32)))
        with pytest.raises(S3EncryptionClientError, match="Enable legacy wrapping algorithms"):
            AesKeyring(key).on_decrypt(_dec_materials(edk))

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#decryption-key-selection
    ##= type=test
    ##% Each additional decryption key MUST satisfy the wrapping-key requirements defined in [Initialization](#initialization).
    def test_invalid_additional_decryption_key_throws(self):
        with pytest.raises(S3EncryptionClientError, match="128, 192, or 256 bits"):
            AesKeyring(os.urandom(32), additional_decryption_keys=[({"v": "1"}, os.urandom(20))])
        with pytest.raises(S3EncryptionClientError, match="cannot be None"):
            AesKeyring(os.urandom(32), additional_decryption_keys=[({"v": "1"}, None)])


class TestOnEncrypt:
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% - The Key Provider ID MUST be "S3Keyring".
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% - The Key Provider Info MUST be "AES/GCM".
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#supported-wrapping-algorithms
    ##= type=test
    ##% The AesKeyring MUST encrypt with AES/GCM.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#interface
    ##= type=test
    ##% The AesKeyring MUST implement the [Keyring interface](keyrings.md#interface) and include the behavior described in the [S3 Keyring](s3-keyring.md).
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% The AesKeyring MUST implement the OnEncrypt operation.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% If AES-GCM encryption succeeds, OnEncrypt MUST add an [encrypted data key](../structures.md#encrypted-data-key) to the output encryption materials.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#supported-wrapping-algorithms
    ##= type=test
    ##% The AesKeyring MUST NOT encrypt with AESWrap.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#supported-wrapping-algorithms
    ##= type=test
    ##% The AesKeyring MUST NOT encrypt with AES.
    def test_encrypted_data_key_fields(self):
        keyring = AesKeyring(os.urandom(32))
        assert isinstance(keyring, S3Keyring)
        materials = keyring.on_encrypt(EncryptionMaterials())
        assert materials.encrypted_data_key.key_provider_id == b"S3Keyring"
        assert materials.encrypted_data_key.key_provider_info == "AES/GCM"

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% OnEncrypt MUST encrypt the plaintext data key using AES-GCM.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% - The cipher key MUST be the configured wrapping key.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% - The authentication tag length MUST be 128 bits.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% - The plaintext MUST be the plaintext data key in the encryption materials.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% - The AAD MUST be the UTF-8 encoding of the content-cipher identifier defined by the algorithm suite in the encryption materials.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% - The Ciphertext MUST be a single byte sequence formed by concatenating, in order, the bytes representing the IV, the AES-GCM ciphertext, and the authentication tag.
    @pytest.mark.parametrize(("suite", "aad"), [(GCM, b"AES/GCM/NoPadding"), (KC_GCM, b"115")])
    def test_ciphertext_is_iv_then_aes_gcm_of_data_key(self, suite, aad):
        key = os.urandom(32)
        data_key = os.urandom(32)
        materials = AesKeyring(key).on_encrypt(
            EncryptionMaterials(encryption_algorithm=suite, plaintext_data_key=data_key)
        )
        ciphertext = materials.encrypted_data_key.encrypted_data_key
        # 12-byte IV, 32-byte encrypted data key, 16-byte tag.
        assert len(ciphertext) == 60
        assert AESGCM(key).decrypt(ciphertext[:12], ciphertext[12:], aad) == data_key

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% - The IV MUST be a fresh 12-byte value generated by a cryptographically secure random number generator for each data key encryption.
    def test_iv_differs_per_encryption(self):
        keyring = AesKeyring(os.urandom(32))
        data_key = os.urandom(32)
        ivs = {
            keyring.on_encrypt(
                EncryptionMaterials(plaintext_data_key=data_key)
            ).encrypted_data_key.encrypted_data_key[:12]
            for _ in range(8)
        }
        assert len(ivs) == 8

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% If the input encryption materials do not contain a plaintext data key, OnEncrypt MUST generate one using a cryptographically secure random number generator.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% The generated plaintext data key MUST have the data-key length specified by the algorithm suite in the encryption materials.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% OnEncrypt MUST return the output EncryptionMaterials containing the plaintext data key and encrypted data key.
    def test_generates_data_key_when_absent(self):
        keyring = AesKeyring(os.urandom(32))
        first = keyring.on_encrypt(EncryptionMaterials(encryption_algorithm=GCM))
        second = keyring.on_encrypt(EncryptionMaterials(encryption_algorithm=GCM))
        assert len(first.plaintext_data_key) == GCM.data_key_length_bytes
        assert first.plaintext_data_key != second.plaintext_data_key
        assert first.encrypted_data_key is not None

    def test_keeps_given_data_key(self):
        data_key = os.urandom(32)
        materials = AesKeyring(os.urandom(32)).on_encrypt(
            EncryptionMaterials(plaintext_data_key=data_key)
        )
        assert materials.plaintext_data_key == data_key

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% If the input encryption materials contain a non-empty encryption context, OnEncrypt SHOULD throw an exception.
    def test_non_empty_encryption_context_throws(self):
        with pytest.raises(S3EncryptionClientError, match="does not use the encryption context"):
            AesKeyring(os.urandom(32)).on_encrypt(
                EncryptionMaterials(encryption_context={"purpose": "test"})
            )

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% If a non-empty Materials Description was provided on initialization, OnEncrypt MUST set it on the [encryption materials](../structures.md#encryption-materials).
    def test_sets_materials_description(self):
        materials = AesKeyring(os.urandom(32), materials_description={"version": "2"}).on_encrypt(
            EncryptionMaterials()
        )
        assert materials.materials_description == {"version": "2"}
        assert (
            AesKeyring(os.urandom(32)).on_encrypt(EncryptionMaterials()).materials_description == {}
        )

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
    ##= type=test
    ##% If AES-GCM encryption does not succeed, OnEncrypt MUST throw an exception.
    # Local only: the client always gives the keyring a bytes data key, so AES-GCM never fails.
    def test_encryption_failure_throws(self):
        with pytest.raises(S3EncryptionClientError, match="Failed to encrypt the data key"):
            AesKeyring(os.urandom(32)).on_encrypt(EncryptionMaterials(plaintext_data_key="text"))


class TestOnDecrypt:
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#supported-wrapping-algorithms
    ##= type=test
    ##% The AesKeyring MUST support decryption using AES/GCM.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes-gcm
    ##= type=test
    ##% When AES/GCM is selected, OnDecrypt MUST decrypt the [encrypted data key ciphertext](../structures.md#ciphertext) using AES-GCM.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes-gcm
    ##= type=test
    ##% - The IV MUST be the first 12 bytes of the encrypted data key ciphertext.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes-gcm
    ##= type=test
    ##% - The ciphertext and authentication tag MUST be the remaining bytes of the encrypted data key ciphertext.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes-gcm
    ##= type=test
    ##% - The AAD MUST be the UTF-8 encoding of the content-cipher identifier defined by the algorithm suite in the [decryption materials](../structures.md#decryption-materials).
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#ondecrypt
    ##= type=test
    ##% If decryption succeeds, OnDecrypt MUST set the resulting plaintext data key on the output DecryptionMaterials and return the output DecryptionMaterials.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#ondecrypt
    ##= type=test
    ##% The AesKeyring MUST implement the OnDecrypt operation.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes-gcm
    ##= type=test
    ##% - The authentication tag length MUST be 128 bits.
    @pytest.mark.parametrize(("suite", "aad"), [(GCM, b"AES/GCM/NoPadding"), (KC_GCM, b"115")])
    def test_decrypts_aes_gcm(self, suite, aad):
        key = os.urandom(32)
        data_key = os.urandom(32)
        iv = os.urandom(12)
        edk = _edk("AES/GCM", iv + AESGCM(key).encrypt(iv, data_key, aad))
        result = AesKeyring(key).on_decrypt(_dec_materials(edk, suite))
        assert result.plaintext_data_key == data_key

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes-gcm
    ##= type=test
    ##% OnDecrypt MUST verify the AES-GCM authentication tag before setting the plaintext data key.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#ondecrypt
    ##= type=test
    ##% If decryption fails, OnDecrypt MUST throw an exception and MUST NOT set the plaintext data key.
    def test_tampered_tag_throws_and_sets_no_data_key(self):
        keyring = AesKeyring(os.urandom(32))
        ciphertext = bytearray(
            keyring.on_encrypt(EncryptionMaterials()).encrypted_data_key.encrypted_data_key
        )
        ciphertext[-1] ^= 1
        materials = _dec_materials(_edk("AES/GCM", bytes(ciphertext)), KC_GCM)
        with pytest.raises(S3EncryptionClientError, match="Failed to decrypt"):
            keyring.on_decrypt(materials)
        assert materials.plaintext_data_key is None

    def test_wrong_algorithm_suite_fails(self):
        keyring = AesKeyring(os.urandom(32))
        edk = keyring.on_encrypt(
            EncryptionMaterials(encryption_algorithm=KC_GCM)
        ).encrypted_data_key
        with pytest.raises(S3EncryptionClientError, match="Failed to decrypt"):
            keyring.on_decrypt(_dec_materials(edk, GCM))

    # Local only: the client always sets the algorithm suite before it calls OnDecrypt.
    def test_missing_algorithm_suite_throws(self):
        keyring = AesKeyring(os.urandom(32))
        edk = keyring.on_encrypt(EncryptionMaterials()).encrypted_data_key
        with pytest.raises(S3EncryptionClientError, match="No algorithm suite"):
            keyring.on_decrypt(_dec_materials(edk, None))

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes-gcm
    ##= type=test
    ##% - The cipher key MUST be the selected decryption key.
    def test_wrong_key_fails(self):
        edk = AesKeyring(os.urandom(32)).on_encrypt(EncryptionMaterials()).encrypted_data_key
        with pytest.raises(S3EncryptionClientError, match="Failed to decrypt"):
            AesKeyring(os.urandom(32)).on_decrypt(_dec_materials(edk, KC_GCM))

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#ondecrypt
    ##= type=test
    ##% The AesKeyring MUST choose the wrapping algorithm from the Key Provider Info of the Encrypted Data Key, using the table in [Supported Wrapping Algorithms](#supported-wrapping-algorithms).
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#ondecrypt
    ##= type=test
    ##% If the Key Provider Info is not "AES/GCM", "AESWrap", or "AES", OnDecrypt MUST throw an exception.
    @pytest.mark.parametrize(
        "key_provider_info", ["kms+context", "kms", "RSA-OAEP-SHA1", "aes/gcm"]
    )
    def test_unknown_key_provider_info_throws(self, key_provider_info):
        keyring = AesKeyring(os.urandom(32), enable_legacy_wrapping_algorithms=True)
        with pytest.raises(S3EncryptionClientError, match="is not a valid key wrapping algorithm"):
            keyring.on_decrypt(_dec_materials(_edk(key_provider_info, os.urandom(60))))

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#ondecrypt
    ##= type=test
    ##% If decryption using AESWrap is attempted while legacy wrapping algorithms are not enabled, OnDecrypt MUST throw an exception.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#ondecrypt
    ##= type=test
    ##% If decryption using AES is attempted while legacy wrapping algorithms are not enabled, OnDecrypt MUST throw an exception.
    def test_legacy_algorithms_need_the_option(self):
        key = os.urandom(32)
        data_key = os.urandom(32)
        keyring = AesKeyring(key, enable_legacy_wrapping_algorithms=False)
        for edk in (
            _edk("AESWrap", aes_key_wrap(key, data_key)),
            _edk("AES", _aes_ecb_encrypt(key, data_key)),
        ):
            with pytest.raises(S3EncryptionClientError, match="Enable legacy wrapping algorithms"):
                keyring.on_decrypt(_dec_materials(edk, CBC))

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#supported-wrapping-algorithms
    ##= type=test
    ##% The AesKeyring MUST support decryption using AESWrap.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#aeswrap
    ##= type=test
    ##% When AESWrap is selected, OnDecrypt MUST unwrap the [encrypted data key ciphertext](../structures.md#ciphertext) using the AES Key Wrap algorithm defined in [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394) with the selected decryption key.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##= type=test
    ##% On initialization, the caller MAY provide the option to enable legacy wrapping algorithms.
    def test_decrypts_aes_wrap_rfc3394_vector(self):
        # RFC 3394 section 4.6: wrap 256 bits of key data with a 256-bit KEK.
        kek = bytes.fromhex("000102030405060708090A0B0C0D0E0F101112131415161718191A1B1C1D1E1F")
        key_data = bytes.fromhex("00112233445566778899AABBCCDDEEFF000102030405060708090A0B0C0D0E0F")
        wrapped = bytes.fromhex(
            "28C9F404C4B810F4CBCCB35CFB87F8263F5786E2D80ED326CBC7F0E71A99F43BFB988B9B7A02DD21"
        )
        keyring = AesKeyring(kek, enable_legacy_wrapping_algorithms=True)
        result = keyring.on_decrypt(_dec_materials(_edk("AESWrap", wrapped), CBC))
        assert result.plaintext_data_key == key_data

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#supported-wrapping-algorithms
    ##= type=test
    ##% The AesKeyring MUST support decryption using AES.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes
    ##= type=test
    ##% When AES is selected, OnDecrypt MUST decrypt the [encrypted data key ciphertext](../structures.md#ciphertext) using AES in ECB mode with the selected decryption key and remove PKCS #7 padding with a 16-byte block size.
    def test_decrypts_aes_ecb(self):
        key = os.urandom(32)
        data_key = os.urandom(32)
        ciphertext = _aes_ecb_encrypt(key, data_key)
        # A 32-byte key gains one full 16-byte block of padding.
        assert len(ciphertext) == 48
        keyring = AesKeyring(key, enable_legacy_wrapping_algorithms=True)
        result = keyring.on_decrypt(_dec_materials(_edk("AES", ciphertext), CBC))
        assert result.plaintext_data_key == data_key

    def test_bad_aes_ecb_padding_throws(self):
        key = os.urandom(32)
        encryptor = Cipher(algorithms.AES(key), modes.ECB()).encryptor()  # noqa: S305
        # The last byte is 0x00, which is not valid PKCS #7 padding.
        ciphertext = encryptor.update(b"\x00" * 32) + encryptor.finalize()
        keyring = AesKeyring(key, enable_legacy_wrapping_algorithms=True)
        materials = _dec_materials(_edk("AES", ciphertext), CBC)
        with pytest.raises(S3EncryptionClientError, match="Failed to decrypt"):
            keyring.on_decrypt(materials)
        assert materials.plaintext_data_key is None


class TestDecryptionKeySelection:
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#decryption-key-selection
    ##= type=test
    ##% If additional decryption key material is configured and the Materials Description in the decryption materials exactly matches an entry, OnDecrypt MUST select the AES key associated with that entry.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##= type=test
    ##% The AesKeyring MAY support additional decryption key material, represented as a map from Materials Description to AES wrapping key.
    def test_selects_matching_additional_key(self):
        old_key = os.urandom(32)
        edk = AesKeyring(old_key, materials_description={"version": "1"}).on_encrypt(
            EncryptionMaterials()
        )
        keyring = AesKeyring(
            os.urandom(32),
            materials_description={"version": "2"},
            additional_decryption_keys=[({"version": "1"}, old_key)],
        )
        result = keyring.on_decrypt(
            _dec_materials(edk.encrypted_data_key, KC_GCM, {"version": "1"})
        )
        assert result.plaintext_data_key == edk.plaintext_data_key

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#decryption-key-selection
    ##= type=test
    ##% If no entry matches, or no additional decryption key material is configured, OnDecrypt MUST select the primary wrapping key.
    def test_selects_primary_key_when_no_entry_matches(self):
        key = os.urandom(32)
        keyring = AesKeyring(
            key,
            materials_description={"version": "2"},
            additional_decryption_keys=[({"version": "1"}, os.urandom(32))],
        )
        materials = keyring.on_encrypt(EncryptionMaterials())
        result = keyring.on_decrypt(
            _dec_materials(materials.encrypted_data_key, KC_GCM, {"version": "2"})
        )
        assert result.plaintext_data_key == materials.plaintext_data_key

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#decryption-key-selection
    ##= type=test
    ##% OnDecrypt SHOULD throw an exception if it selects the primary wrapping key and the Materials Description in the decryption materials does not match the one provided on initialization.
    @pytest.mark.parametrize("stored", [{}, {"version": "3"}, {"version": "2", "extra": "x"}])
    def test_mismatched_materials_description_throws(self, stored):
        keyring = AesKeyring(os.urandom(32), materials_description={"version": "2"})
        edk = keyring.on_encrypt(EncryptionMaterials()).encrypted_data_key
        materials = _dec_materials(edk, KC_GCM, stored)
        with pytest.raises(S3EncryptionClientError, match="does not match"):
            keyring.on_decrypt(materials)
        assert materials.plaintext_data_key is None

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#decryption-key-selection
    ##= type=test
    ##% Two Materials Descriptions MUST be considered a match if and only if they contain exactly the same keys and values, regardless of entry order.
    def test_match_ignores_entry_order(self):
        old_key = os.urandom(32)
        edk = AesKeyring(old_key).on_encrypt(EncryptionMaterials()).encrypted_data_key
        keyring = AesKeyring(
            os.urandom(32), additional_decryption_keys=[({"a": "1", "b": "2"}, old_key)]
        )
        result = keyring.on_decrypt(_dec_materials(edk, KC_GCM, {"b": "2", "a": "1"}))
        assert result.plaintext_data_key is not None
        with pytest.raises(S3EncryptionClientError, match="does not match"):
            keyring.on_decrypt(_dec_materials(edk, KC_GCM, {"a": "1", "b": "3"}))


class TestClientPipelines:
    """Round trips through the encrypt and decrypt pipelines with the AES keyring."""

    @staticmethod
    def _round_trip(encrypting, decrypting, suite):
        cmm = DefaultCryptoMaterialsManager(encrypting)
        ciphertext, metadata = PutEncryptedObjectPipeline(cmm, suite).encrypt(b"hello aes")
        policy = (
            CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT
            if suite is KC_GCM
            else CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT
        )
        response = {
            "Body": BytesIO(ciphertext),
            "Metadata": metadata,
            "ContentLength": len(ciphertext),
        }
        body = GetEncryptedObjectPipeline(
            DefaultCryptoMaterialsManager(decrypting), commitment_policy=policy
        ).decrypt(response, ".instruction", enable_delayed_authentication=False)
        return metadata, body.read()

    def test_v2_metadata_and_round_trip(self):
        keyring = AesKeyring(os.urandom(32), materials_description={"version": "1"})
        metadata, plaintext = self._round_trip(keyring, keyring, GCM)
        assert metadata["x-amz-wrap-alg"] == "AES/GCM"
        assert json.loads(metadata["x-amz-matdesc"]) == {"version": "1"}
        assert plaintext == b"hello aes"

    def test_v3_metadata_and_round_trip(self):
        keyring = AesKeyring(os.urandom(32), materials_description={"version": "1"})
        metadata, plaintext = self._round_trip(keyring, keyring, KC_GCM)
        assert metadata["x-amz-w"] == "02"
        assert json.loads(metadata["x-amz-m"]) == {"version": "1"}
        assert "x-amz-t" not in metadata
        assert plaintext == b"hello aes"

    def test_v3_without_materials_description_writes_no_matdesc(self):
        keyring = AesKeyring(os.urandom(32))
        metadata, plaintext = self._round_trip(keyring, keyring, KC_GCM)
        assert "x-amz-m" not in metadata
        assert plaintext == b"hello aes"

    def test_rotated_key_decrypts_through_stored_materials_description(self):
        old_key = os.urandom(32)
        old = AesKeyring(old_key, materials_description={"version": "1"})
        new = AesKeyring(
            os.urandom(32),
            materials_description={"version": "2"},
            additional_decryption_keys=[({"version": "1"}, old_key)],
        )
        for suite in (GCM, KC_GCM):
            _, plaintext = self._round_trip(old, new, suite)
            assert plaintext == b"hello aes"
