# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""AES keyring module for S3 Encryption Client.

This module provides a keyring that encrypts and decrypts data keys locally
with a caller-provided AES key.
"""

import os
from collections.abc import Mapping, Sequence

from attrs import define, field
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.keywrap import aes_key_unwrap
from cryptography.hazmat.primitives.padding import PKCS7

from ..exceptions import S3EncryptionClientError
from .encrypted_data_key import EncryptedDataKey
from .keyring import S3Keyring

AES_GCM = "AES/GCM"
AES_WRAP = "AESWrap"
AES = "AES"

_LEGACY_WRAPPING_ALGORITHMS = (AES_WRAP, AES)
_VALID_KEY_LENGTHS_BYTES = (16, 24, 32)
_GCM_IV_LENGTH_BYTES = 12
_ECB_BLOCK_SIZE_BITS = 128


def _validate_wrapping_key(wrapping_key):
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##% If the caller provides a null wrapping key, the AesKeyring MUST throw an exception.
    if wrapping_key is None:
        raise S3EncryptionClientError("Wrapping key cannot be None")
    if not isinstance(wrapping_key, (bytes, bytearray)):
        raise S3EncryptionClientError(
            f"Wrapping key must be bytes, not {type(wrapping_key).__name__}"
        )
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##% The wrapping key MUST contain 128, 192, or 256 bits of key material.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##% If the wrapping key has any other length, the AesKeyring MUST throw an exception.
    if len(wrapping_key) not in _VALID_KEY_LENGTHS_BYTES:
        raise S3EncryptionClientError(
            f"Wrapping key must be 128, 192, or 256 bits, not {len(wrapping_key) * 8} bits"
        )


def _validate_materials_description(materials_description):
    if not isinstance(materials_description, Mapping):
        raise S3EncryptionClientError("Materials description must be a dictionary")
    for key, value in materials_description.items():
        if not isinstance(key, str) or not isinstance(value, str):
            raise S3EncryptionClientError("Materials description keys and values must be strings")


##= specification/s3-encryption/materials/s3-aes-keyring.md#decryption-key-selection
##% Two Materials Descriptions MUST be considered a match if and only if they contain exactly the same keys and values, regardless of entry order.
def _materials_description_id(materials_description):
    return frozenset(materials_description.items())


##= specification/s3-encryption/materials/s3-aes-keyring.md#interface
##% The AesKeyring MUST implement the [Keyring interface](keyrings.md#interface) and include the behavior described in the [S3 Keyring](s3-keyring.md).
@define
class AesKeyring(S3Keyring):
    """Keyring that wraps data keys locally with a caller-provided AES key.

    It encrypts with AES/GCM. When legacy wrapping algorithms are enabled, it also
    decrypts data keys that V1 clients wrapped with AESWrap or AES.

    Attributes:
        wrapping_key (bytes): The AES wrapping key: 16, 24, or 32 bytes.
        materials_description (dict[str, str]): Describes the wrapping key. It is stored
            with each object this keyring encrypts.
        additional_decryption_keys (Sequence[tuple[dict[str, str], bytes]]): Other AES keys
            to decrypt with, each paired with the materials description of the objects it
            decrypts.
        enable_legacy_wrapping_algorithms (bool): Whether to decrypt AESWrap and AES data keys.
    """

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##% On initialization, the caller MUST provide an AES wrapping key.
    wrapping_key: bytes = field()

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##% On initialization, the caller MAY provide a Materials Description, a map of string keys to string values which describes the wrapping key.
    materials_description: dict = field(factory=dict, kw_only=True)

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##% The AesKeyring MAY support additional decryption key material, represented as a map from Materials Description to AES wrapping key.
    additional_decryption_keys: Sequence = field(factory=tuple, kw_only=True)

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##% On initialization, the caller MAY provide the option to enable legacy wrapping algorithms.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
    ##% If the caller does not provide the option to enable legacy wrapping algorithms, legacy wrapping algorithms MUST be disabled.
    enable_legacy_wrapping_algorithms: bool = field(default=False, kw_only=True)

    _decryption_keys: dict = field(init=False, factory=dict, repr=False)

    def __attrs_post_init__(self):  # noqa: D105
        _validate_wrapping_key(self.wrapping_key)
        _validate_materials_description(self.materials_description)
        self.wrapping_key = bytes(self.wrapping_key)
        self.materials_description = dict(self.materials_description)
        for materials_description, key in self.additional_decryption_keys:
            _validate_materials_description(materials_description)
            ##= specification/s3-encryption/materials/s3-aes-keyring.md#decryption-key-selection
            ##% Each additional decryption key MUST satisfy the wrapping-key requirements defined in [Initialization](#initialization).
            _validate_wrapping_key(key)
            self._decryption_keys[_materials_description_id(materials_description)] = bytes(key)

    ##= specification/s3-encryption/materials/s3-aes-keyring.md#supported-wrapping-algorithms
    ##% The AesKeyring MUST encrypt with AES/GCM.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#supported-wrapping-algorithms
    ##= type=implication
    ##% The AesKeyring MUST NOT encrypt with AESWrap.
    ##= specification/s3-encryption/materials/s3-aes-keyring.md#supported-wrapping-algorithms
    ##= type=implication
    ##% The AesKeyring MUST NOT encrypt with AES.
    def on_encrypt(self, enc_materials):
        """Wrap the data key with the wrapping key using AES/GCM.

        Args:
            enc_materials (EncryptionMaterials or dict): Encryption materials to process

        Returns:
            EncryptionMaterials: The materials with a plaintext and an encrypted data key
        """
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        ##% The AesKeyring MUST implement the OnEncrypt operation.
        enc_materials = super().on_encrypt(enc_materials)

        ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        ##% If the input encryption materials contain a non-empty encryption context, OnEncrypt SHOULD throw an exception.
        if enc_materials.encryption_context:
            raise S3EncryptionClientError(
                "The AesKeyring does not use the encryption context, so it gives no protection. "
                "Use a materials description to describe the wrapping key instead."
            )

        ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        ##% If a non-empty Materials Description was provided on initialization, OnEncrypt MUST set it on the [encryption materials](../structures.md#encryption-materials).
        if self.materials_description:
            enc_materials.materials_description = dict(self.materials_description)

        algorithm_suite = enc_materials.encryption_algorithm
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        ##% If the input encryption materials do not contain a plaintext data key, OnEncrypt MUST generate one using a cryptographically secure random number generator.
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        ##% The generated plaintext data key MUST have the data-key length specified by the algorithm suite in the encryption materials.
        if enc_materials.plaintext_data_key is None:
            enc_materials.plaintext_data_key = os.urandom(algorithm_suite.data_key_length_bytes)

        ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        ##% - The IV MUST be a fresh 12-byte value generated by a cryptographically secure random number generator for each data key encryption.
        iv = os.urandom(_GCM_IV_LENGTH_BYTES)
        try:
            ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            ##% OnEncrypt MUST encrypt the plaintext data key using AES-GCM.
            ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            ##% - The cipher key MUST be the configured wrapping key.
            ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            ##% - The authentication tag length MUST be 128 bits.
            ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            ##% - The plaintext MUST be the plaintext data key in the encryption materials.
            ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            ##% - The AAD MUST be the UTF-8 encoding of the content-cipher identifier defined by the algorithm suite in the encryption materials.
            ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            ##= type=implication
            ##% The AesKeyring MUST NOT use the [encryption context](../structures.md#encryption-context) to encrypt the data key.
            ciphertext_and_tag = AESGCM(self.wrapping_key).encrypt(
                iv,
                enc_materials.plaintext_data_key,
                algorithm_suite.content_cipher.encode("utf-8"),
            )
        except Exception as e:
            ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            ##% If AES-GCM encryption does not succeed, OnEncrypt MUST throw an exception.
            raise S3EncryptionClientError(f"Failed to encrypt the data key: {e}") from e

        ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        ##% If AES-GCM encryption succeeds, OnEncrypt MUST add an [encrypted data key](../structures.md#encrypted-data-key) to the output encryption materials.
        enc_materials.encrypted_data_key = EncryptedDataKey(
            ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            ##% - The Key Provider ID MUST be "S3Keyring".
            key_provider_id=b"S3Keyring",
            ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            ##% - The Key Provider Info MUST be "AES/GCM".
            key_provider_info=AES_GCM,
            ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
            ##% - The Ciphertext MUST be a single byte sequence formed by concatenating, in order, the bytes representing the IV, the AES-GCM ciphertext, and the authentication tag.
            encrypted_data_key=iv + ciphertext_and_tag,
        )
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
        ##% OnEncrypt MUST return the output EncryptionMaterials containing the plaintext data key and encrypted data key.
        return enc_materials

    def on_decrypt(self, dec_materials, encrypted_data_keys=None):
        """Unwrap the encrypted data key and set it on the decryption materials.

        Args:
            dec_materials (DecryptionMaterials): The decryption materials
            encrypted_data_keys (List[EncryptedDataKey], optional): The encrypted data keys.
                The S3 Keyring requires exactly one.

        Returns:
            DecryptionMaterials: The materials with the plaintext data key
        """
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#ondecrypt
        ##% The AesKeyring MUST implement the OnDecrypt operation.
        dec_materials = super().on_decrypt(dec_materials, encrypted_data_keys)
        edks = (
            encrypted_data_keys
            if encrypted_data_keys is not None
            else dec_materials.encrypted_data_keys
        )
        edk = edks[0]

        ##= specification/s3-encryption/materials/s3-aes-keyring.md#ondecrypt
        ##% The AesKeyring MUST choose the wrapping algorithm from the Key Provider Info of the Encrypted Data Key, using the table in [Supported Wrapping Algorithms](#supported-wrapping-algorithms).
        wrapping_algorithm = edk.key_provider_info
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#ondecrypt
        ##% If the Key Provider Info is not "AES/GCM", "AESWrap", or "AES", OnDecrypt MUST throw an exception.
        if wrapping_algorithm not in (AES_GCM, AES_WRAP, AES):
            raise S3EncryptionClientError(
                f"{wrapping_algorithm} is not a valid key wrapping algorithm for the AesKeyring"
            )
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#ondecrypt
        ##% If decryption using AESWrap is attempted while legacy wrapping algorithms are not enabled, OnDecrypt MUST throw an exception.
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#ondecrypt
        ##% If decryption using AES is attempted while legacy wrapping algorithms are not enabled, OnDecrypt MUST throw an exception.
        # One line per condition: coverage.py counts a multi-line condition only on its first line.
        is_legacy = wrapping_algorithm in _LEGACY_WRAPPING_ALGORITHMS
        if is_legacy and not self.enable_legacy_wrapping_algorithms:
            raise S3EncryptionClientError(
                f"Enable legacy wrapping algorithms to use legacy key wrapping "
                f"algorithm: {wrapping_algorithm}"
            )

        decryption_key = self._select_decryption_key(dec_materials.materials_description)

        try:
            if wrapping_algorithm == AES_GCM:
                ##= specification/s3-encryption/materials/s3-aes-keyring.md#supported-wrapping-algorithms
                ##% The AesKeyring MUST support decryption using AES/GCM.
                plaintext_data_key = self._decrypt_aes_gcm(
                    decryption_key, edk.encrypted_data_key, dec_materials.algorithm_suite
                )
            elif wrapping_algorithm == AES_WRAP:
                ##= specification/s3-encryption/materials/s3-aes-keyring.md#supported-wrapping-algorithms
                ##% The AesKeyring MUST support decryption using AESWrap.
                ##= specification/s3-encryption/materials/s3-aes-keyring.md#aeswrap
                ##% When AESWrap is selected, OnDecrypt MUST unwrap the [encrypted data key ciphertext](../structures.md#ciphertext) using the AES Key Wrap algorithm defined in [RFC 3394](https://www.rfc-editor.org/rfc/rfc3394) with the selected decryption key.
                plaintext_data_key = aes_key_unwrap(decryption_key, edk.encrypted_data_key)
            else:
                ##= specification/s3-encryption/materials/s3-aes-keyring.md#supported-wrapping-algorithms
                ##% The AesKeyring MUST support decryption using AES.
                plaintext_data_key = self._decrypt_aes_ecb(decryption_key, edk.encrypted_data_key)
        except Exception as e:
            ##= specification/s3-encryption/materials/s3-aes-keyring.md#ondecrypt
            ##% If decryption fails, OnDecrypt MUST throw an exception and MUST NOT set the plaintext data key.
            raise S3EncryptionClientError(
                f"Failed to decrypt the data key with the AesKeyring: {e}"
            ) from e

        ##= specification/s3-encryption/materials/s3-aes-keyring.md#ondecrypt
        ##% If decryption succeeds, OnDecrypt MUST set the resulting plaintext data key on the output DecryptionMaterials and return the output DecryptionMaterials.
        dec_materials.plaintext_data_key = plaintext_data_key
        return dec_materials

    def _select_decryption_key(self, materials_description):
        materials_description = materials_description or {}
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#decryption-key-selection
        ##% If additional decryption key material is configured and the Materials Description in the decryption materials exactly matches an entry, OnDecrypt MUST select the AES key associated with that entry.
        key = self._decryption_keys.get(_materials_description_id(materials_description))
        if key is not None:
            return key
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#decryption-key-selection
        ##% OnDecrypt SHOULD throw an exception if it selects the primary wrapping key and the Materials Description in the decryption materials does not match the one provided on initialization.
        if _materials_description_id(materials_description) != _materials_description_id(
            self.materials_description
        ):
            raise S3EncryptionClientError(
                "The object's materials description does not match the AesKeyring's "
                "materials description or any of its additional decryption keys"
            )
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#decryption-key-selection
        ##% If no entry matches, or no additional decryption key material is configured, OnDecrypt MUST select the primary wrapping key.
        return self.wrapping_key

    @staticmethod
    def _decrypt_aes_gcm(decryption_key, ciphertext, algorithm_suite):
        if algorithm_suite is None:
            raise S3EncryptionClientError("No algorithm suite selected for decryption")
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes-gcm
        ##% - The IV MUST be the first 12 bytes of the encrypted data key ciphertext.
        iv = ciphertext[:_GCM_IV_LENGTH_BYTES]
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes-gcm
        ##% - The ciphertext and authentication tag MUST be the remaining bytes of the encrypted data key ciphertext.
        ciphertext_and_tag = ciphertext[_GCM_IV_LENGTH_BYTES:]
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes-gcm
        ##% When AES/GCM is selected, OnDecrypt MUST decrypt the [encrypted data key ciphertext](../structures.md#ciphertext) using AES-GCM.
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes-gcm
        ##% - The cipher key MUST be the selected decryption key.
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes-gcm
        ##% - The authentication tag length MUST be 128 bits.
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes-gcm
        ##% - The AAD MUST be the UTF-8 encoding of the content-cipher identifier defined by the algorithm suite in the [decryption materials](../structures.md#decryption-materials).
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes-gcm
        ##% OnDecrypt MUST verify the AES-GCM authentication tag before setting the plaintext data key.
        return AESGCM(decryption_key).decrypt(
            iv, ciphertext_and_tag, algorithm_suite.content_cipher.encode("utf-8")
        )

    @staticmethod
    def _decrypt_aes_ecb(decryption_key, ciphertext):
        ##= specification/s3-encryption/materials/s3-aes-keyring.md#aes
        ##% When AES is selected, OnDecrypt MUST decrypt the [encrypted data key ciphertext](../structures.md#ciphertext) using AES in ECB mode with the selected decryption key and remove PKCS #7 padding with a 16-byte block size.
        decryptor = Cipher(algorithms.AES(decryption_key), modes.ECB()).decryptor()  # noqa: S305
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = PKCS7(_ECB_BLOCK_SIZE_BITS).unpadder()
        return unpadder.update(padded) + unpadder.finalize()
