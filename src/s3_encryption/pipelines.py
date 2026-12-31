# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Encryption and decryption pipelines for S3 Encryption Client.

This module provides pipelines for encrypting objects before they are put into S3
and decrypting objects after they are retrieved from S3.
"""

import base64
import json
import os
import threading

from attrs import define, field
from botocore.response import StreamingBody
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.padding import PKCS7

from ._utils import safe_get_dict
from .buffered_decrypt import one_shot_decrypt
from .decryptor import AesCbcDecryptor, AesGcmDecryptor
from .exceptions import S3EncryptionClientError
from .instruction_file import fetch_instruction_file
from .instruction_file_config import InstructionFileConfig
from .key_derivation import derive_keys, verify_commitment
from .materials.crypto_materials_manager import AbstractCryptoMaterialsManager
from .materials.encrypted_data_key import EncryptedDataKey
from .materials.materials import (
    AlgorithmSuite,
    CommitmentPolicy,
    DecryptionMaterials,
    EncryptionMaterials,
)
from .metadata import ObjectMetadata
from .stream import DecryptingStream

# A 256-bit data key plus 16 bytes of PKCS #7 padding.
_MAX_AES_ENCRYPTED_DATA_KEY_LENGTH = 48

_V3_WRAP_ALG_COMPRESSED = {
    "AES/GCM": "02",
    "kms+context": "12",
    "RSA-OAEP-SHA1": "22",
}


def _v3_wrap_alg(enc_mats):
    """Return the V3 two-digit code for the wrapping algorithm of the encrypted data key."""
    key_provider_info = enc_mats.encrypted_data_key.key_provider_info
    wrap_alg = _V3_WRAP_ALG_COMPRESSED.get(key_provider_info)
    if wrap_alg is None:
        raise S3EncryptionClientError(
            f"Unknown wrapping algorithm for the V3 format: '{key_provider_info}'"
        )
    return wrap_alg


@define
class PutEncryptedObjectPipeline:
    """Pipeline for encrypting objects before they are put into S3.

    This pipeline handles only the encryption process for S3 objects.
    The actual S3 API calls are handled by the S3EncryptionClient.
    """

    cmm: AbstractCryptoMaterialsManager = field()
    encryption_algorithm: AlgorithmSuite = field()

    def encrypt(self, plaintext, encryption_context=None):
        """Encrypt the data before it is stored in S3.

        Args:
            plaintext (bytes or str): The data to be encrypted
            encryption_context (dict, optional): Additional context for encryption

        Returns:
            bytes: The encrypted data
            dict: Metadata about the encryption to be stored with the object
        """
        ##= specification/s3-encryption/encryption.md#content-encryption
        ##= type=implementation
        ##% The S3EC MUST use the encryption algorithm configured during
        ##% [client](./client.md) initialization.
        enc_mats_request = EncryptionMaterials(
            encryption_algorithm=self.encryption_algorithm,
            encryption_context={} if encryption_context is None else encryption_context.copy(),
        )

        # Get encryption materials from the crypto materials manager
        enc_mats = self.cmm.get_encryption_materials(enc_mats_request)

        if enc_mats.plaintext_data_key is None:
            raise RuntimeError("No plaintext data key found!")
        if enc_mats.encrypted_data_key is None:
            raise RuntimeError("No encrypted data key found!")

        edk_bytes = enc_mats.encrypted_data_key.encrypted_data_key

        if self.encryption_algorithm == AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY:
            return self._encrypt_kc_gcm(plaintext, enc_mats, edk_bytes)
        return self._encrypt_gcm(plaintext, enc_mats, edk_bytes)

    def _encrypt_gcm(self, plaintext, enc_mats, edk_bytes):
        """Encrypt using ALG_AES_256_GCM_IV12_TAG16_NO_KDF (V2 format)."""
        ##= specification/s3-encryption/encryption.md#content-encryption
        ##= type=implementation
        ##% The client MUST generate an IV or Message ID using the length of the IV
        ##% or Message ID defined in the algorithm suite.
        iv = os.urandom(enc_mats.encryption_algorithm.cipher_iv_length_bytes)
        ##= specification/s3-encryption/encryption.md#alg-aes-256-gcm-iv12-tag16-no-kdf
        ##= type=implementation
        ##% The client MUST initialize the cipher, or call an AES-GCM encryption API,
        ##% with the plaintext data key, the generated IV, and the tag length defined
        ##% in the Algorithm Suite when encrypting with ALG_AES_256_GCM_IV12_TAG16_NO_KDF.
        aesgcm = AESGCM(enc_mats.plaintext_data_key)
        ##= specification/s3-encryption/encryption.md#alg-aes-256-gcm-iv12-tag16-no-kdf
        ##= type=implementation
        ##% The client MUST NOT provide any AAD when encrypting with ALG_AES_256_GCM_IV12_TAG16_NO_KDF.
        encrypted_data = aesgcm.encrypt(nonce=iv, data=plaintext, associated_data=None)

        b64_iv = base64.b64encode(iv).decode("utf-8")
        b64_edk = base64.b64encode(edk_bytes).decode("utf-8")

        ##= specification/s3-encryption/encryption.md#content-encryption
        ##= type=implementation
        ##% The generated IV or Message ID MUST be set or returned from the encryption
        metadata = ObjectMetadata(
            encrypted_data_key_v2=b64_edk,
            encrypted_data_key_algorithm=enc_mats.encrypted_data_key.key_provider_info,
            content_iv=b64_iv,
            content_cipher="AES/GCM/NoPadding",
            # x-amz-matdesc holds the encryption context for KMS keyrings and the
            # materials description for raw keyrings.
            encrypted_data_key_context=(
                enc_mats.encryption_context or enc_mats.materials_description
            ),
        )

        return encrypted_data, metadata.to_dict()

    def _encrypt_kc_gcm(self, plaintext, enc_mats, edk_bytes):
        """Encrypt using ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY (V3 format)."""
        ##= specification/s3-encryption/encryption.md#content-encryption
        ##= type=implementation
        ##% The client MUST generate an IV or Message ID using the length of the IV
        ##% or Message ID defined in the algorithm suite.
        algorithm_suite = enc_mats.encryption_algorithm
        message_id = os.urandom(algorithm_suite.commitment_nonce_length_bytes)

        ##= specification/s3-encryption/encryption.md#alg-aes-256-gcm-hkdf-sha512-commit-key
        ##= type=implementation
        ##% The client MUST use HKDF to derive the key commitment value and the derived
        ##% encrypting key as described in [Key Derivation](key-derivation.md).
        derived_encryption_key, commit_key = derive_keys(
            enc_mats.plaintext_data_key, message_id, algorithm_suite
        )

        ##= specification/s3-encryption/key-derivation.md#hkdf-operation
        ##= type=implementation
        ##% The client MUST initialize the cipher, or call an AES-GCM encryption API, with the derived encryption key, an IV containing only bytes with the value 0x01,
        ##% and the tag length defined in the Algorithm Suite when encrypting or decrypting with ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY.
        ##= specification/s3-encryption/key-derivation.md#hkdf-operation
        ##= type=implementation
        ##% The client MUST set the AAD to the Algorithm Suite ID represented as bytes.
        aesgcm = AESGCM(derived_encryption_key)
        encrypted_data = aesgcm.encrypt(
            nonce=algorithm_suite.kc_gcm_iv,
            data=plaintext,
            associated_data=algorithm_suite.suite_id_bytes,
        )

        b64_edk = base64.b64encode(edk_bytes).decode("utf-8")
        b64_message_id = base64.b64encode(message_id).decode("utf-8")
        b64_commit_key = base64.b64encode(commit_key).decode("utf-8")

        ##= specification/s3-encryption/encryption.md#content-encryption
        ##= type=implementation
        ##% The generated IV or Message ID MUST be set or returned from the encryption
        ##% process such that it can be included in the content metadata.
        ##= specification/s3-encryption/encryption.md#alg-aes-256-gcm-hkdf-sha512-commit-key
        ##= type=implementation
        ##% The derived key commitment value MUST be set or returned from the encryption
        ##% process such that it can be included in the content metadata.
        metadata = ObjectMetadata(
            content_cipher_v3=str(algorithm_suite.suite_id),
            encrypted_data_key_algorithm_v3=_v3_wrap_alg(enc_mats),
            encrypted_data_key_v3=b64_edk,
            message_id_v3=b64_message_id,
            key_commitment_v3=b64_commit_key,
            encryption_context_v3=(
                enc_mats.encryption_context if enc_mats.encryption_context else None
            ),
            mat_desc_v3=(
                enc_mats.materials_description if enc_mats.materials_description else None
            ),
        )

        return encrypted_data, metadata.to_dict()


##= specification/s3-encryption/client.md#optional-api-operations
##= type=implementation
##% UploadPart MUST encrypt each part.
##= specification/s3-encryption/client.md#optional-api-operations
##= type=implementation
##% Each part MUST be encrypted in sequence.
##= specification/s3-encryption/client.md#optional-api-operations
##= type=implementation
##% Each part MUST be encrypted using the same cipher instance for each part.
@define
class MultipartUploadPipeline:
    """Pipeline for encrypting multipart uploads.

    Manages a single AES-GCM cipher instance shared across all parts.
    Parts MUST be uploaded in sequence (1, 2, 3, ...).
    """

    cmm: AbstractCryptoMaterialsManager = field()
    encryption_algorithm: AlgorithmSuite = field()
    encryption_context: dict = field(factory=dict)
    _encryptor: object = field(init=False, default=None)
    _metadata: dict = field(init=False, factory=dict)
    _next_part: int = field(init=False, default=1)
    _has_final_part_been_seen: bool = field(init=False, default=False)
    _lock: threading.Lock = field(init=False, factory=threading.Lock)
    # Cached ciphertext for the most recently encrypted part, enabling retries
    # if the S3 upload_part call fails after encryption has already advanced.
    _last_encrypted_part: int = field(init=False, default=0)
    _last_encrypted_ciphertext: bytes | None = field(init=False, default=None)

    def __attrs_post_init__(self):
        """Obtain encryption materials and initialize the streaming cipher."""
        enc_mats_request = EncryptionMaterials(
            encryption_algorithm=self.encryption_algorithm,
            encryption_context=self.encryption_context.copy(),
        )
        enc_mats = self.cmm.get_encryption_materials(enc_mats_request)
        if enc_mats.plaintext_data_key is None:
            raise S3EncryptionClientError("No plaintext data key found!")
        if enc_mats.encrypted_data_key is None:
            raise S3EncryptionClientError("No encrypted data key found!")

        edk_bytes = enc_mats.encrypted_data_key.encrypted_data_key

        if self.encryption_algorithm == AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY:
            self._init_kc_gcm(enc_mats, edk_bytes)
        else:
            self._init_gcm(enc_mats, edk_bytes)

    def _init_gcm(self, enc_mats, edk_bytes):
        iv = os.urandom(enc_mats.encryption_algorithm.cipher_iv_length_bytes)
        cipher = Cipher(algorithms.AES(enc_mats.plaintext_data_key), modes.GCM(iv))
        self._encryptor = cipher.encryptor()
        self._metadata = ObjectMetadata(
            encrypted_data_key_v2=base64.b64encode(edk_bytes).decode("utf-8"),
            encrypted_data_key_algorithm=enc_mats.encrypted_data_key.key_provider_info,
            content_iv=base64.b64encode(iv).decode("utf-8"),
            content_cipher="AES/GCM/NoPadding",
            encrypted_data_key_context=(
                enc_mats.encryption_context or enc_mats.materials_description
            ),
        ).to_dict()

    def _init_kc_gcm(self, enc_mats, edk_bytes):
        algorithm_suite = enc_mats.encryption_algorithm
        message_id = os.urandom(algorithm_suite.commitment_nonce_length_bytes)
        derived_encryption_key, commit_key = derive_keys(
            enc_mats.plaintext_data_key, message_id, algorithm_suite
        )
        cipher = Cipher(
            algorithms.AES(derived_encryption_key), modes.GCM(algorithm_suite.kc_gcm_iv)
        )
        self._encryptor = cipher.encryptor()
        self._encryptor.authenticate_additional_data(algorithm_suite.suite_id_bytes)
        self._metadata = ObjectMetadata(
            content_cipher_v3=str(algorithm_suite.suite_id),
            encrypted_data_key_algorithm_v3=_v3_wrap_alg(enc_mats),
            encrypted_data_key_v3=base64.b64encode(edk_bytes).decode("utf-8"),
            message_id_v3=base64.b64encode(message_id).decode("utf-8"),
            key_commitment_v3=base64.b64encode(commit_key).decode("utf-8"),
            encryption_context_v3=(
                enc_mats.encryption_context if enc_mats.encryption_context else None
            ),
            mat_desc_v3=(
                enc_mats.materials_description if enc_mats.materials_description else None
            ),
        ).to_dict()

    @property
    def metadata(self):
        """Return the encryption metadata dict for the multipart upload."""
        return self._metadata

    @property
    def has_final_part_been_seen(self):
        """Return whether the final part has been encrypted."""
        return self._has_final_part_been_seen

    def encrypt_part(self, part_number, data, is_last=False):
        """Encrypt a single part. Parts must be sequential starting from 1.

        If called with the same part_number as the most recently encrypted part,
        returns the cached ciphertext (enabling retries after upload failures).

        Args:
            part_number: The 1-based part number.
            data: The plaintext bytes for this part.
            is_last: If True, finalizes the cipher and appends the GCM auth tag.

        Returns:
            The encrypted ciphertext bytes for this part.
        """
        with self._lock:
            # Allow retry of the last encrypted part
            if part_number == self._last_encrypted_part:
                return self._last_encrypted_ciphertext

            if self._has_final_part_been_seen:
                raise S3EncryptionClientError("Cannot encrypt more parts after the final part.")
            if part_number != self._next_part:
                raise S3EncryptionClientError(
                    f"Parts must be uploaded in sequence. Expected part {self._next_part}, "
                    f"got {part_number}."
                )
            if isinstance(data, str):
                data = data.encode("utf-8")
            self._next_part += 1

            ciphertext = self._encryptor.update(data)

            if is_last:
                self._encryptor.finalize()
                ciphertext += self._encryptor.tag
                self._has_final_part_been_seen = True

            self._last_encrypted_part = part_number
            self._last_encrypted_ciphertext = ciphertext

            return ciphertext


@define
class GetEncryptedObjectPipeline:
    """Pipeline for decrypting objects after they are retrieved from S3.

    This pipeline handles only the decryption process for S3 objects.
    The actual S3 API calls are handled by the S3EncryptionClient.
    """

    cmm: AbstractCryptoMaterialsManager = field()
    commitment_policy: CommitmentPolicy = field()
    s3_client: object = field(default=None)
    enable_legacy_unauthenticated_modes: bool = field(default=False)
    instruction_file_config: InstructionFileConfig = field(factory=InstructionFileConfig)

    def _determine_algorithm_suite(self, metadata) -> AlgorithmSuite:
        """Determine the algorithm suite from object metadata.

        V1 objects are always CBC.
        V2/V3 objects check x-amz-cek-alg / x-amz-c to determine the content algorithm.
        """
        if metadata.is_v1_format():
            ##= specification/s3-encryption/data-format/content-metadata.md#algorithm-suite-and-message-format-version-compatibility
            ##= type=citation
            ##% Objects encrypted with ALG_AES_256_CBC_IV16_NO_KDF MAY use either the V1 or V2 message format version.
            return AlgorithmSuite.ALG_AES_256_CBC_IV16_NO_KDF

        if metadata.is_v2_format():
            cek_alg = metadata.content_cipher
            if cek_alg is None:
                raise S3EncryptionClientError(
                    "V2 format object missing required x-amz-cek-alg metadata."
                )
            suite = AlgorithmSuite.from_content_cipher(cek_alg)
            if suite is None:
                raise S3EncryptionClientError(f"Unknown content encryption algorithm: {cek_alg}")
            return suite

        if metadata.is_v3_format():
            cek_alg = metadata.content_cipher_v3
            if cek_alg is None:
                raise S3EncryptionClientError("V3 format object missing required x-amz-c metadata.")
            suite = AlgorithmSuite.from_content_cipher(cek_alg)
            if suite is None:
                raise S3EncryptionClientError(f"Unknown content encryption algorithm: {cek_alg}")
            return suite

        raise S3EncryptionClientError("Unable to determine S3 Encryption Client message format.")

    def decrypt(
        self,
        response,
        instruction_suffix,
        enable_delayed_authentication,
        encryption_context=None,
        bucket=None,
        key=None,
    ) -> StreamingBody:
        """Decrypt the data after it is retrieved from S3.

        Args:
            response (dict): The response from S3 containing the encrypted data and metadata
            instruction_suffix (str): suffix for instruction file
            enable_delayed_authentication (bool): If True, release plaintext before GCM tag verification.
            encryption_context (dict, optional): Additional context for decryption
            bucket (str, optional): S3 bucket name (required for instruction file)
            key (str, optional): S3 object key (required for instruction file)

        Returns:
            A botocore.response.StreamingBody of plain-text
        """
        # Convert the metadata dictionary to an ObjectMetadata instance
        streaming_body: StreamingBody = response.get("Body")
        content_length = response.get("ContentLength")
        encryption_metadata = safe_get_dict(response, "Metadata")
        metadata = ObjectMetadata.from_dict(encryption_metadata)

        # Use empty dict if encryption_context is None
        if encryption_context is None:
            encryption_context = {}

        # Check if we need to fetch instruction file
        if metadata.should_use_instruction_file():
            if self.instruction_file_config.disable_get_object:
                raise S3EncryptionClientError(
                    "Exception encountered while fetching Instruction File. "
                    "Ensure the object you are attempting to decrypt has been encrypted "
                    "using the S3 Encryption Client and instruction files are enabled. "
                    f"bucket: {bucket}\n key: {key}"
                )

            if self.s3_client is None:
                raise S3EncryptionClientError("s3_client required to fetch instruction file")
            if bucket is None or key is None:
                raise S3EncryptionClientError("Bucket and key required to fetch instruction file")
            if instruction_suffix is None:
                raise S3EncryptionClientError(
                    "instruction_suffix required to fetch instruction file"
                )

            instruction_key = key + instruction_suffix
            instruction_metadata = fetch_instruction_file(self.s3_client, bucket, instruction_key)

            ##= specification/s3-encryption/data-format/metadata-strategy.md#v3-instruction-files
            ##= type=implementation
            ##% - The V3 message format MUST NOT store the mapkey "x-amz-c" and its value in the Instruction File.
            ##= specification/s3-encryption/data-format/metadata-strategy.md#v3-instruction-files
            ##= type=implementation
            ##% - The V3 message format MUST NOT store the mapkey "x-amz-d" and its value in the Instruction File.
            ##= specification/s3-encryption/data-format/metadata-strategy.md#v3-instruction-files
            ##= type=implementation
            ##% - The V3 message format MUST NOT store the mapkey "x-amz-i" and its value in the Instruction File.
            v3_object_metadata_exclusive_keys = {
                ObjectMetadata.CONTENT_CIPHER_V3,
                ObjectMetadata.KEY_COMMITMENT_V3,
                ObjectMetadata.MESSAGE_ID_V3,
            }
            forbidden_keys_in_instruction = (
                set(instruction_metadata.keys()) & v3_object_metadata_exclusive_keys
            )
            if forbidden_keys_in_instruction:
                raise S3EncryptionClientError(
                    "Instruction file is tampered, instruction file contains object metadata "
                    f"exclusive mapkeys: {forbidden_keys_in_instruction}. "
                    f"bucket: {bucket}\n key:{key}\n instruction_file:{instruction_key}"
                )

            instruction_metadata.update(encryption_metadata)
            metadata = ObjectMetadata.from_dict(instruction_metadata)
            ##= specification/s3-encryption/data-format/metadata-strategy.md#v1-v2-instruction-files
            ##= type=implementation
            ##% In the V1/V2 message format, all of the content metadata
            ##% MUST be stored in the Instruction File.
            if metadata.is_v1_format() or metadata.is_v2_format():
                object_metadata = ObjectMetadata.from_dict(encryption_metadata)
                if not (
                    object_metadata.content_cipher is None
                    and object_metadata.content_iv is None
                    and object_metadata.encrypted_data_key_algorithm is None
                ):
                    raise S3EncryptionClientError(
                        "Content metadata found in object metadata for V1 or V2 message format "
                        "BUT Instruction File is being used. This is an illegal combination. "
                        f"bucket: {bucket}\n key:{key}\n instruction_file:{instruction_key}"
                    )

        # Determine the algorithm suite from the metadata
        algorithm_suite = self._determine_algorithm_suite(metadata)

        # Reject metadata that contains keys from multiple format versions.
        # This prevents format confusion attacks where an attacker injects
        # V2 keys via an instruction file to bypass V3 key-commitment verification.
        if metadata.has_exclusive_key_collision():
            raise S3EncryptionClientError(
                "Object metadata contains keys from multiple format versions. "
                "The object or its instruction file may have been tampered with."
            )

        # Also reject V2 format metadata that contains V3 content keys.
        # In the instruction file injection scenario, the attacker replaces
        # V3 EDK keys with V2 keys, but V3 content keys (x-amz-c, x-amz-d,
        # x-amz-i) remain from the object metadata. This combination is
        # never produced by legitimate encryption.
        if metadata.is_v2_format() and (
            metadata.content_cipher_v3 is not None
            or metadata.key_commitment_v3 is not None
            or metadata.message_id_v3 is not None
        ):
            raise S3EncryptionClientError(  # pragma: no cover — only reachable via instruction file merge; covered by TestInstructionFileFormatConfusion
                "Object metadata contains V2 format keys alongside V3 content keys. "
                "The object or its instruction file may have been tampered with."
            )

        # Determine which format we're dealing with and get decryption materials
        if metadata.is_v1_format():
            dec_materials = self._decrypt_v1(metadata, encryption_context, algorithm_suite)
        elif metadata.is_v2_format():
            dec_materials = self._decrypt_v2(metadata, encryption_context, algorithm_suite)
        elif metadata.is_v3_format():
            dec_materials = self._decrypt_v3(metadata, encryption_context, algorithm_suite)
        else:
            raise S3EncryptionClientError(
                "Unable to determine S3 Encryption Client message format."
            )

        ##= specification/s3-encryption/decryption.md#cbc-decryption
        ##= type=implementation
        ##% If an object is encrypted with ALG_AES_256_CBC_IV16_NO_KDF and
        ##% [legacy unauthenticated algorithm suites](#legacy-decryption) is NOT enabled,
        ##% the S3EC MUST throw an error which details that client was
        ##% not configured to decrypt objects with ALG_AES_256_CBC_IV16_NO_KDF.
        if algorithm_suite.is_legacy and not self.enable_legacy_unauthenticated_modes:  # noqa: SIM102
            ##= specification/s3-encryption/decryption.md#legacy-decryption
            ##= type=implementation
            ##% The S3EC MUST NOT decrypt objects encrypted using legacy unauthenticated algorithm suites
            ##% unless specifically configured to do so.
            ##= specification/s3-encryption/decryption.md#legacy-decryption
            ##= type=implementation
            ##% If the S3EC is not configured to enable legacy unauthenticated content decryption,
            ##% the client MUST throw an exception when attempting to decrypt an object encrypted
            ##% with a legacy unauthenticated algorithm suite.
            raise S3EncryptionClientError(
                "Cannot decrypt object encrypted with ALG_AES_256_CBC_IV16_NO_KDF. "
                "The S3 Encryption Client is not configured to decrypt objects using "
                "legacy unauthenticated algorithm suites. "
                "Set enable_legacy_unauthenticated_modes=True to allow decryption "
                "of objects encrypted with CBC."
            )

        ##= specification/s3-encryption/decryption.md#key-commitment
        ##= type=implementation
        ##% The S3EC MUST validate the algorithm suite used for decryption against the
        ##% key commitment policy before attempting to decrypt the content ciphertext.
        ##= specification/s3-encryption/decryption.md#key-commitment
        ##= type=implementation
        ##% If the commitment policy requires decryption using a committing algorithm suite,
        ##% and the algorithm suite associated with the object does not support key commitment,
        ##% then the S3EC MUST throw an exception.
        ##= specification/s3-encryption/key-commitment.md#commitment-policy
        ##= type=implementation
        ##% When the commitment policy is REQUIRE_ENCRYPT_REQUIRE_DECRYPT, the S3EC MUST NOT allow decryption using algorithm suites which do not support key commitment.
        if (
            self.commitment_policy == CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT
            and not dec_materials.algorithm_suite.supports_key_commitment
        ):
            raise S3EncryptionClientError(
                "Configuration conflict: cannot decrypt non-key-committing object "
                "when commitment policy is REQUIRE_ENCRYPT_REQUIRE_DECRYPT. "
                "Use REQUIRE_ENCRYPT_ALLOW_DECRYPT or FORBID_ENCRYPT_ALLOW_DECRYPT "
                "to allow decryption of non-committing objects."
            )

        # The FORBID_ENCRYPT_ALLOW_DECRYPT and REQUIRE_ENCRYPT_ALLOW_DECRYPT policies
        # allow decryption with non-committing algorithm suites — no additional check needed.
        ##= specification/s3-encryption/key-commitment.md#commitment-policy
        ##= type=implementation
        ##% When the commitment policy is FORBID_ENCRYPT_ALLOW_DECRYPT, the S3EC MUST allow decryption using algorithm suites which do not support key commitment.
        ##= specification/s3-encryption/key-commitment.md#commitment-policy
        ##= type=implementation
        ##% When the commitment policy is REQUIRE_ENCRYPT_ALLOW_DECRYPT, the S3EC MUST allow decryption using algorithm suites which do not support key commitment.

        if enable_delayed_authentication is None:
            raise S3EncryptionClientError("enable_delayed_authentication must be explicitly set")

        # Build decryptor and return streaming wrapper based on algorithm suite
        match dec_materials.algorithm_suite:
            case AlgorithmSuite.ALG_AES_256_CBC_IV16_NO_KDF:
                return self._decrypt_cbc_streaming(dec_materials, streaming_body, content_length)
            case AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF:
                return self._decrypt_gcm_streaming(
                    dec_materials,
                    streaming_body,
                    enable_delayed_authentication,
                    content_length,
                )
            case AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY:
                return self._decrypt_kc_gcm_streaming(
                    dec_materials,
                    metadata,
                    streaming_body,
                    enable_delayed_authentication,
                    content_length,
                )
            case _:
                raise S3EncryptionClientError("Unknown algorithm suite!")

    @staticmethod
    def _decrypt_cbc_streaming(dec_materials, streaming_body, content_length):
        """Decrypt content encrypted with ALG_AES_256_CBC_IV16_NO_KDF.

        CBC is always streamed (no buffered mode) since it has no auth tag.
        """
        ##= specification/s3-encryption/decryption.md#cbc-decryption
        ##= type=implementation
        ##% If an object is encrypted with ALG_AES_256_CBC_IV16_NO_KDF and
        ##% [legacy unauthenticated algorithm suites](#legacy-decryption) is enabled,
        ##% then the S3EC MUST create a cipher with AES in CBC Mode with PKCS5Padding or
        ##% PKCS7Padding compatible padding for a 16-byte block cipher
        ##% (example: for the Java JCE, this is "AES/CBC/PKCS5Padding").
        ##= specification/s3-encryption/decryption.md#cbc-decryption
        ##= type=implementation
        ##% If the cipher object cannot be created as described above,
        ##% Decryption MUST fail.
        ##= specification/s3-encryption/decryption.md#cbc-decryption
        ##= type=implementation
        ##% The error SHOULD detail why the cipher could not be initialized
        ##% (such as CBC or PKCS5Padding is not supported by the underlying crypto provider).
        cipher = Cipher(
            algorithms.AES(dec_materials.plaintext_data_key),
            modes.CBC(dec_materials.iv),
        )
        # Remove PKCS7 padding (compatible with PKCS5Padding for 16-byte block ciphers)
        unpadder = PKCS7(dec_materials.algorithm_suite.cipher_block_size_bits).unpadder()
        decryptor = AesCbcDecryptor(cipher.decryptor(), unpadder, content_length=content_length)
        return DecryptingStream(streaming_body, decryptor, content_length=content_length)

    @staticmethod
    def _decrypt_gcm_streaming(
        dec_materials, streaming_body, enable_delayed_authentication, content_length
    ):
        """Decrypt content encrypted with ALG_AES_256_GCM_IV12_TAG16_NO_KDF."""
        ##= specification/s3-encryption/encryption.md#alg-aes-256-gcm-iv12-tag16-no-kdf
        ##= type=implementation
        ##% The client MUST NOT provide any AAD when encrypting with
        ##% ALG_AES_256_GCM_IV12_TAG16_NO_KDF.
        cipher = Cipher(
            algorithms.AES(dec_materials.plaintext_data_key), modes.GCM(dec_materials.iv)
        )
        decryptor = AesGcmDecryptor(
            cipher.decryptor(),
            tag_length=dec_materials.algorithm_suite.cipher_tag_length_bytes,
            content_length=content_length,
        )
        if enable_delayed_authentication:
            ##= specification/s3-encryption/client.md#enable-delayed-authentication
            ##= type=implementation
            ##% When enabled, the S3EC MAY release plaintext from a stream which has not been authenticated.
            return DecryptingStream(streaming_body, decryptor, content_length=content_length)
        ##= specification/s3-encryption/client.md#enable-delayed-authentication
        ##= type=implementation
        ##% When disabled the S3EC MUST NOT release plaintext from a stream which has not been authenticated.
        return one_shot_decrypt(streaming_body, decryptor)

    @staticmethod
    def _decrypt_kc_gcm_streaming(
        dec_materials, metadata, streaming_body, enable_delayed_authentication, content_length
    ):
        """Decrypt content encrypted with ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY.

        Performs HKDF key derivation, key commitment verification, then returns
        a streaming decryptor.
        """
        message_id = base64.b64decode(metadata.message_id_v3)
        stored_commitment = base64.b64decode(metadata.key_commitment_v3)

        ##= specification/s3-encryption/decryption.md#decrypting-with-commitment
        ##= type=implementation
        ##% When using an algorithm suite which supports key commitment, the client MUST verify
        ##% that the [derived key commitment](./key-derivation.md#hkdf-operation) contains the
        ##% same bytes as the stored key commitment retrieved from the stored object's metadata.
        ##= specification/s3-encryption/decryption.md#decrypting-with-commitment
        ##= type=implementation
        ##% When using an algorithm suite which supports key commitment, the client MUST verify the key commitment values match before deriving
        ##% the [derived encryption key](./key-derivation.md#hkdf-operation).
        derived_encryption_key, derived_commitment = derive_keys(
            dec_materials.plaintext_data_key, message_id, dec_materials.algorithm_suite
        )
        verify_commitment(stored_commitment, derived_commitment)

        ##= specification/s3-encryption/key-derivation.md#hkdf-operation
        ##= type=implementation
        ##% When encrypting or decrypting with ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY,
        ##% the IV used in the AES-GCM content encryption/decryption MUST consist entirely of bytes with the value 0x01.
        ##= specification/s3-encryption/key-derivation.md#hkdf-operation
        ##= type=implementation
        ##% The IV's total length MUST match the IV length defined by the algorithm suite.
        ##= specification/s3-encryption/key-derivation.md#hkdf-operation
        ##= type=implementation
        ##% The client MUST initialize the cipher, or call an AES-GCM encryption API, with the derived encryption key, an IV containing only bytes with the value 0x01,
        ##% and the tag length defined in the Algorithm Suite when encrypting or decrypting with ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY.
        ##= specification/s3-encryption/key-derivation.md#hkdf-operation
        ##= type=implementation
        ##% The client MUST set the AAD to the Algorithm Suite ID represented as bytes.
        cipher = Cipher(
            algorithms.AES(derived_encryption_key),
            modes.GCM(dec_materials.algorithm_suite.kc_gcm_iv),
        )
        cipher_decryptor = cipher.decryptor()
        cipher_decryptor.authenticate_additional_data(dec_materials.algorithm_suite.suite_id_bytes)
        decryptor = AesGcmDecryptor(
            cipher_decryptor,
            tag_length=dec_materials.algorithm_suite.cipher_tag_length_bytes,
            content_length=content_length,
        )
        if enable_delayed_authentication:
            return DecryptingStream(streaming_body, decryptor, content_length=content_length)
        ##= specification/s3-encryption/client.md#enable-delayed-authentication
        ##= type=implementation
        ##% When disabled the S3EC MUST NOT release plaintext from a stream which has not been authenticated.
        return one_shot_decrypt(streaming_body, decryptor)

    def _decrypt_v2(self, metadata, encryption_context, algorithm_suite) -> DecryptionMaterials:
        """Prepare V2 decryption materials."""
        return self._decrypt_v1_v2(
            iv_b64=metadata.content_iv,
            edk_b64=metadata.encrypted_data_key_v2,
            wrap_alg=metadata.encrypted_data_key_algorithm,
            stored_context=metadata.encrypted_data_key_context or {},
            encryption_context=encryption_context,
            algorithm_suite=algorithm_suite,
        )

    def _decrypt_v1(self, metadata, encryption_context, algorithm_suite) -> DecryptionMaterials:
        """Prepare V1 decryption materials."""
        return self._decrypt_v1_v2(
            iv_b64=metadata.content_iv,
            edk_b64=metadata.encrypted_data_key_v1,
            wrap_alg=metadata.encrypted_data_key_algorithm,
            stored_context=metadata.encrypted_data_key_context or {},
            encryption_context=encryption_context,
            algorithm_suite=algorithm_suite,
        )

    def _decrypt_v1_v2(
        self, iv_b64, edk_b64, wrap_alg, stored_context, encryption_context, algorithm_suite
    ) -> DecryptionMaterials:
        """Shared logic for preparing V1/V2 decryption materials."""
        iv_bytes = base64.b64decode(iv_b64)
        edk_bytes = base64.b64decode(edk_b64)

        if wrap_alg is None:
            # A V1 client in EncryptionOnly mode stores no wrapping algorithm. Its data key is
            # encrypted with AES or RSA, and an AES-encrypted 256-bit data key is at most 48 bytes.
            wrap_alg = "RSA" if len(edk_bytes) > _MAX_AES_ENCRYPTED_DATA_KEY_LENGTH else "AES"

        encrypted_data_key = EncryptedDataKey(
            key_provider_id=b"S3Keyring",
            key_provider_info=wrap_alg,
            encrypted_data_key=edk_bytes,
        )

        dec_materials = DecryptionMaterials(
            iv=iv_bytes,
            encrypted_data_keys=[encrypted_data_key],
            encryption_context_stored=stored_context,
            encryption_context_from_request=encryption_context,
            algorithm_suite=algorithm_suite,
            # x-amz-matdesc is the materials description unless a KMS keyring wrote it.
            materials_description=({} if wrap_alg in ("kms", "kms+context") else stored_context),
        )

        return self.cmm.decrypt_materials(dec_materials)

    ##= specification/s3-encryption/data-format/content-metadata.md#v3-only
    ##% The V3 format uses compression here such that each wrapping algorithm is represented by a two digit string.
    ##= specification/s3-encryption/data-format/content-metadata.md#v3-only
    ##% - The wrapping algorithm value "02" MUST be translated to AES/GCM upon retrieval, and vice versa on write.
    ##= specification/s3-encryption/data-format/content-metadata.md#v3-only
    ##% - The wrapping algorithm value "12" MUST be translated to kms+context upon retrieval, and vice versa on write.
    ##= specification/s3-encryption/data-format/content-metadata.md#v3-only
    ##% - The wrapping algorithm value "22" MUST be translated to RSA-OAEP-SHA1 upon retrieval, and vice versa on write.
    _V3_WRAP_ALG_MAP = {
        "02": "AES/GCM",
        "12": "kms+context",
        "22": "RSA-OAEP-SHA1",
    }

    def _decrypt_v3(self, metadata, encryption_context, algorithm_suite) -> DecryptionMaterials:
        """Prepare V3 decryption materials."""
        edk_bytes = base64.b64decode(metadata.encrypted_data_key_v3)

        # Map V3 compressed wrapping algorithm to canonical key_provider_info
        raw_wrap_alg = metadata.encrypted_data_key_algorithm_v3 or "12"
        wrap_alg = self._V3_WRAP_ALG_MAP.get(raw_wrap_alg)
        if wrap_alg is None:
            raise S3EncryptionClientError(
                f"Unknown V3 wrapping algorithm: '{raw_wrap_alg}'. "
                f"Valid values are: {list(self._V3_WRAP_ALG_MAP.keys())}. "
                f"The object metadata may have been tampered with."
            )

        encrypted_data_key = EncryptedDataKey(
            key_provider_id=b"S3Keyring",
            key_provider_info=wrap_alg,
            encrypted_data_key=edk_bytes,
        )

        ##= specification/s3-encryption/data-format/content-metadata.md#v3-only
        ##% The Encryption Context value MUST be used for wrapping algorithm `kms+context` or `12`.
        ##= specification/s3-encryption/data-format/content-metadata.md#v3-only
        ##% The Material Description MUST be used for wrapping algorithms `AES/GCM` (`02`) and `RSA-OAEP-SHA1` (`22`).
        # For kms+context, the stored context comes from x-amz-t (encryption_context_v3).
        # For AES/GCM and RSA-OAEP-SHA1, it comes from x-amz-m (mat_desc_v3).
        stored_context = {}
        if wrap_alg == "kms+context":
            raw_ctx = metadata.encryption_context_v3
        elif wrap_alg in ("AES/GCM", "RSA-OAEP-SHA1"):
            raw_ctx = metadata.mat_desc_v3
        else:
            raise S3EncryptionClientError(  # pragma: no cover — defense in depth, unreachable
                f"Unexpected V3 wrapping algorithm for context selection: '{wrap_alg}'. "
                f"The object metadata may have been tampered with."
            )

        if raw_ctx is not None:
            if isinstance(raw_ctx, dict):
                stored_context = raw_ctx
            elif isinstance(raw_ctx, str):
                stored_context = json.loads(raw_ctx)

        dec_materials = DecryptionMaterials(
            encrypted_data_keys=[encrypted_data_key],
            encryption_context_stored=stored_context,
            encryption_context_from_request=encryption_context,
            algorithm_suite=algorithm_suite,
            materials_description=stored_context if wrap_alg != "kms+context" else {},
        )

        return self.cmm.decrypt_materials(dec_materials)
