# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Integration tests for the AES keyring against S3."""

import base64
import os
from datetime import datetime

import boto3
import pytest
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.keywrap import aes_key_wrap
from cryptography.hazmat.primitives.padding import PKCS7

from s3_encryption import S3EncryptionClient, S3EncryptionClientConfig
from s3_encryption.exceptions import S3EncryptionClientError
from s3_encryption.materials import AesKeyring
from s3_encryption.materials.materials import AlgorithmSuite, CommitmentPolicy

bucket = os.environ.get("CI_S3_BUCKET", "s3ec-python-github-test-bucket")

ALGORITHM_CONFIGS = [
    pytest.param(
        AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF,
        CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT,
        id="AES_GCM",
    ),
    pytest.param(
        AlgorithmSuite.ALG_AES_256_GCM_HKDF_SHA512_COMMIT_KEY,
        CommitmentPolicy.REQUIRE_ENCRYPT_REQUIRE_DECRYPT,
        id="KC_GCM",
    ),
]


def _client(keyring, algorithm_suite=None, commitment_policy=None, **kwargs):
    config_kwargs = dict(kwargs)
    if algorithm_suite is not None:
        config_kwargs["encryption_algorithm"] = algorithm_suite
    if commitment_policy is not None:
        config_kwargs["commitment_policy"] = commitment_policy
    # Each S3 Encryption Client wraps its own boto3 client.
    return S3EncryptionClient(
        boto3.client("s3"), S3EncryptionClientConfig(keyring, **config_kwargs)
    )


def _unique_key(prefix):
    return prefix + datetime.now().strftime("%Y-%m-%d-%H:%M:%S-%f")


@pytest.mark.parametrize(("algorithm_suite", "commitment_policy"), ALGORITHM_CONFIGS)
def test_round_trip(algorithm_suite, commitment_policy):
    key = _unique_key("aes-keyring-rt-")
    keyring = AesKeyring(os.urandom(32), materials_description={"key-version": "1"})
    s3ec = _client(keyring, algorithm_suite, commitment_policy)

    s3ec.put_object(Bucket=bucket, Key=key, Body=b"aes keyring round trip")
    response = s3ec.get_object(Bucket=bucket, Key=key)

    assert response["Body"].read() == b"aes keyring round trip"
    s3ec.delete_object(Bucket=bucket, Key=key)


@pytest.mark.parametrize(("algorithm_suite", "commitment_policy"), ALGORITHM_CONFIGS)
def test_rotated_keyring_decrypts_old_object(algorithm_suite, commitment_policy):
    key = _unique_key("aes-keyring-rotate-")
    old_key = os.urandom(32)
    old = AesKeyring(old_key, materials_description={"key-version": "1"})
    new = AesKeyring(
        os.urandom(32),
        materials_description={"key-version": "2"},
        additional_decryption_keys=[({"key-version": "1"}, old_key)],
    )

    _client(old, algorithm_suite, commitment_policy).put_object(
        Bucket=bucket, Key=key, Body=b"written with the old key"
    )
    response = _client(new, algorithm_suite, commitment_policy).get_object(Bucket=bucket, Key=key)

    assert response["Body"].read() == b"written with the old key"
    boto3.client("s3").delete_object(Bucket=bucket, Key=key)


def test_wrong_key_fails():
    key = _unique_key("aes-keyring-wrong-key-")
    _client(AesKeyring(os.urandom(32))).put_object(Bucket=bucket, Key=key, Body=b"secret")

    with pytest.raises(S3EncryptionClientError):
        _client(AesKeyring(os.urandom(32))).get_object(Bucket=bucket, Key=key)
    boto3.client("s3").delete_object(Bucket=bucket, Key=key)


def test_mismatched_materials_description_fails():
    key = _unique_key("aes-keyring-matdesc-")
    wrapping_key = os.urandom(32)
    _client(AesKeyring(wrapping_key, materials_description={"key-version": "1"})).put_object(
        Bucket=bucket, Key=key, Body=b"secret"
    )

    reader = _client(AesKeyring(wrapping_key, materials_description={"key-version": "2"}))
    with pytest.raises(S3EncryptionClientError, match="does not match"):
        reader.get_object(Bucket=bucket, Key=key)
    boto3.client("s3").delete_object(Bucket=bucket, Key=key)


def test_encryption_context_is_rejected():
    key = _unique_key("aes-keyring-ec-")
    with pytest.raises(S3EncryptionClientError, match="does not use the encryption context"):
        _client(AesKeyring(os.urandom(32))).put_object(
            Bucket=bucket, Key=key, Body=b"secret", EncryptionContext={"purpose": "test"}
        )


def _put_v1_object(key, wrapping_key, wrap_alg, plaintext):
    """Write an object in the V1 format, as a V1 client with an AES key would."""
    data_key = os.urandom(32)
    iv = os.urandom(16)
    padder = PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    encryptor = Cipher(algorithms.AES(data_key), modes.CBC(iv)).encryptor()
    body = encryptor.update(padded) + encryptor.finalize()

    if wrap_alg == "AESWrap":
        encrypted_data_key = aes_key_wrap(wrapping_key, data_key)
    else:
        key_padder = PKCS7(128).padder()
        padded_key = key_padder.update(data_key) + key_padder.finalize()
        ecb = Cipher(algorithms.AES(wrapping_key), modes.ECB()).encryptor()  # noqa: S305
        encrypted_data_key = ecb.update(padded_key) + ecb.finalize()

    boto3.client("s3").put_object(
        Bucket=bucket,
        Key=key,
        Body=body,
        Metadata={
            "x-amz-key": base64.b64encode(encrypted_data_key).decode(),
            "x-amz-iv": base64.b64encode(iv).decode(),
            "x-amz-matdesc": "{}",
            "x-amz-wrap-alg": wrap_alg,
            "x-amz-cek-alg": "AES/CBC/PKCS5Padding",
        },
    )


@pytest.mark.parametrize("wrap_alg", ["AESWrap", "AES"])
def test_decrypts_v1_legacy_object(wrap_alg):
    key = _unique_key(f"aes-keyring-v1-{wrap_alg}-")
    wrapping_key = os.urandom(32)
    _put_v1_object(key, wrapping_key, wrap_alg, b"written by a V1 client")

    reader = _client(
        AesKeyring(wrapping_key, enable_legacy_wrapping_algorithms=True),
        commitment_policy=CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT,
        encryption_algorithm=AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF,
        enable_legacy_unauthenticated_modes=True,
    )
    assert reader.get_object(Bucket=bucket, Key=key)["Body"].read() == b"written by a V1 client"

    strict = _client(
        AesKeyring(wrapping_key),
        commitment_policy=CommitmentPolicy.FORBID_ENCRYPT_ALLOW_DECRYPT,
        encryption_algorithm=AlgorithmSuite.ALG_AES_256_GCM_IV12_TAG16_NO_KDF,
        enable_legacy_unauthenticated_modes=True,
    )
    with pytest.raises(S3EncryptionClientError, match="Enable legacy wrapping algorithms"):
        strict.get_object(Bucket=bucket, Key=key)
    boto3.client("s3").delete_object(Bucket=bucket, Key=key)
