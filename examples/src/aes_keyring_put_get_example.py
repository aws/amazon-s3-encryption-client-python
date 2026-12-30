# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""
This example demonstrates a basic put/get roundtrip using the S3 Encryption Client
with an AES Keyring.

The AES Keyring wraps each data key locally with an AES key you provide,
without calling AWS KMS. You are responsible for storing and protecting that key.

This example:
1. Creates an AES Keyring with a 256-bit wrapping key and a materials description
2. Wraps a boto3 S3 client with the S3 Encryption Client
3. Puts an encrypted object to S3
4. Gets and decrypts the object from S3
5. Rotates to a new wrapping key and still decrypts the old object
"""

import os

import boto3

from s3_encryption import S3EncryptionClient, S3EncryptionClientConfig
from s3_encryption.materials import AesKeyring

EXAMPLE_DATA: bytes = b"Hello, S3 Encryption Client!"


def aes_keyring_put_get(s3_client, bucket: str, key: str):
    """Demonstrate an encrypt/decrypt cycle and a key rotation using an AES Keyring with S3.

    Args:
        s3_client: boto3 S3 client.
        bucket: S3 bucket name.
        key: S3 object key.
    """
    # 1. Create an AES Keyring.
    # In production, load the wrapping key from a secure store instead of generating it.
    # The materials description is stored with the object. It is not secret and it is not
    # authenticated: it only tells a later reader which wrapping key to use.
    wrapping_key_v1 = os.urandom(32)
    keyring_v1 = AesKeyring(wrapping_key_v1, materials_description={"key-version": "1"})

    # 2. Wrap the S3 client with the S3 Encryption Client.
    s3ec_v1 = S3EncryptionClient(
        wrapped_s3_client=s3_client, config=S3EncryptionClientConfig(keyring=keyring_v1)
    )

    # 3. Put an encrypted object.
    # The AES Keyring does not use an encryption context and rejects one.
    s3ec_v1.put_object(Bucket=bucket, Key=key, Body=EXAMPLE_DATA)

    # 4. Get and decrypt the object.
    response = s3ec_v1.get_object(Bucket=bucket, Key=key)
    assert response["Body"].read() == EXAMPLE_DATA

    # 5. Rotate to a new wrapping key.
    # The new keyring encrypts new objects with wrapping_key_v2. It keeps wrapping_key_v1
    # as an additional decryption key, which it picks for objects whose stored materials
    # description is {"key-version": "1"}.
    keyring_v2 = AesKeyring(
        os.urandom(32),
        materials_description={"key-version": "2"},
        additional_decryption_keys=[({"key-version": "1"}, wrapping_key_v1)],
    )
    # Wrap a new boto3 client: each S3 Encryption Client needs its own wrapped client.
    s3_client_v2 = boto3.client("s3", region_name=s3_client.meta.region_name)
    s3ec_v2 = S3EncryptionClient(
        wrapped_s3_client=s3_client_v2, config=S3EncryptionClientConfig(keyring=keyring_v2)
    )
    response = s3ec_v2.get_object(Bucket=bucket, Key=key)
    assert response["Body"].read() == EXAMPLE_DATA
