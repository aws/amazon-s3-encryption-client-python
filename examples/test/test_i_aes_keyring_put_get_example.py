# Copyright Amazon.com Inc. or its affiliates. All Rights Reserved.
# SPDX-License-Identifier: Apache-2.0
"""Test suite for the AES Keyring put/get example."""

import uuid

import boto3
import pytest

from ..src.aes_keyring_put_get_example import aes_keyring_put_get

pytestmark = [pytest.mark.examples]

BUCKET = "s3ec-python-github-test-bucket"


def test_aes_keyring_put_get():
    key = f"examples/aes-keyring-put-get-{uuid.uuid4()}"
    s3_client = boto3.client("s3", region_name="us-west-2")
    aes_keyring_put_get(s3_client=s3_client, bucket=BUCKET, key=key)
    s3_client.delete_object(Bucket=BUCKET, Key=key)
