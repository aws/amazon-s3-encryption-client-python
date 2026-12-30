# Compliance Exceptions for AES Keyring Implementation

## Python has no AES-specific key type

Python passes AES keys as `bytes`, which has no algorithm identifier.
The AesKeyring checks the key's length instead.

##= specification/s3-encryption/materials/s3-aes-keyring.md#initialization
##= type=exception
##% If the implementing language provides an AES-specific key type or algorithm identifier, the AesKeyring MUST reject a wrapping key that does not use that type or identifier.

## Breaking-change exceptions do not apply

The Python AesKeyring is new, so throwing is not a breaking change for any caller.
It throws on a non-empty encryption context and on a mismatched Materials Description, as the SHOULD rules say.

##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
##= type=exception
##% If throwing an exception would be a breaking change for an existing implementation, OnEncrypt MUST NOT throw solely because the encryption context is non-empty.

##= specification/s3-encryption/materials/s3-aes-keyring.md#onencrypt
##= type=exception
##% If throwing an exception would be a breaking change for an existing implementation, OnEncrypt MUST emit a warning that the encryption context provides no security benefit when using the AesKeyring.

##= specification/s3-encryption/materials/s3-aes-keyring.md#decryption-key-selection
##= type=exception
##% If rejecting a mismatched Materials Description would be a breaking change for an existing implementation, OnDecrypt MUST NOT throw for this reason.
