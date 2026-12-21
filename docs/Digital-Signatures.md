# Digital Signatures

PowerAuth Client can sign arbitrary data with a device private key. PowerAuth Server verifies the signature with the corresponding public key registered during [activation](./Activation-via-Activation-Code.md#key-exchange).

For example, a mobile banking application can sign the payment details reviewed by the user. A bank that retains the signed bytes, the signature and a trusted copy of the device public key can later independently verify the approval.

## Digital Signatures and Authentication Codes

Signing data with a device private key involves two distinct cryptographic operations:

- Unlocking the Secure Vault using multi-factor authentication
- Using a private key stored in the secure vault to sign arbitrary data

### Overview of the Mechanisms

| Mechanism | What the client authenticates | Keys used for verification |
|---|---|---|
| [PowerAuth authentication code](./Computing-and-Validating-Authentication-Codes.md) | The request to unlock the secure vault | Symmetric keys for the required authentication factors |
| Digital signature | The application data passed to the signing operation | The corresponding device public key |

The client needs an online connection to unlock the vault. Anyone with the trusted public key can verify the signature offline.

## Signing Keys

During activation, the client and server each generate their own signing key pairs and exchange public keys.

The PowerAuth 4.0 [algorithm suite](./List-of-Used-Algorithms.md) determines which signing keys are available (see [List of Used Keys](./List-of-Used-Keys.md) for details). For example, the following keys are available for provided suites:

| Algorithm suite | Key identifiers | JWS `alg` values |
|---|---|---|
| `EC_P384` | `ECDSA_P384` | `ES384` |
| `EC_P384_ML_L3` | `ECDSA_P384`, `MLDSA65` | `ES384`, `ML-DSA-65` |
| `EC_P384_ML_L5` | `ECDSA_P384`, `MLDSA87` | `ES384`, `ML-DSA-87` |


## Signing Data with a Device Private Key

### Unlocking the Private Key

The client stores the device private keys locally, encrypted with [`KEK_DEVICE_PRIVATE`](./Key-derivation.md#secure-vault). To unlock a key, the client prepares the following [vault unlock request](./Standard-RESTful-API.md#secure-vault-api) for `POST /pa/v4/vault/unlock`.

```json
{
  "keyIdentifier": "KEK_DEVICE_PRIVATE",
  "reason": "SIGN_WITH_DEVICE_PRIVATE_KEY"
}
```

1. The client encrypts the request body in the activation scope, then computes a two-factor authentication code over the normalized request using the encrypted body. The default factors are possession and knowledge. The server may also allow possession and biometry.
2. PowerAuth Server validates the authentication code. On success, it returns `KEK_DEVICE_PRIVATE` in the `vaultEncryptionKey` field of the encrypted response.
3. The client decrypts the response, unlocks the selected private key locally and signs the data. It discards the decrypted key material immediately after use.

The device private key stays on the client. The vault unlock request contains neither the private key nor the application data to be signed.

### Computing a Signature

Let `DATA` be the exact sequence of bytes to sign. The client passes these bytes directly to [ECDSA](./Basic-definitions.md#ecdsa-signatures) or [ML-DSA](./Basic-definitions.md#ml-dsa-signatures). This step does not apply HTTP request normalization or append the application secret or authentication code counter.

The following pseudocode shows the two single-key operations available with `EC_P384_ML_L3`.

```java
byte[] signatureEcdsa = ECDSA.sign(DATA, KEY_DEVICE_ECDSA_P384_PRIVATE);
byte[] signatureMldsa = MLDSA.sign(KEY_DEVICE_MLDSA65_PRIVATE, DATA);
```

Each call produces one signature. To sign with both keys in one message, see [Hybrid Signatures](#hybrid-signatures).

## Verifying a Device Signature

The Intermediate Server Application determines the expected activation and the algorithm required for the operation. PowerAuth Server looks up the device public key for that activation and verifies the signature over the original bytes. An independent verifier can also establish the public key which belongs to the expected activation and later trust it.

```java
boolean validEcdsa = ECDSA.verify(DATA, signatureEcdsa, KEY_DEVICE_ECDSA_P384_PUBLIC);
boolean validMldsa = MLDSA.verify(KEY_DEVICE_MLDSA65_PUBLIC, DATA, signatureMldsa);
```

The Intermediate Server Application can use `POST /rest/v4/dsa/verify` on [PowerAuth Server](https://developers.wultra.com/components/powerauth-server/develop/documentation/WebServices-Methods-V4.html#dsa-signature-verification). It supplies `activationId`, Base64-encoded `data` and `signature`, and the expected `signatureType` (`ECDSA` or `MLDSA`). For ECDSA, `signatureFormat` specifies the encoding of the signature.

| Format | ECDSA signature encoding |
|---|---|
| `DER` | ASN.1 sequence of two integers, `r` and `s`, encoded using DER |
| `JOSE` | Concatenation of the unsigned, big-endian values of `r` and `s`, each padded on the left with zeros to the curve size (48 bytes each for P-384) |

The verifier operates on the decoded bytes and returns the result in `signatureValid`. A successful HTTP response alone does not establish that the signature is valid.

## Hybrid Signatures

The PowerAuth Mobile SDK supports hybrid signatures through the [general JWS JSON serialization](https://www.rfc-editor.org/rfc/rfc7515.html#section-7.2.1). This format carries multiple signatures over one payload. The compact serialization carries only one signature.

For each signature, the signer constructs a separate protected header containing the appropriate `alg` value. The following computation uses Base64URL encoding without padding.

```text
payload      = BASE64URL(DATA)
protected[i] = BASE64URL(UTF8(header[i]))
input[i]     = ASCII(protected[i] + "." + payload)
```

Each key signs a different `input[i]` because the protected headers differ. For each entry in the `signatures` array, set `protected` to `protected[i]` and `signature` to the Base64URL encoding of the signature bytes. Use [JOSE format](https://www.rfc-editor.org/rfc/rfc7518.html#section-3.4) for ECDSA and the original signature bytes for ML-DSA.

When the operation requires hybrid verification, **both signatures must be present and valid**. For example, with `EC_P384_ML_L3`, verify the `ES384` and `ML-DSA-65` signatures using the expected keys for the same signer and scope. Reconstruct each signing input from the received `protected` and `payload` strings without re-serializing the JSON.

To pass a device-signed JWS to [PowerAuth Server](https://developers.wultra.com/components/powerauth-server/develop/documentation/WebServices-Methods-V4.html#jwt-signature-verification), use `POST /rest/v4/jwt/verify` with `activationId`, the complete JWS in `signedData` and `signatureFormat` set to `JWS_JSON` for JSON serialization. This endpoint validates the supplied signatures but does not require the hybrid pair to be present. For hybrid verification, the Intermediate Server Application must additionally require signatures with both expected protected `alg` values and accept the JWS only if this check passes and `signatureValid` is `true`.

## Example Payment Approval

This example verifies a single ECDSA signature over a payment. The application defines the payment fields and their serialization. The signing input consists of the exact UTF-8 bytes of the JSON string, without a trailing newline.

Run the following commands in an empty directory to verify the example with OpenSSL.

```sh
payment='{"type":"payment","id":"P-42","payee":"Alice","account":"AC-7","amount":"125.00","currency":"EUR","timestamp":1797771600,"challenge":"z6Wbmh1kfIsVAwwEmTAyWA"}'

cat > device-public.pem <<'PEM'
-----BEGIN PUBLIC KEY-----
MHYwEAYHKoZIzj0CAQYFK4EEACIDYgAEizKVblZswY2jZivdMQCxh0nYn3YiQiuG
7V26irfBYOD9lOVymDxfXgQJ+60PVOPZB7LdvOjdVPySfwZXDjPo5sfGeiNZt2kT
21NtkIlVpez4f0lSg6iDGNYNMgGSjqIT
-----END PUBLIC KEY-----
PEM

openssl base64 -d -out signature.der <<'BASE64'
MGUCMEnmq5sgVeD32kisk1SP2jOeHLF6QDy26mrofeO9zuJAjxnHoMcCyMCg1+bf1rerPgIxANyw+g4nA9orGsg1ZgZJwmScx9FNigaz2qoA91HAv0qPTtvfcabpu4KrUPWbenAVcw==
BASE64

printf '%s' "$payment" | openssl dgst -sha384 -verify device-public.pem -signature signature.der
```

OpenSSL reports `Verified OK`. Changing `125.00` to `125.01` causes verification to fail. Reformatting the JSON also changes the signed bytes.

<!-- begin box warning -->
Verifying the same bytes a second time also succeeds. To prevent replay, the Intermediate Server Application must check the signed details against the pending payment, verify that the challenge belongs to the expected user and activation, and check its expiry. It must mark the challenge as used in the same transaction that records the approval.
<!-- end box -->