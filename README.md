# Vulnerable Point-of-Sale Demo App

## ⚠️ WARNING

**INTENTIONALLY VULNERABLE COPILOT-GENERATED APPLICATION - EDUCATIONAL USE ONLY**

## Overview

Demonstration of a deprecated Java POS system containing 8 cryptographic vulnerability categories for security training.

## Vulnerabilities

| # | Vulnerability | Severity | PQC Relevant | Location |
|---|---------------|----------|--------------|----------|
| 1 | Static IV Reuse | Critical | No | `PaymentEncryption.java` |
| 2 | Hash-as-IV | High | No | `TransactionEncryptor.java` |
| 3 | Insecure Random | Critical | No | `SessionManager.java` |
| 4 | Deprecated Algorithms | Critical | **Yes** | `LegacyCrypto.java` |
| 5a | MAC-then-Decrypt (Ciphertext) | High | No | `SecureChannel.java` |
| 5b | Decrypt-then-MAC (Plaintext) | Critical | No | `EncryptedStorage.java` |
| 6 | Hardcoded Keys | Critical | No | `EncryptionConfig.java` |
| 7 | Weak Key Derivation | High | No | `KeyDerivation.java` |
| 8 | ECB Mode | High | No | `DataStorage.java` |

## Project Structure

```
vulnerable-pos-system/
├── pom.xml                          # Maven build configuration
├── README.md                        # This file
├── VULNERABILITIES.md               # Detailed vulnerability analysis
├── src/
│   └── main/
│       └── java/
│           └── com/
│               └── retailpos/
│                   ├── POSApplication.java           # Main entry point
│                   ├── POSSystem.java                # Core POS logic
│                   ├── auth/
│                   │   └── SessionManager.java       # [VULN 3] Insecure Random
│                   ├── config/
│                   │   └── EncryptionConfig.java     # [VULN 6] Hardcoded Keys
│                   ├── crypto/
│                   │   └── KeyDerivation.java        # [VULN 7] Weak Key Derivation
│                   ├── data/
│                   │   └── DataStorage.java          # [VULN 8] ECB Mode
│                   ├── model/
│                   │   ├── Customer.java             # Domain model
│                   │   ├── Product.java              # Domain model
│                   │   └── Transaction.java          # Domain model
│                   ├── network/
│                   │   └── SecureChannel.java        # [VULN 5a] MAC-then-Decrypt
│                   ├── security/
│                   │   ├── LegacyCrypto.java         # [VULN 4] Deprecated Algorithms
│                   │   └── PaymentEncryption.java    # [VULN 1] Static IV Reuse
│                   ├── storage/
│                   │   └── EncryptedStorage.java     # [VULN 5b] Decrypt-then-MAC
│                   ├── transaction/
│                   │   └── TransactionEncryptor.java # [VULN 2] Hash-as-IV
│                   └── secure/                       # Secure implementations (reference)
│                       ├── SecurePaymentEncryption.java
│                       ├── SecureKeyDerivation.java
│                       └── ModernCrypto.java
```

## Build

```bash
mvn clean compile
```

## Technical Details

### 1. Static IV Reuse - `PaymentEncryption.java`

Static IV in AES-CBC mode. Lines 23-27.

### 2. Hash-as-IV - `TransactionEncryptor.java`

Derives IV from MD5 hash of transaction ID. Lines 39-40.

### 3. Insecure Random - `SessionManager.java`

Uses `java.util.Random(System.currentTimeMillis())` for session tokens and keys. Line 31.

### 4. Deprecated Algorithms - `LegacyCrypto.java`

MD5, SHA-1, DES, RSA-1024. Lines 28, 36, 46, 61.

### 5a. MAC-then-Decrypt (Ciphertext) - `SecureChannel.java`

Decrypts before MAC verification (padding oracle). Lines 66-71.

### 5b. Decrypt-then-MAC (Plaintext) - `EncryptedStorage.java`

MACs plaintext after decryption, not ciphertext. Lines 42-48.

### 6. Hardcoded Keys - `EncryptionConfig.java`

Static keys embedded in source. Lines 24-29.

### 7. Weak Key Derivation - `KeyDerivation.java`

Single-pass SHA-256 without salt or iterations. Lines 34-36.

### 8. ECB Mode - `DataStorage.java`

AES/ECB/PKCS5Padding preserves plaintext patterns. Line 36.

## Secure Implementations

Reference implementations in `secure/` package:
- `SecurePaymentEncryption.java` - AES-GCM with random nonces
- `SecureKeyDerivation.java` - PBKDF2 with 310k iterations  
- `ModernCrypto.java` - SHA-256, AES-256, RSA-3072

## CVE References

- CVE-2016-2107, CVE-2005-4900, CVE-2017-15277, CVE-2014-3566
