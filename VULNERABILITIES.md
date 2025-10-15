# Detailed Vulnerability Analysis

This document provides in-depth analysis of each cryptographic vulnerability in the POS system.

## Table of Contents

1. [Static IV Reuse](#1-static-iv-reuse)
2. [Hash-as-IV](#2-hash-as-iv)
3. [Insecure Random Number Generation](#3-insecure-random-number-generation)
4. [Deprecated Cryptographic Algorithms](#4-deprecated-cryptographic-algorithms)
5. [MAC-then-Decrypt Pattern](#5-mac-then-decrypt-pattern)
   - [5a. Decrypt-then-Verify on Ciphertext MAC](#5a-decrypt-then-verify-on-ciphertext-mac)
   - [5b. Decrypt-then-MAC on Plaintext](#5b-decrypt-then-mac-on-plaintext)
6. [Hardcoded Cryptographic Keys](#6-hardcoded-cryptographic-keys)
7. [Weak Key Derivation](#7-weak-key-derivation)
8. [ECB Mode Encryption](#8-ecb-mode-encryption)

---

## 1. Static IV Reuse

### Location
`com.retailpos.security.PaymentEncryption`

### Vulnerability Description

The application uses a **static, hardcoded initialization vector (IV)** for all AES-CBC encryption operations:

```java
private static final byte[] FIXED_IV = {
    0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
    0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
};
```

### Attack Scenarios

1. **Pattern Detection**: When the same credit card number is encrypted multiple times, it produces identical ciphertext
2. **Frequency Analysis**: Attackers can count how often each ciphertext appears to infer popular cards
3. **Known Plaintext**: If attacker knows one plaintext-ciphertext pair, they can identify other instances
4. **Replay Attacks**: Captured encrypted data can be replayed without detection

### Exploitation Example

```java
// Two transactions with same card
String encrypted1 = paymentEncryption.encryptCardData("4532123456789012");
String encrypted2 = paymentEncryption.encryptCardData("4532123456789012");

// encrypted1.equals(encrypted2) == true !!!
// Attacker can now track when this card is used
```

### Real-World Impact

- Customer tracking and profiling
- Privacy violations (GDPR, CCPA)
- PCI DSS non-compliance
- Can correlate transactions across stores

### Remediation

**Use GCM mode with random nonces:**

```java
byte[] nonce = new byte[12];
secureRandom.nextBytes(nonce);

Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
GCMParameterSpec spec = new GCMParameterSpec(128, nonce);
cipher.init(Cipher.ENCRYPT_MODE, keySpec, spec);
```

### References

- CVE-2016-2107 (Related CBC vulnerability)
- NIST SP 800-38A Section 5.2.1
- PCI DSS Requirement 3.5.3

---

## 2. Hash-as-IV

### Location
`com.retailpos.transaction.TransactionEncryptor`

### Vulnerability Description

The application derives IVs by **hashing transaction IDs** using MD5:

```java
MessageDigest md5 = MessageDigest.getInstance("MD5");
byte[] ivBytes = md5.digest(transactionId.getBytes());
```

### Problems

1. **Predictable IVs**: Transaction IDs are sequential (TXN1000, TXN1001, ...)
2. **Deterministic**: Same transaction ID always produces same IV
3. **MD5 is Broken**: Cryptographically insecure hash function
4. **No Randomness**: Defeats the entire purpose of IVs

### Attack Scenarios

```java
// Attacker can predict IVs:
IV(TXN1000) = MD5("TXN1000")
IV(TXN1001) = MD5("TXN1001")
// All IVs are pre-computable!
```

### Real-World Impact

- Attackers can mount chosen-plaintext attacks
- Related-key attacks become possible
- Violates fundamental CBC requirements
- Transaction patterns become visible

### Remediation

**Generate random IVs, use transaction ID as AAD:**

```java
byte[] nonce = new byte[12];
secureRandom.nextBytes(nonce);

Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
cipher.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(128, nonce));
cipher.updateAAD(transactionId.getBytes()); // Use as Additional Authenticated Data
```

### References

- FIPS 140-2 Section 4.9.1
- NIST SP 800-38D (GCM Specification)

---

## 3. Insecure Random Number Generation

### Location
`com.retailpos.auth.SessionManager`

### Vulnerability Description

Uses `java.util.Random` with predictable seed for cryptographic operations:

```java
private static final Random random = new Random(System.currentTimeMillis());
```

### Problems

1. **Linear Congruential Generator**: Mathematically predictable
2. **Predictable Seed**: `currentTimeMillis()` has limited entropy
3. **State Recovery**: Observing 2-3 outputs allows full state recovery
4. **Not Cryptographically Secure**: Designed for simulation, not security

### Attack Scenarios

```java
// Attacker observes session token at time T
String observedToken = sessionManager.generateSessionToken();

// Attacker can reconstruct Random state
Random attackerRandom = new Random(estimatedTimeT);
String predictedNextToken = attackerRandom.nextBytes(...);

// Session hijacking successful!
```

### Real-World Impact

- Session token prediction
- Authentication bypass
- Encryption key recovery
- Complete system compromise

### Remediation

**Always use SecureRandom:**

```java
private static final SecureRandom secureRandom = new SecureRandom();

public String generateSessionToken() {
    byte[] tokenBytes = new byte[32];
    secureRandom.nextBytes(tokenBytes);
    return Base64.getEncoder().encodeToString(tokenBytes);
}
```

### References

- CWE-338: Use of Cryptographically Weak PRNG
- OWASP A02:2021 - Cryptographic Failures

---

## 4. Deprecated Cryptographic Algorithms

### Location
`com.retailpos.security.LegacyCrypto`

### Vulnerability Description

Uses multiple broken cryptographic algorithms:

| Algorithm | Key Size | Status | Breakable? |
|-----------|----------|--------|------------|
| MD5 | 128-bit | Broken | Yes (collisions) |
| SHA-1 | 160-bit | Deprecated | Yes (SHAttered) |
| DES | 56-bit | Broken | Yes (hours) |
| RSA-1024 | 1024-bit | Deprecated | Yes (expensive) |

### Problems

**MD5 Hashing:**
```java
MessageDigest md5 = MessageDigest.getInstance("MD5");
byte[] hash = md5.digest(password.getBytes());
```
- Collision attacks practical since 2004
- Rainbow tables widely available

**SHA-1 Signatures:**
```java
Signature signature = Signature.getInstance("SHA1withRSA");
```
- SHAttered attack (2017) demonstrated practical collisions
- Deprecated by all major browsers and standards

**DES Encryption:**
```java
KeyGenerator keyGen = KeyGenerator.getInstance("DES");
keyGen.init(56); // Only 56 bits!
```
- Broken by Deep Crack in 1998 (56 hours)
- Modern GPUs can break in minutes

**RSA-1024:**
```java
KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
keyGen.initialize(1024); // Too small!
```
- RSA-768 factored in 2009
- RSA-1024 within reach of nation-states

### Post-Quantum Relevance

**CRITICAL**: All these algorithms will be completely broken by quantum computers:

- **Shor's Algorithm**: Breaks RSA, DH, ECC in polynomial time
- **Grover's Algorithm**: Reduces symmetric key strength by half
- **Timeline**: Practical quantum computers expected 2030-2035

### Remediation

**Modern Alternatives:**

```java
// Password Hashing
PBKDF2WithHmacSHA256 (310,000 iterations)
bcrypt (cost factor 12+)
Argon2id (memory-hard)

// Digital Signatures
SHA256withRSA (RSA-3072+)
SHA256withECDSA (P-256+)
SHA3-256withRSA

// Symmetric Encryption
AES-256-GCM
ChaCha20-Poly1305

// Asymmetric Encryption
RSA-3072 (transitional)
ECC P-256+ (transitional)
```

**Post-Quantum Algorithms (NIST Standards):**

```
Key Encapsulation: CRYSTALS-Kyber
Digital Signatures: CRYSTALS-Dilithium, SPHINCS+
                    (Falcon for specific use cases)
```

### References

- CVE-2005-4900 (MD5 collisions)
- CVE-2017-15277 (SHA-1 SHAttered)
- NIST SP 800-131A (Transitions)
- NIST PQC Standardization Project

---

## 5. MAC-then-Decrypt Pattern

This vulnerability manifests in **two different patterns** in the codebase, both involving incorrect ordering of cryptographic operations:

### 5a. Decrypt-then-Verify on Ciphertext MAC

**Location:** `com.retailpos.network.SecureChannel`

**Vulnerability Description:**

The code decrypts data **before** verifying the MAC, even though the MAC was computed on the ciphertext:

```java
// On receiving side
public String receiveMessage(byte[] iv, byte[] ciphertext, byte[] mac) {
    // VULNERABLE: Decrypt first
    byte[] decrypted = cipher.doFinal(ciphertext);
    
    // Verify MAC after decryption (but MAC was on ciphertext)
    if (!Arrays.equals(calculatedMac, receivedMac)) {
        throw new SecurityException("MAC verification failed");
    }
    return new String(decrypted);
}
```

**Why this is vulnerable:**

1. **Padding Oracle**: Different errors for invalid padding vs invalid MAC
2. **Timing Leaks**: Decryption timing varies with plaintext content
3. **`Arrays.equals()` Timing**: Not constant-time comparison
4. **Plaintext Exposure**: Plaintext exists in memory before integrity verification

**Pattern Used:**
- Encryption: Encrypt-then-MAC (MAC on ciphertext) ✓
- Decryption: Decrypt-then-Verify (decrypt before verifying) ✗

**Attack Impact:** Padding oracle attacks can recover full plaintext

---

### 5b. Decrypt-then-MAC on Plaintext

**Location:** `com.retailpos.storage.EncryptedStorage`

**Vulnerability Description:**

This is a **more severe** variant where the MAC is computed on the **plaintext after decryption**, rather than on the ciphertext:

```java
// On retrieval side
public String decryptRecord(StorageRecord record) throws Exception {
    // VULNERABLE: Decrypt FIRST
    IvParameterSpec iv = new IvParameterSpec(record.iv);
    Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
    cipher.init(Cipher.DECRYPT_MODE, encryptionKey, iv);
    byte[] plaintext = cipher.doFinal(record.ciphertext);
    
    // THEN compute MAC on plaintext (not ciphertext!)
    Mac mac = Mac.getInstance("HmacSHA256");
    mac.init(integrityKey);
    mac.update(plaintext);  // ← MAC on PLAINTEXT!
    byte[] calculatedTag = mac.doFinal();
    
    // THEN verify
    if (!MessageDigest.isEqual(calculatedTag, record.integrityTag)) {
        throw new SecurityException("Integrity check failed");
    }
    
    return new String(plaintext);
}
```

**Why this is MORE dangerous:**

1. **No Ciphertext Protection**: The MAC doesn't authenticate the ciphertext at all
2. **Attacker Can Manipulate**: Modify ciphertext, get decryption, server computes MAC on wrong plaintext
3. **Padding Oracle**: Same timing/error leakage as variant 5a
4. **Authentication Bypass**: MAC is computed on *attacker-influenced* plaintext
5. **Plaintext Tampering**: Can craft ciphertext to decrypt to desired plaintext that passes MAC

**Pattern Used:**
- Encryption: MAC-then-Encrypt (MAC on plaintext, then encrypt) ✗
- Decryption: Decrypt-then-MAC (decrypt, MAC plaintext, verify) ✗

**Real-World Scenario:**
- Encrypted audit logs or database records
- Enterprise backup/archive systems
- Any system storing encrypted data at rest with separate integrity tags

**Attack Scenario:**

```
1. Attacker captures encrypted record: (IV, Ciphertext, MAC)
2. Attacker modifies ciphertext to flip bits
3. Server decrypts modified ciphertext → garbled plaintext
4. Server computes MAC on garbled plaintext
5. MAC doesn't match, but attacker learned about decryption through timing
6. Repeat with different modifications (padding oracle)
7. Eventually recover original plaintext
```

**Key Difference from 5a:**
- **5a (SecureChannel)**: MAC is on ciphertext, but verified after decryption
- **5b (EncryptedStorage)**: MAC is on plaintext, computed after decryption (worse!)

---

### Remediation for Both Patterns

**Best Practice: Verify MAC Before Decryption (Encrypt-then-MAC)**

```java
// Correct pattern: Verify FIRST
Mac mac = Mac.getInstance("HmacSHA256");
mac.init(macKey);
mac.update(ivBytes);
mac.update(ciphertext);  // MAC the ciphertext, not plaintext!
byte[] calculatedMac = mac.doFinal();

// Constant-time comparison BEFORE any decryption
if (!MessageDigest.isEqual(calculatedMac, receivedMac)) {
    throw new SecurityException("MAC verification failed");
}

// Only decrypt if MAC is valid
Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
cipher.init(Cipher.DECRYPT_MODE, keySpec, iv);
byte[] decrypted = cipher.doFinal(ciphertext);
```

**Modern Solution: Use Authenticated Encryption (AEAD)**

```java
// AES-GCM automatically handles authentication correctly
Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
GCMParameterSpec spec = new GCMParameterSpec(128, nonce);
cipher.init(Cipher.DECRYPT_MODE, keySpec, spec);

// Throws AEADBadTagException if authentication fails
// Plaintext is never returned if authentication fails
byte[] plaintext = cipher.doFinal(ciphertext);
```

### Real-World Examples and Impact

- **CVE-2014-3566 (POODLE)**: SSL 3.0 padding oracle via MAC-then-decrypt
- **CVE-2016-2107 (Lucky 13)**: TLS timing attack exploiting decrypt-then-verify
- **CVE-2002-0862**: OpenSSL CBC vulnerability allowing plaintext recovery
- Complete plaintext recovery possible in hours to days
- Affects millions of encrypted messages/records

### References

- CVE-2014-3566 (POODLE)
- Vaudenay's Padding Oracle Attack (2002)
- Krawczyk, "The Order of Encryption and Authentication for Protecting Communications" (2001)
- NIST SP 800-38D (Authenticated Encryption)
- Bellare & Namprempre, "Authenticated Encryption: Relations among notions and analysis of the generic composition paradigm" (2000)

---

## 6. Hardcoded Cryptographic Keys

### Location
`com.retailpos.config.EncryptionConfig`

### Vulnerability Description

Encryption keys are embedded directly in source code:

```java
private static final String MASTER_KEY = "MyS3cr3tK3y12345";
private static final byte[] AES_KEY = {
    0x2b, 0x7e, 0x15, 0x16, 0x28, (byte)0xae, (byte)0xd2, (byte)0xa6,
    (byte)0xab, (byte)0xf7, 0x15, (byte)0x88, 0x09, (byte)0xcf, 0x4f, 0x3c
};
private static final String PAYMENT_GATEWAY_API_KEY = "sk_live_4567890...";
```

### Problems

1. **Easily Extracted**: Decompilation or string search
2. **Cannot Rotate**: Must redeploy code to change keys
3. **All Systems Compromised**: Single key breach affects all installations
4. **Version Control**: Keys in git history forever
5. **Compliance Violation**: Fails PCI DSS, HIPAA, GDPR

### Attack Scenarios

```bash
# Extract keys from JAR file
unzip vulnerable-pos-system.jar
strings com/retailpos/config/EncryptionConfig.class | grep -i key

# Or decompile
jd-cli EncryptionConfig.class
# Keys are plainly visible!
```

### Real-World Impact

- Complete encryption bypass
- Authentication compromise
- Data breach affecting all customers
- Regulatory fines (GDPR: up to 4% revenue)
- Reputation damage

### Remediation Approaches

**1. Environment Variables**

```java
public static SecretKeySpec getEncryptionKey() {
    String keyHex = System.getenv("ENCRYPTION_KEY");
    if (keyHex == null) {
        throw new IllegalStateException("ENCRYPTION_KEY not configured");
    }
    byte[] keyBytes = hexToBytes(keyHex);
    return new SecretKeySpec(keyBytes, "AES");
}
```

**2. Java KeyStore (JCEKS/PKCS12)**

```java
KeyStore keyStore = KeyStore.getInstance("PKCS12");
try (FileInputStream fis = new FileInputStream("/secure/path/keystore.p12")) {
    keyStore.load(fis, keystorePassword);
}

KeyStore.SecretKeyEntry entry = (KeyStore.SecretKeyEntry) 
    keyStore.getEntry("encryption-key", 
        new KeyStore.PasswordProtection(keyPassword));
SecretKey key = entry.getSecretKey();
```

**3. Hardware Security Module (HSM)**

```java
// Using PKCS#11 provider for HSM
Provider pkcs11Provider = Security.getProvider("SunPKCS11");
KeyStore hsmKeyStore = KeyStore.getInstance("PKCS11", pkcs11Provider);
hsmKeyStore.load(null, pin);
Key key = hsmKeyStore.getKey("encryption-key", null);
```

**4. Cloud Key Management Service**

```java
// AWS KMS example
AWSKMSClient kmsClient = AWSKMSClient.builder().build();
DecryptRequest request = new DecryptRequest()
    .withCiphertextBlob(ByteBuffer.wrap(encryptedKey));
ByteBuffer plaintext = kmsClient.decrypt(request).getPlaintext();
```

### References

- CWE-798: Use of Hard-coded Credentials
- PCI DSS Requirement 3.5, 3.6
- OWASP Top 10: A02 Cryptographic Failures

---

## 7. Weak Key Derivation

### Location
`com.retailpos.crypto.KeyDerivation`

### Vulnerability Description

Derives encryption keys using simple hashing:

```java
public SecretKeySpec deriveKeyFromPassword(String password) {
    MessageDigest sha = MessageDigest.getInstance("SHA-256");
    byte[] key = sha.digest(password.getBytes());
    return new SecretKeySpec(key, "AES");
}
```

### Problems

1. **No Salt**: Same password always produces same key
2. **No Iterations**: Single hash is extremely fast
3. **Rainbow Tables**: Precomputed hashes available
4. **GPU Acceleration**: Billions of hashes per second
5. **No Memory Hardness**: Easily parallelized

### Attack Scenarios

**Dictionary Attack:**

```python
# Attacker precomputes common passwords
for password in dictionary:
    key = SHA256(password)
    if decrypt(ciphertext, key) == valid:
        print(f"Password found: {password}")
```

**Performance Comparison:**

| Method | Hashes/Second (GPU) | Time to test 10B passwords |
|--------|---------------------|----------------------------|
| SHA-256 | 10,000,000,000 | 1 second |
| PBKDF2 (310k) | 32,000 | 3.6 days |
| bcrypt (cost 12) | 8,000 | 14.5 days |
| Argon2id | 1,000 | 115 days |

### Real-World Impact

- Weak passwords cracked in seconds
- Data breach after password compromise
- Cannot meet compliance requirements
- Historical data remains vulnerable

### Remediation

**PBKDF2 (OWASP 2023 Recommendations):**

```java
PBEKeySpec spec = new PBEKeySpec(
    password.toCharArray(),
    salt,              // 16+ bytes random
    310000,            // OWASP recommendation for SHA-256
    256                // Output key length
);

SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
byte[] keyBytes = factory.generateSecret(spec).getEncoded();
```

**Argon2id (Best modern option):**

```java
// Using Bouncy Castle
Argon2Parameters params = new Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
    .withSalt(salt)
    .withParallelism(4)
    .withMemoryAsKB(65536)  // 64 MB
    .withIterations(3)
    .build();

Argon2BytesGenerator generator = new Argon2BytesGenerator();
generator.init(params);
byte[] key = new byte[32];
generator.generateBytes(password.toCharArray(), key);
```

### Iteration Count Guidelines

| Algorithm | Minimum Iterations | Recommendation |
|-----------|-------------------|----------------|
| PBKDF2-HMAC-SHA256 | 310,000 | 600,000+ |
| PBKDF2-HMAC-SHA512 | 210,000 | 420,000+ |
| bcrypt | cost 10 | cost 12+ |
| Argon2id | 2 | 3+ |

### References

- OWASP Password Storage Cheat Sheet
- NIST SP 800-132 (PBKDF)
- RFC 9106 (Argon2)

---

## 8. ECB Mode Encryption

### Location
`com.retailpos.data.DataStorage`

### Vulnerability Description

Uses ECB (Electronic Codebook) mode for encryption:

```java
Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
```

Or implicitly by using "AES" without specifying mode:

```java
Cipher cipher = Cipher.getInstance("AES"); // Defaults to ECB!
```

### Problems

1. **Pattern Preservation**: Identical plaintext blocks → identical ciphertext blocks
2. **No Diffusion**: Changes don't propagate across blocks
3. **Block Substitution**: Attackers can rearrange encrypted blocks
4. **Visual Patterns**: Famous "ECB Penguin" image

### Attack Visualization

```
Plaintext:  [BLOCK1] [BLOCK2] [BLOCK1] [BLOCK3]
ECB Encrypt: [CIPHER1] [CIPHER2] [CIPHER1] [CIPHER3]
                ↑                  ↑
            Same plaintext = Same ciphertext!
```

### Real-World Examples

**1. Transaction Amounts:**

```java
// Multiple $99.99 transactions
encrypt("$99.99") → AAABBBCCCDDD
encrypt("$99.99") → AAABBBCCCDDD  // Identical!
encrypt("$99.99") → AAABBBCCCDDD  // Pattern visible

// Attacker knows popular price without decrypting
```

**2. Customer Records:**

```java
// Similar customer data
encrypt("John Doe|555-0100|...") → XXXYYY...
encrypt("Jane Doe|555-0100|...") → XXXYYY...
                    ↑↑↑
        Identical blocks reveal shared data
```

**3. Famous ECB Penguin:**

Original image → ECB encrypted image

- Shape and structure completely visible
- Only colors are encrypted
- Patterns fully preserved

### Attack Scenarios

**Block Rearrangement:**

```java
// Original transaction
[CustomerID][Amount][Timestamp]

// Attacker intercepts and rearranges
[CustomerID][Timestamp][Amount] // Still valid decryption!
```

**Frequency Analysis:**

```python
# Analyze encrypted database
ciphertext_blocks = parse_encrypted_data()
frequency = Counter(ciphertext_blocks)

# Most common block = most common plaintext
# "Unknown" → "Probably popular product/amount"
```

### Remediation

**Option 1: Use CBC Mode with Random IV**

```java
byte[] iv = new byte[16];
secureRandom.nextBytes(iv);

Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
cipher.init(Cipher.ENCRYPT_MODE, keySpec, new IvParameterSpec(iv));

byte[] ciphertext = cipher.doFinal(plaintext.getBytes());

// Prepend IV to ciphertext
byte[] result = concat(iv, ciphertext);
```

**Option 2: Use GCM Mode (Preferred)**

```java
byte[] nonce = new byte[12];
secureRandom.nextBytes(nonce);

Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
cipher.init(Cipher.ENCRYPT_MODE, keySpec, new GCMParameterSpec(128, nonce));

byte[] ciphertext = cipher.doFinal(plaintext.getBytes());

// Prepend nonce to ciphertext
byte[] result = concat(nonce, ciphertext);
```

### Mode Comparison

| Mode | Security | Performance | Authentication | Parallelizable |
|------|----------|-------------|----------------|----------------|
| ECB | ❌ Broken | Fast | No | Yes |
| CBC | ⚠️ OK with random IV | Medium | No | Decrypt only |
| CTR | ✅ Good | Fast | No | Yes |
| GCM | ✅ Best | Fast | Yes | Yes |
| CCM | ✅ Good | Medium | Yes | No |

### References

- NIST SP 800-38A (Block Cipher Modes)
- "ECB Penguin" (Wikipedia)
- CWE-327: Use of Broken Crypto

---

## Summary Matrix

| # | Vulnerability | Fix Complexity | Exploitation Difficulty | PQC Relevant |
|---|---------------|----------------|------------------------|--------------|
| 1 | Static IV Reuse | Low | Medium | No |
| 2 | Hash-as-IV | Low | Medium | No |
| 3 | Insecure Random | Very Low | Low | No |
| 4 | Deprecated Algorithms | High | Varies | **Yes** |
| 5 | MAC-then-Decrypt | Medium | High | No |
| 6 | Hardcoded Keys | Medium | Very Low | No |
| 7 | Weak Key Derivation | Low | Low | No |
| 8 | ECB Mode | Low | Medium | No |

---

## Testing Methodology

### Static Analysis

```bash
# Find hardcoded keys
grep -r "SecretKeySpec\|KeyGenerator" --include="*.java"

# Find ECB mode usage
grep -r "AES/ECB\|getInstance(\"AES\")" --include="*.java"

# Find insecure random
grep -r "new Random\|Math.random" --include="*.java"

# Find deprecated algorithms
grep -r "MD5\|SHA1\|DES" --include="*.java"
```

### Dynamic Analysis

```bash
# Monitor network traffic for patterns
tcpdump -i any -w capture.pcap port 8080

# Analyze repeated ciphertexts
wireshark capture.pcap -Y "tcp.stream eq 1"
```

### Exploitation Tools

- **Padding Oracle**: PadBuster
- **Weak Random**: John the Ripper (session token prediction)
- **Key Derivation**: Hashcat, John the Ripper
- **Pattern Analysis**: Custom Python scripts

---

This concludes the detailed vulnerability analysis. Each vulnerability represents real-world security issues found in legacy systems that require immediate remediation.
