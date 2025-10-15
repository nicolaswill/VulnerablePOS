package com.retailpos.secure;

import java.security.*;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.util.Base64;

/**
 * SECURE IMPLEMENTATION: Modern Cryptographic Practices
 * 
 * This class demonstrates the CORRECT cryptographic algorithms to use:
 * - PBKDF2 with SHA-256 for password hashing
 * - SHA-256 or SHA-3 for signatures and integrity
 * - AES-256 for symmetric encryption
 * - RSA-3072+ or ECC for asymmetric crypto
 * - Preparing for post-quantum cryptography migration
 * 
 * FIXES:
 * ✓ No MD5/SHA-1 - uses SHA-256
 * ✓ No DES - uses AES-256
 * ✓ No RSA-1024 - uses RSA-3072 or ECC
 * ✓ PBKDF2 for password hashing
 * ✓ Planning for PQC migration
 */
public class ModernCrypto {
    private static final int PBKDF2_ITERATIONS = 310000;
    private static final int SALT_LENGTH = 16;
    private SecureRandom secureRandom;
    
    public ModernCrypto() {
        this.secureRandom = new SecureRandom();
    }
    
    /**
     * Hashes passwords using PBKDF2-HMAC-SHA256.
     * SECURE: Slow, salted, iterated hashing.
     */
    public String hashPassword(String password) throws Exception {
        // Generate random salt
        byte[] salt = new byte[SALT_LENGTH];
        secureRandom.nextBytes(salt);
        
        return hashPassword(password, salt);
    }
    
    /**
     * Hashes password with provided salt.
     */
    public String hashPassword(String password, byte[] salt) throws Exception {
        PBEKeySpec spec = new PBEKeySpec(
            password.toCharArray(),
            salt,
            PBKDF2_ITERATIONS,
            256
        );
        
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] hash = factory.generateSecret(spec).getEncoded();
        
        // Store salt + hash together
        byte[] combined = new byte[salt.length + hash.length];
        System.arraycopy(salt, 0, combined, 0, salt.length);
        System.arraycopy(hash, 0, combined, salt.length, hash.length);
        
        return Base64.getEncoder().encodeToString(combined);
    }
    
    /**
     * Verifies a password against stored hash.
     */
    public boolean verifyPassword(String password, String storedHash) throws Exception {
        byte[] combined = Base64.getDecoder().decode(storedHash);
        
        // Extract salt
        byte[] salt = new byte[SALT_LENGTH];
        System.arraycopy(combined, 0, salt, 0, SALT_LENGTH);
        
        // Hash provided password with same salt
        String computedHash = hashPassword(password, salt);
        
        // Constant-time comparison
        return MessageDigest.isEqual(
            computedHash.getBytes(),
            storedHash.getBytes()
        );
    }
    
    /**
     * Signs receipts using SHA-256 with RSA.
     * SECURE: SHA-256 instead of SHA-1.
     */
    public String signReceipt(String receipt, PrivateKey key) throws Exception {
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initSign(key);
        signature.update(receipt.getBytes());
        return Base64.getEncoder().encodeToString(signature.sign());
    }
    
    /**
     * Verifies receipt signature.
     */
    public boolean verifyReceipt(String receipt, String signatureStr, PublicKey key)
            throws Exception {
        Signature signature = Signature.getInstance("SHA256withRSA");
        signature.initVerify(key);
        signature.update(receipt.getBytes());
        byte[] signatureBytes = Base64.getDecoder().decode(signatureStr);
        return signature.verify(signatureBytes);
    }
    
    /**
     * Generates AES-256 key for sensitive data encryption.
     * SECURE: 256-bit keys, not DES.
     */
    public SecretKey generateEncryptionKey() throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        keyGen.init(256, secureRandom);
        return keyGen.generateKey();
    }
    
    /**
     * Generates RSA-3072 key pair.
     * SECURE: 3072-bit keys minimum (NIST recommendation).
     * NOTE: Plan migration to PQC algorithms (CRYSTALS-Dilithium, etc.)
     */
    public KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(3072, secureRandom);
        return keyGen.generateKeyPair();
    }
    
    /**
     * Generates ECC key pair (alternative to RSA).
     * SECURE: ECC-256 provides similar security to RSA-3072.
     * NOTE: Also not post-quantum secure, plan PQC migration.
     */
    public KeyPair generateECCKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("EC");
        keyGen.initialize(256, secureRandom);
        return keyGen.generateKeyPair();
    }
    
    /**
     * Computes SHA-256 checksum of transaction data.
     * SECURE: SHA-256 instead of MD5.
     */
    public String computeChecksum(String data) throws Exception {
        MessageDigest sha256 = MessageDigest.getInstance("SHA-256");
        byte[] digest = sha256.digest(data.getBytes());
        
        StringBuilder hexString = new StringBuilder();
        for (byte b : digest) {
            String hex = Integer.toHexString(0xff & b);
            if (hex.length() == 1) hexString.append('0');
            hexString.append(hex);
        }
        return hexString.toString();
    }
    
    /**
     * Computes HMAC for message authentication.
     * SECURE: HMAC-SHA256 for authenticated messages.
     */
    public String computeHMAC(String data, SecretKey key) throws Exception {
        javax.crypto.Mac mac = javax.crypto.Mac.getInstance("HmacSHA256");
        mac.init(key);
        byte[] macBytes = mac.doFinal(data.getBytes());
        return Base64.getEncoder().encodeToString(macBytes);
    }
}
