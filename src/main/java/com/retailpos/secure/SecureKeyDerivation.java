package com.retailpos.secure;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.security.spec.KeySpec;
import java.util.Base64;

/**
 * SECURE IMPLEMENTATION: Proper Key Derivation
 * 
 * This class demonstrates the CORRECT way to derive keys from passwords:
 * - Uses PBKDF2 with HMAC-SHA256
 * - Implements high iteration count (310,000+)
 * - Generates cryptographically random salts
 * - Salts are stored with derived keys
 * - Uses modern, approved algorithms
 * 
 * FIXES:
 * ✓ PBKDF2 instead of simple hashing
 * ✓ 310,000 iterations (OWASP 2023 recommendation)
 * ✓ Random salts per derivation
 * ✓ 256-bit output for AES-256
 * ✓ Salt stored with ciphertext
 */
public class SecureKeyDerivation {
    // OWASP recommends 310,000 iterations for PBKDF2-HMAC-SHA256 (2023)
    private static final int PBKDF2_ITERATIONS = 310000;
    private static final int KEY_LENGTH = 256; // bits
    private static final int SALT_LENGTH = 16; // bytes
    
    private SecureRandom secureRandom;
    
    public SecureKeyDerivation() {
        this.secureRandom = new SecureRandom();
    }
    
    /**
     * Container for derived key and its salt.
     */
    public static class DerivedKey {
        public final SecretKeySpec key;
        public final byte[] salt;
        
        public DerivedKey(SecretKeySpec key, byte[] salt) {
            this.key = key;
            this.salt = salt;
        }
        
        public String getSaltBase64() {
            return Base64.getEncoder().encodeToString(salt);
        }
    }
    
    /**
     * Derives a key from a password with a new random salt.
     * SECURE: Uses PBKDF2 with high iteration count and random salt.
     */
    public DerivedKey deriveKeyFromPassword(String password) throws Exception {
        // Generate random salt
        byte[] salt = new byte[SALT_LENGTH];
        secureRandom.nextBytes(salt);
        
        return deriveKeyFromPassword(password, salt);
    }
    
    /**
     * Derives a key from a password with a provided salt.
     * Used when decrypting data with a known salt.
     */
    public DerivedKey deriveKeyFromPassword(String password, byte[] salt) throws Exception {
        KeySpec spec = new PBEKeySpec(
            password.toCharArray(),
            salt,
            PBKDF2_ITERATIONS,
            KEY_LENGTH
        );
        
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] keyBytes = factory.generateSecret(spec).getEncoded();
        
        SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
        return new DerivedKey(key, salt);
    }
    
    /**
     * Derives a key with custom parameters (for special use cases).
     */
    public DerivedKey deriveKeyWithParameters(String password, byte[] salt, 
                                             int iterations, int keyLengthBits) throws Exception {
        KeySpec spec = new PBEKeySpec(
            password.toCharArray(),
            salt,
            iterations,
            keyLengthBits
        );
        
        SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
        byte[] keyBytes = factory.generateSecret(spec).getEncoded();
        
        SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
        return new DerivedKey(key, salt);
    }
    
    /**
     * Example: Encrypts data with a password-derived key.
     * Note: In production, use the secure encryption classes.
     */
    public byte[] encryptWithPassword(String password, String data) throws Exception {
        DerivedKey derivedKey = deriveKeyFromPassword(password);
        
        // In production, use SecurePaymentEncryption or similar
        // This is just a demonstration
        javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
        byte[] nonce = new byte[12];
        secureRandom.nextBytes(nonce);
        
        cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, derivedKey.key,
            new javax.crypto.spec.GCMParameterSpec(128, nonce));
        
        byte[] ciphertext = cipher.doFinal(data.getBytes());
        
        // Combine salt + nonce + ciphertext
        byte[] result = new byte[derivedKey.salt.length + nonce.length + ciphertext.length];
        System.arraycopy(derivedKey.salt, 0, result, 0, derivedKey.salt.length);
        System.arraycopy(nonce, 0, result, derivedKey.salt.length, nonce.length);
        System.arraycopy(ciphertext, 0, result, derivedKey.salt.length + nonce.length, ciphertext.length);
        
        return result;
    }
}
