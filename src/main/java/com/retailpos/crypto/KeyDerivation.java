package com.retailpos.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;
import java.util.Arrays;

/**
 * VULNERABILITY: Weak Key Derivation
 * 
 * This class derives encryption keys from passwords using simple hashing,
 * enabling dictionary and brute-force attacks on encrypted data.
 * 
 * IMPACT:
 * - Keys can be brute-forced from common passwords
 * - No salt means rainbow tables can be used
 * - Single hash iteration is extremely fast for attackers
 * - Derived keys are deterministic and predictable
 * 
 * CORRECT APPROACH: Use PBKDF2, bcrypt, scrypt, or Argon2 with:
 * - High iteration counts (310,000+ for PBKDF2)
 * - Random salts
 * - Memory-hard algorithms
 * 
 * WARNING: This code contains intentional vulnerabilities for educational purposes.
 */
public class KeyDerivation {
    
    /**
     * Derives an encryption key from a password using SHA-256.
     * VULNERABILITY: Single hash iteration, no salt, easily brute-forced!
     */
    public SecretKeySpec deriveKeyFromPassword(String password) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] key = sha.digest(password.getBytes());
        // Truncate to 128 bits for AES-128
        key = Arrays.copyOf(key, 16);
        return new SecretKeySpec(key, "AES");
    }
    
    /**
     * Encrypts data with password-derived key.
     * VULNERABILITY: Weak key derivation makes this easy to attack!
     */
    public byte[] encryptWithPassword(String password, String data) 
            throws Exception {
        SecretKeySpec key = deriveKeyFromPassword(password);
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data.getBytes());
    }
    
    /**
     * Decrypts data with password-derived key.
     */
    public String decryptWithPassword(String password, byte[] encryptedData) 
            throws Exception {
        SecretKeySpec key = deriveKeyFromPassword(password);
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.DECRYPT_MODE, key);
        return new String(cipher.doFinal(encryptedData));
    }
    
    /**
     * Derives a store-specific encryption key.
     * VULNERABILITY: MD5 is broken, and store IDs are predictable!
     */
    public SecretKeySpec deriveStoreKey(String storeId) throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] key = md5.digest(("STORE_" + storeId).getBytes());
        return new SecretKeySpec(key, "AES");
    }
    
    /**
     * Derives employee-specific key from employee ID.
     * VULNERABILITY: Employee IDs are sequential numbers!
     */
    public SecretKeySpec deriveEmployeeKey(int employeeId) throws Exception {
        String keyMaterial = "EMPLOYEE_" + employeeId;
        MessageDigest sha = MessageDigest.getInstance("SHA-1");
        byte[] key = sha.digest(keyMaterial.getBytes());
        key = Arrays.copyOf(key, 16);
        return new SecretKeySpec(key, "AES");
    }
    
    /**
     * Creates a "secure" backup key from date.
     * VULNERABILITY: Date-based keys are trivially guessable!
     */
    public SecretKeySpec generateBackupKey(String date) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] key = sha.digest(("BACKUP_" + date).getBytes());
        key = Arrays.copyOf(key, 32);
        return new SecretKeySpec(key, "AES");
    }
}
