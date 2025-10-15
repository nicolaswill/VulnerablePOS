package com.retailpos.secure;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * SECURE IMPLEMENTATION: Proper Payment Encryption
 * 
 * This class demonstrates the CORRECT way to encrypt payment data:
 * - Uses AES-GCM authenticated encryption mode
 * - Generates cryptographically random nonces for each operation
 * - Nonces are unique and never reused
 * - Provides both confidentiality and authenticity
 * 
 * FIXES:
 * ✓ No static IV - generates random nonce per encryption
 * ✓ GCM mode provides authenticated encryption
 * ✓ Uses SecureRandom for nonce generation
 * ✓ Nonce is prepended to ciphertext (safe to transmit)
 * ✓ Protects against tampering with authentication tag
 */
public class SecurePaymentEncryption {
    private static final int GCM_TAG_LENGTH = 128; // bits
    private static final int GCM_NONCE_LENGTH = 12; // bytes (96 bits recommended for GCM)
    
    private SecretKeySpec keySpec;
    private SecureRandom secureRandom;
    
    public SecurePaymentEncryption(byte[] key) {
        this.keySpec = new SecretKeySpec(key, "AES");
        this.secureRandom = new SecureRandom();
    }
    
    /**
     * Encrypts credit card data using AES-GCM with a random nonce.
     * SECURE: Each encryption uses a unique, random nonce.
     */
    public String encryptCardData(String cardNumber) throws Exception {
        // Generate random nonce
        byte[] nonce = new byte[GCM_NONCE_LENGTH];
        secureRandom.nextBytes(nonce);
        
        // Setup GCM cipher
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, nonce);
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, spec);
        
        // Encrypt
        byte[] ciphertext = cipher.doFinal(cardNumber.getBytes());
        
        // Combine nonce + ciphertext
        byte[] combined = new byte[nonce.length + ciphertext.length];
        System.arraycopy(nonce, 0, combined, 0, nonce.length);
        System.arraycopy(ciphertext, 0, combined, nonce.length, ciphertext.length);
        
        return Base64.getEncoder().encodeToString(combined);
    }
    
    /**
     * Decrypts credit card data.
     * SECURE: Extracts nonce and verifies authentication tag.
     */
    public String decryptCardData(String encryptedData) throws Exception {
        byte[] combined = Base64.getDecoder().decode(encryptedData);
        
        // Extract nonce and ciphertext
        byte[] nonce = new byte[GCM_NONCE_LENGTH];
        byte[] ciphertext = new byte[combined.length - GCM_NONCE_LENGTH];
        System.arraycopy(combined, 0, nonce, 0, GCM_NONCE_LENGTH);
        System.arraycopy(combined, GCM_NONCE_LENGTH, ciphertext, 0, ciphertext.length);
        
        // Decrypt and verify
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, nonce);
        cipher.init(Cipher.DECRYPT_MODE, keySpec, spec);
        
        byte[] plaintext = cipher.doFinal(ciphertext);
        return new String(plaintext);
    }
    
    /**
     * Encrypts CVV with additional authenticated data.
     * SECURE: Uses AAD to bind CVV to transaction context.
     */
    public String encryptCVV(String cvv, String transactionId) throws Exception {
        byte[] nonce = new byte[GCM_NONCE_LENGTH];
        secureRandom.nextBytes(nonce);
        
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        GCMParameterSpec spec = new GCMParameterSpec(GCM_TAG_LENGTH, nonce);
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, spec);
        
        // Add transaction ID as AAD for binding
        cipher.updateAAD(transactionId.getBytes());
        
        byte[] ciphertext = cipher.doFinal(cvv.getBytes());
        
        byte[] combined = new byte[nonce.length + ciphertext.length];
        System.arraycopy(nonce, 0, combined, 0, nonce.length);
        System.arraycopy(ciphertext, 0, combined, nonce.length, ciphertext.length);
        
        return Base64.getEncoder().encodeToString(combined);
    }
}
