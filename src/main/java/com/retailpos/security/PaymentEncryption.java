package com.retailpos.security;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;

/**
 * VULNERABILITY: Static IV Reuse in CBC Mode
 * 
 * This class demonstrates the critical security flaw of reusing the same
 * initialization vector (IV) across all encryption operations. This allows
 * attackers to identify patterns in encrypted payment data.
 * 
 * IMPACT: Attackers can detect when the same card is used multiple times,
 * enabling tracking, profiling, and replay attacks.
 * 
 * WARNING: This code contains intentional vulnerabilities for educational purposes.
 * NEVER use this in production!
 */
public class PaymentEncryption {
    // VULNERABILITY: Static, hardcoded IV
    private static final byte[] FIXED_IV = {
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
        0x08, 0x09, 0x0A, 0x0B, 0x0C, 0x0D, 0x0E, 0x0F
    };
    
    private SecretKeySpec keySpec;
    private IvParameterSpec ivSpec;
    
    public PaymentEncryption(byte[] key) {
        this.keySpec = new SecretKeySpec(key, "AES");
        this.ivSpec = new IvParameterSpec(FIXED_IV);
    }
    
    /**
     * Encrypts credit card data using AES-CBC with a STATIC IV.
     * VULNERABILITY: The same IV is used for all encryption operations!
     */
    public String encryptCardData(String cardNumber) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);
        byte[] encrypted = cipher.doFinal(cardNumber.getBytes());
        return Base64.getEncoder().encodeToString(encrypted);
    }
    
    /**
     * Decrypts credit card data.
     */
    public String decryptCardData(String encryptedData) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);
        byte[] decrypted = cipher.doFinal(Base64.getDecoder().decode(encryptedData));
        return new String(decrypted);
    }
    
    /**
     * Encrypts CVV data - also vulnerable to IV reuse!
     */
    public String encryptCVV(String cvv) throws Exception {
        return encryptCardData(cvv);
    }
}
