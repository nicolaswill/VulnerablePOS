package com.retailpos.config;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;

/**
 * VULNERABILITY: Hardcoded Cryptographic Keys
 * 
 * This class embeds encryption keys directly in source code, making them
 * accessible to anyone with access to the binary, eliminating encryption security.
 * 
 * IMPACT:
 * - Keys are easily extracted through decompilation
 * - All deployed systems share the same keys
 * - Keys cannot be rotated without redeploying code
 * - Violates PCI DSS and compliance requirements
 * - Single compromise affects ALL installations
 * 
 * WARNING: This code contains intentional vulnerabilities for educational purposes.
 */
public class EncryptionConfig {
    // VULNERABILITY: Hardcoded master key in plaintext!
    private static final String MASTER_KEY = "MyS3cr3tK3y12345";
    private static final String BACKUP_KEY = "B@ckupK3y2023!@#";
    
    // VULNERABILITY: Hardcoded AES key as byte array
    private static final byte[] AES_KEY = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, (byte)0xae, (byte)0xd2, (byte)0xa6,
        (byte)0xab, (byte)0xf7, 0x15, (byte)0x88, 0x09, (byte)0xcf, 0x4f, 0x3c
    };
    
    // VULNERABILITY: Hardcoded database encryption key
    private static final String DB_ENCRYPTION_KEY = "db_encrypt_key_2023_retail_pos_v1";
    
    // VULNERABILITY: Hardcoded API keys
    private static final String PAYMENT_GATEWAY_API_KEY = "sk_live_4567890abcdefghijklmnop";
    private static final String MERCHANT_SECRET = "merchant_secret_abc123xyz";
    
    /**
     * Returns the hardcoded encryption key.
     * VULNERABILITY: Same key used everywhere!
     */
    public static SecretKeySpec getEncryptionKey() {
        return new SecretKeySpec(AES_KEY, "AES");
    }
    
    /**
     * Returns master key for critical operations.
     * VULNERABILITY: Hardcoded in plaintext!
     */
    public static String getMasterKey() {
        return MASTER_KEY;
    }
    
    /**
     * Encrypts data using hardcoded key.
     * VULNERABILITY: Everyone has the same key!
     */
    public String encryptData(String plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, getEncryptionKey());
        byte[] encrypted = cipher.doFinal(plaintext.getBytes());
        return Base64.getEncoder().encodeToString(encrypted);
    }
    
    /**
     * Decrypts data using hardcoded key.
     */
    public String decryptData(String ciphertext) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.DECRYPT_MODE, getEncryptionKey());
        byte[] decrypted = cipher.doFinal(Base64.getDecoder().decode(ciphertext));
        return new String(decrypted);
    }
    
    /**
     * Returns API key for payment gateway.
     * VULNERABILITY: Hardcoded API credentials!
     */
    public String getApiKey() {
        return PAYMENT_GATEWAY_API_KEY;
    }
    
    /**
     * Returns merchant secret for signing requests.
     * VULNERABILITY: Hardcoded secret!
     */
    public String getMerchantSecret() {
        return MERCHANT_SECRET;
    }
    
    /**
     * Returns database encryption key.
     * VULNERABILITY: Hardcoded database credentials!
     */
    public String getDatabaseKey() {
        return DB_ENCRYPTION_KEY;
    }
}
