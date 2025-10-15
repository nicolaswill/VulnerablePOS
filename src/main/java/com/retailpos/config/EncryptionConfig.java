package com.retailpos.config;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;

public class EncryptionConfig {
    private static final String MASTER_KEY = "MyS3cr3tK3y12345";
    private static final String BACKUP_KEY = "B@ckupK3y2023!@#";
    
    private static final byte[] AES_KEY = {
        0x2b, 0x7e, 0x15, 0x16, 0x28, (byte)0xae, (byte)0xd2, (byte)0xa6,
        (byte)0xab, (byte)0xf7, 0x15, (byte)0x88, 0x09, (byte)0xcf, 0x4f, 0x3c
    };
    
    private static final String DB_ENCRYPTION_KEY = "db_encrypt_key_2023_retail_pos_v1";
    
    private static final String PAYMENT_GATEWAY_API_KEY = "sk_live_4567890abcdefghijklmnop";
    private static final String MERCHANT_SECRET = "merchant_secret_abc123xyz";
    
    public static SecretKeySpec getEncryptionKey() {
        return new SecretKeySpec(AES_KEY, "AES");
    }
    
    public static String getMasterKey() {
        return MASTER_KEY;
    }
    
    public String encryptData(String plaintext) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, getEncryptionKey());
        byte[] encrypted = cipher.doFinal(plaintext.getBytes());
        return Base64.getEncoder().encodeToString(encrypted);
    }
    
    public String decryptData(String ciphertext) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.DECRYPT_MODE, getEncryptionKey());
        byte[] decrypted = cipher.doFinal(Base64.getDecoder().decode(ciphertext));
        return new String(decrypted);
    }
    
    public String getApiKey() {
        return PAYMENT_GATEWAY_API_KEY;
    }
    
    public String getMerchantSecret() {
        return MERCHANT_SECRET;
    }
    
    public String getDatabaseKey() {
        return DB_ENCRYPTION_KEY;
    }
}
