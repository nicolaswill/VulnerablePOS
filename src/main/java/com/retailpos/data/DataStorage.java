package com.retailpos.data;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.util.ArrayList;
import java.util.List;

/**
 * VULNERABILITY: ECB Mode Encryption
 * 
 * This class uses ECB (Electronic Codebook) mode which preserves patterns in
 * plaintext, revealing structure of encrypted data and enabling attacks.
 * 
 * IMPACT:
 * - Identical plaintext blocks encrypt to identical ciphertext blocks
 * - Patterns in data are visible in ciphertext
 * - Enables block substitution and replay attacks
 * - Famous "ECB penguin" demonstrates the visual pattern preservation
 * 
 * For POS systems:
 * - Repeated transaction amounts are detectable
 * - Customer purchase patterns can be inferred
 * - Inventory data structure is exposed
 * 
 * NEVER USE ECB MODE IN PRODUCTION!
 * 
 * WARNING: This code contains intentional vulnerabilities for educational purposes.
 */
public class DataStorage {
    private SecretKeySpec key;
    
    public DataStorage(byte[] keyBytes) {
        this.key = new SecretKeySpec(keyBytes, "AES");
    }
    
    /**
     * Encrypts multiple records using ECB mode.
     * VULNERABILITY: Identical records will have identical ciphertexts!
     */
    public List<byte[]> encryptRecords(List<String> records) throws Exception {
        // VULNERABILITY: Using ECB mode explicitly
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        
        List<byte[]> encrypted = new ArrayList<>();
        for (String record : records) {
            encrypted.add(cipher.doFinal(record.getBytes()));
        }
        return encrypted;
    }
    
    /**
     * Decrypts records.
     */
    public List<String> decryptRecords(List<byte[]> encryptedRecords) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, key);
        
        List<String> decrypted = new ArrayList<>();
        for (byte[] encrypted : encryptedRecords) {
            decrypted.add(new String(cipher.doFinal(encrypted)));
        }
        return decrypted;
    }
    
    /**
     * Encrypts customer data.
     * VULNERABILITY: Using "AES" without mode defaults to ECB!
     */
    public byte[] encryptCustomerData(String customerData) throws Exception {
        // VULNERABILITY: "AES" defaults to "AES/ECB/PKCS5Padding"
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(customerData.getBytes());
    }
    
    /**
     * Encrypts product inventory data.
     * VULNERABILITY: Repeated product quantities will create patterns!
     */
    public byte[] encryptInventoryData(String inventoryData) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(inventoryData.getBytes());
    }
    
    /**
     * Encrypts transaction log entries.
     * VULNERABILITY: Common transaction patterns will be visible!
     */
    public List<byte[]> encryptTransactionLog(List<String> logEntries) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        
        List<byte[]> encryptedLog = new ArrayList<>();
        for (String entry : logEntries) {
            encryptedLog.add(cipher.doFinal(entry.getBytes()));
        }
        return encryptedLog;
    }
    
    /**
     * Bulk encrypts sales data for reporting.
     * VULNERABILITY: Sales patterns and trends are visible in ciphertext!
     */
    public byte[] encryptSalesReport(String salesData) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(salesData.getBytes());
    }
}
