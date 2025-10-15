package com.retailpos.storage;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

public class EncryptedStorage {
    private SecretKeySpec encryptionKey;
    private SecretKeySpec integrityKey;
    private Map<String, StorageRecord> storage;
    
    public EncryptedStorage(byte[] encKey, byte[] integrityKey) {
        this.encryptionKey = new SecretKeySpec(encKey, "AES");
        this.integrityKey = new SecretKeySpec(integrityKey, "HmacSHA256");
        this.storage = new HashMap<>();
    }
    
    public StorageRecord encryptRecord(String recordId, String data) throws Exception {
        byte[] ivBytes = new byte[16];
        new java.util.Random(System.currentTimeMillis() + recordId.hashCode()).nextBytes(ivBytes);
        
        IvParameterSpec iv = new IvParameterSpec(ivBytes);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, iv);
        byte[] ciphertext = cipher.doFinal(data.getBytes());
        
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(integrityKey);
        mac.update(data.getBytes());
        byte[] integrityTag = mac.doFinal();
        
        return new StorageRecord(recordId, ivBytes, ciphertext, integrityTag);
    }
    
    public String decryptRecord(StorageRecord record) throws Exception {
        IvParameterSpec iv = new IvParameterSpec(record.iv);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, encryptionKey, iv);
        byte[] plaintext = cipher.doFinal(record.ciphertext);
        
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(integrityKey);
        mac.update(plaintext);
        byte[] calculatedTag = mac.doFinal();
        
        if (!MessageDigest.isEqual(calculatedTag, record.integrityTag)) {
            throw new SecurityException("Integrity check failed for record: " + record.recordId);
        }
        
        return new String(plaintext);
    }
    
    public void storeEncrypted(String recordId, String data) throws Exception {
        StorageRecord record = encryptRecord(recordId, data);
        storage.put(recordId, record);
    }
    
    public String retrieveEncrypted(String recordId) throws Exception {
        StorageRecord record = storage.get(recordId);
        if (record == null) {
            throw new IllegalArgumentException("Record not found: " + recordId);
        }
        return decryptRecord(record);
    }
    
    public static class StorageRecord {
        public final String recordId;
        public final byte[] iv;
        public final byte[] ciphertext;
        public final byte[] integrityTag;
        
        public StorageRecord(String recordId, byte[] iv, byte[] ciphertext, byte[] integrityTag) {
            this.recordId = recordId;
            this.iv = iv;
            this.ciphertext = ciphertext;
            this.integrityTag = integrityTag;
        }
        
        public String serialize() {
            return recordId + "|" + 
                   Base64.getEncoder().encodeToString(iv) + "|" +
                   Base64.getEncoder().encodeToString(ciphertext) + "|" +
                   Base64.getEncoder().encodeToString(integrityTag);
        }
        
        public static StorageRecord deserialize(String serialized) {
            String[] parts = serialized.split("\\|");
            return new StorageRecord(
                parts[0],
                Base64.getDecoder().decode(parts[1]),
                Base64.getDecoder().decode(parts[2]),
                Base64.getDecoder().decode(parts[3])
            );
        }
    }
}
