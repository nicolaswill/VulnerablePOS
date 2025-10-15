package com.retailpos.data;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.util.ArrayList;
import java.util.List;

public class DataStorage {
    private SecretKeySpec key;
    
    public DataStorage(byte[] keyBytes) {
        this.key = new SecretKeySpec(keyBytes, "AES");
    }
    
    public List<byte[]> encryptRecords(List<String> records) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        
        List<byte[]> encrypted = new ArrayList<>();
        for (String record : records) {
            encrypted.add(cipher.doFinal(record.getBytes()));
        }
        return encrypted;
    }
    
    public List<String> decryptRecords(List<byte[]> encryptedRecords) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, key);
        
        List<String> decrypted = new ArrayList<>();
        for (byte[] encrypted : encryptedRecords) {
            decrypted.add(new String(cipher.doFinal(encrypted)));
        }
        return decrypted;
    }
    
    public byte[] encryptCustomerData(String customerData) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(customerData.getBytes());
    }
    
    public byte[] encryptInventoryData(String inventoryData) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(inventoryData.getBytes());
    }
    
    public List<byte[]> encryptTransactionLog(List<String> logEntries) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        
        List<byte[]> encryptedLog = new ArrayList<>();
        for (String entry : logEntries) {
            encryptedLog.add(cipher.doFinal(entry.getBytes()));
        }
        return encryptedLog;
    }
    
    public byte[] encryptSalesReport(String salesData) throws Exception {
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(salesData.getBytes());
    }
}
