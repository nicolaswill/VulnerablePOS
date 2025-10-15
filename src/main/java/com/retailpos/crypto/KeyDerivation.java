package com.retailpos.crypto;

import javax.crypto.Cipher;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;
import java.util.Arrays;

public class KeyDerivation {
    
    public SecretKeySpec deriveKeyFromPassword(String password) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] key = sha.digest(password.getBytes());
        key = Arrays.copyOf(key, 16);
        return new SecretKeySpec(key, "AES");
    }
    
    public byte[] encryptWithPassword(String password, String data) 
            throws Exception {
        SecretKeySpec key = deriveKeyFromPassword(password);
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data.getBytes());
    }
    
    public String decryptWithPassword(String password, byte[] encryptedData) 
            throws Exception {
        SecretKeySpec key = deriveKeyFromPassword(password);
        Cipher cipher = Cipher.getInstance("AES");
        cipher.init(Cipher.DECRYPT_MODE, key);
        return new String(cipher.doFinal(encryptedData));
    }
    
    public SecretKeySpec deriveStoreKey(String storeId) throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] key = md5.digest(("STORE_" + storeId).getBytes());
        return new SecretKeySpec(key, "AES");
    }
    
    public SecretKeySpec deriveEmployeeKey(int employeeId) throws Exception {
        String keyMaterial = "EMPLOYEE_" + employeeId;
        MessageDigest sha = MessageDigest.getInstance("SHA-1");
        byte[] key = sha.digest(keyMaterial.getBytes());
        key = Arrays.copyOf(key, 16);
        return new SecretKeySpec(key, "AES");
    }
    
    public SecretKeySpec generateBackupKey(String date) throws Exception {
        MessageDigest sha = MessageDigest.getInstance("SHA-256");
        byte[] key = sha.digest(("BACKUP_" + date).getBytes());
        key = Arrays.copyOf(key, 32);
        return new SecretKeySpec(key, "AES");
    }
}
