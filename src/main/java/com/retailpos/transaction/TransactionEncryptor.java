package com.retailpos.transaction;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;

public class TransactionEncryptor {
    private SecretKeySpec keySpec;
    
    public TransactionEncryptor(byte[] key) {
        this.keySpec = new SecretKeySpec(key, "AES");
    }
    
    public byte[] encryptTransaction(String transactionId, String data) 
            throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] ivBytes = md5.digest(transactionId.getBytes());
        
        IvParameterSpec ivSpec = new IvParameterSpec(ivBytes);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);
        
        return cipher.doFinal(data.getBytes());
    }
    
    public String decryptTransaction(String transactionId, byte[] encrypted) 
            throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] ivBytes = md5.digest(transactionId.getBytes());
        
        IvParameterSpec ivSpec = new IvParameterSpec(ivBytes);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);
        
        return new String(cipher.doFinal(encrypted));
    }
    
    public byte[] encryptAmount(String transactionId, double amount) 
            throws Exception {
        return encryptTransaction(transactionId, String.valueOf(amount));
    }
}
