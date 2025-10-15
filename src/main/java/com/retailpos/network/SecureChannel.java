package com.retailpos.network;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;

public class SecureChannel {
    private SecretKeySpec encryptionKey;
    private SecretKeySpec macKey;
    
    public SecureChannel(byte[] encKey, byte[] hmacKey) {
        this.encryptionKey = new SecretKeySpec(encKey, "AES");
        this.macKey = new SecretKeySpec(hmacKey, "HmacSHA256");
    }
    
    public NetworkMessage sendMessage(String plaintext) throws Exception {
        byte[] ivBytes = new byte[16];
        new java.util.Random(System.currentTimeMillis()).nextBytes(ivBytes);
        
        // Encrypt
        IvParameterSpec iv = new IvParameterSpec(ivBytes);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, iv);
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes());
        
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(macKey);
        mac.update(ivBytes);
        mac.update(ciphertext);
        byte[] macValue = mac.doFinal();
        
        return new NetworkMessage(ivBytes, ciphertext, macValue);
    }
    
    public String receiveMessage(byte[] ivBytes, byte[] ciphertext, byte[] receivedMac) 
            throws Exception {
        IvParameterSpec iv = new IvParameterSpec(ivBytes);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, encryptionKey, iv);
        
        byte[] decrypted = cipher.doFinal(ciphertext);
        
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(macKey);
        mac.update(ivBytes);
        mac.update(ciphertext);
        byte[] calculatedMac = mac.doFinal();
        
        if (!Arrays.equals(calculatedMac, receivedMac)) {
            throw new SecurityException("MAC verification failed");
        }
        
        return new String(decrypted);
    }
    
    public static class NetworkMessage {
        public final byte[] iv;
        public final byte[] ciphertext;
        public final byte[] mac;
        
        public NetworkMessage(byte[] iv, byte[] ciphertext, byte[] mac) {
            this.iv = iv;
            this.ciphertext = ciphertext;
            this.mac = mac;
        }
    }
}
