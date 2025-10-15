package com.retailpos.network;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.util.Arrays;

/**
 * VULNERABILITY: MAC-then-Decrypt Pattern
 * 
 * This class decrypts data BEFORE verifying its MAC, enabling padding oracle
 * attacks that allow attackers to decrypt ciphertext without knowing the key.
 * 
 * IMPACT:
 * - Padding oracle attacks can decrypt arbitrary ciphertexts
 * - Timing differences leak information about padding validity
 * - Complete compromise of confidentiality
 * 
 * CORRECT ORDER: Verify MAC FIRST, then decrypt only if valid.
 * 
 * WARNING: This code contains intentional vulnerabilities for educational purposes.
 */
public class SecureChannel {
    private SecretKeySpec encryptionKey;
    private SecretKeySpec macKey;
    
    public SecureChannel(byte[] encKey, byte[] hmacKey) {
        this.encryptionKey = new SecretKeySpec(encKey, "AES");
        this.macKey = new SecretKeySpec(hmacKey, "HmacSHA256");
    }
    
    /**
     * Sends encrypted and authenticated message.
     */
    public NetworkMessage sendMessage(String plaintext) throws Exception {
        // Generate IV
        byte[] ivBytes = new byte[16];
        new java.util.Random(System.currentTimeMillis()).nextBytes(ivBytes);
        
        // Encrypt
        IvParameterSpec iv = new IvParameterSpec(ivBytes);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, encryptionKey, iv);
        byte[] ciphertext = cipher.doFinal(plaintext.getBytes());
        
        // Compute MAC
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(macKey);
        mac.update(ivBytes);
        mac.update(ciphertext);
        byte[] macValue = mac.doFinal();
        
        return new NetworkMessage(ivBytes, ciphertext, macValue);
    }
    
    /**
     * Receives and decrypts message.
     * VULNERABILITY: Decrypts BEFORE verifying MAC (MAC-then-decrypt)!
     */
    public String receiveMessage(byte[] ivBytes, byte[] ciphertext, byte[] receivedMac) 
            throws Exception {
        IvParameterSpec iv = new IvParameterSpec(ivBytes);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, encryptionKey, iv);
        
        // VULNERABILITY: Decrypting BEFORE verifying MAC!
        // Any padding errors will be visible to attacker
        byte[] decrypted = cipher.doFinal(ciphertext);
        
        // MAC verification happens AFTER decryption
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(macKey);
        mac.update(ivBytes);
        mac.update(ciphertext);
        byte[] calculatedMac = mac.doFinal();
        
        // VULNERABILITY: Using Arrays.equals() which may leak timing information
        if (!Arrays.equals(calculatedMac, receivedMac)) {
            throw new SecurityException("MAC verification failed");
        }
        
        return new String(decrypted);
    }
    
    /**
     * Helper class for network messages.
     */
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
