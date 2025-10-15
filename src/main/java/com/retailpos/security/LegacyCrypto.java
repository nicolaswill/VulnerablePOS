package com.retailpos.security;

import java.security.*;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.util.Base64;

/**
 * VULNERABILITY: Deprecated Cryptographic Algorithms
 * 
 * This legacy POS system uses cryptographically broken algorithms like MD5, 
 * SHA-1, DES, and RSA-1024 that are vulnerable to collision and brute-force attacks.
 * 
 * IMPACT:
 * - MD5/SHA-1: Collision attacks can forge signatures and hashes
 * - DES: 56-bit keys can be brute-forced in hours
 * - RSA-1024: Can be factored with sufficient computing power
 * - None of these are post-quantum secure
 * 
 * PQC RELEVANCE: These algorithms will be completely broken by quantum computers.
 * Organizations must plan migration to post-quantum cryptography.
 * 
 * WARNING: This code contains intentional vulnerabilities for educational purposes.
 */
public class LegacyCrypto {
    
    /**
     * Hashes passwords using MD5.
     * VULNERABILITY: MD5 is cryptographically broken with known collisions!
     */
    public String hashPassword(String password) throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] hash = md5.digest(password.getBytes());
        return Base64.getEncoder().encodeToString(hash);
    }
    
    /**
     * Signs receipts using SHA1withRSA.
     * VULNERABILITY: SHA-1 has known collision vulnerabilities!
     */
    public String signReceipt(String receipt, PrivateKey key) throws Exception {
        Signature signature = Signature.getInstance("SHA1withRSA");
        signature.initSign(key);
        signature.update(receipt.getBytes());
        return Base64.getEncoder().encodeToString(signature.sign());
    }
    
    /**
     * Verifies receipt signature.
     */
    public boolean verifyReceipt(String receipt, String signatureStr, PublicKey key) 
            throws Exception {
        Signature signature = Signature.getInstance("SHA1withRSA");
        signature.initVerify(key);
        signature.update(receipt.getBytes());
        byte[] signatureBytes = Base64.getDecoder().decode(signatureStr);
        return signature.verify(signatureBytes);
    }
    
    /**
     * Encrypts sensitive data using DES.
     * VULNERABILITY: DES has only 56-bit keys, easily brute-forced!
     */
    public byte[] encryptSensitiveData(String data) throws Exception {
        KeyGenerator keyGen = KeyGenerator.getInstance("DES");
        keyGen.init(56);
        SecretKey key = keyGen.generateKey();
        
        Cipher cipher = Cipher.getInstance("DES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(data.getBytes());
    }
    
    /**
     * Generates RSA key pair with only 1024 bits.
     * VULNERABILITY: RSA-1024 is deprecated and can be factored!
     * NOT POST-QUANTUM SECURE!
     */
    public KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator keyGen = KeyPairGenerator.getInstance("RSA");
        keyGen.initialize(1024); // VULNERABLE: Too small!
        return keyGen.generateKeyPair();
    }
    
    /**
     * Computes MD5 checksum of transaction data.
     * VULNERABILITY: Attackers can create collisions!
     */
    public String computeChecksum(String data) throws Exception {
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] digest = md5.digest(data.getBytes());
        StringBuilder hexString = new StringBuilder();
        for (byte b : digest) {
            String hex = Integer.toHexString(0xff & b);
            if (hex.length() == 1) hexString.append('0');
            hexString.append(hex);
        }
        return hexString.toString();
    }
}
