package com.retailpos.transaction;

import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.security.MessageDigest;

/**
 * VULNERABILITY: Using Hash Output as IV
 * 
 * This class generates IVs by hashing predictable data like transaction IDs.
 * This creates deterministic IVs that completely undermine encryption security.
 * 
 * IMPACT: Sequential transaction IDs produce predictable IVs, allowing attackers
 * to exploit relationships between ciphertexts and potentially decrypt data.
 * 
 * ADDITIONAL ISSUES:
 * - MD5 is cryptographically broken
 * - Transaction IDs are sequential and predictable
 * - Same transaction ID always produces same IV
 * 
 * WARNING: This code contains intentional vulnerabilities for educational purposes.
 */
public class TransactionEncryptor {
    private SecretKeySpec keySpec;
    
    public TransactionEncryptor(byte[] key) {
        this.keySpec = new SecretKeySpec(key, "AES");
    }
    
    /**
     * Encrypts transaction data using an IV derived from the transaction ID.
     * VULNERABILITY: The IV is deterministically derived from a predictable value!
     */
    public byte[] encryptTransaction(String transactionId, String data) 
            throws Exception {
        // VULNERABILITY: Using MD5 hash of transaction ID as IV
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] ivBytes = md5.digest(transactionId.getBytes());
        
        IvParameterSpec ivSpec = new IvParameterSpec(ivBytes);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, keySpec, ivSpec);
        
        return cipher.doFinal(data.getBytes());
    }
    
    /**
     * Decrypts transaction data.
     * Note: Same predictable IV generation process.
     */
    public String decryptTransaction(String transactionId, byte[] encrypted) 
            throws Exception {
        // VULNERABILITY: Deriving IV from transaction ID again
        MessageDigest md5 = MessageDigest.getInstance("MD5");
        byte[] ivBytes = md5.digest(transactionId.getBytes());
        
        IvParameterSpec ivSpec = new IvParameterSpec(ivBytes);
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, keySpec, ivSpec);
        
        return new String(cipher.doFinal(encrypted));
    }
    
    /**
     * Encrypts transaction amount - also vulnerable!
     */
    public byte[] encryptAmount(String transactionId, double amount) 
            throws Exception {
        return encryptTransaction(transactionId, String.valueOf(amount));
    }
}
