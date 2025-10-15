package com.retailpos.auth;

import java.util.Random;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.util.Base64;

/**
 * VULNERABILITY: Insecure Random Number Generation
 * 
 * This class uses java.util.Random with predictable seeds for cryptographic
 * operations, enabling attackers to predict encryption keys and session tokens.
 * 
 * IMPACT: 
 * - Session tokens can be predicted and hijacked
 * - Encryption keys can be brute-forced
 * - Complete compromise of authentication and encryption
 * 
 * ISSUES:
 * - java.util.Random is NOT cryptographically secure
 * - System.currentTimeMillis() is easily guessable
 * - Transaction IDs as seeds are sequential and predictable
 * 
 * WARNING: This code contains intentional vulnerabilities for educational purposes.
 */
public class SessionManager {
    // VULNERABILITY: Using java.util.Random with predictable seed
    private static final Random random = new Random(System.currentTimeMillis());
    
    /**
     * Generates a session token using insecure random.
     * VULNERABILITY: Tokens are predictable and can be brute-forced!
     */
    public String generateSessionToken() {
        byte[] tokenBytes = new byte[32];
        random.nextBytes(tokenBytes);
        return Base64.getEncoder().encodeToString(tokenBytes);
    }
    
    /**
     * Generates a transaction-specific encryption key.
     * VULNERABILITY: Keys are derived from predictable transaction IDs!
     */
    public SecretKey generateTransactionKey(long transactionId) throws Exception {
        // VULNERABILITY: Using transaction ID as seed makes keys predictable
        Random txRandom = new Random(transactionId);
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        
        // VULNERABILITY: Using insecure Random to initialize key generator
        byte[] seed = new byte[16];
        txRandom.nextBytes(seed);
        
        // Convert seed to long for Random initialization
        long seedValue = bytesToLong(seed);
        Random keyRandom = new Random(seedValue);
        
        // VULNERABILITY: Manually creating predictable key bytes
        byte[] keyBytes = new byte[16];
        keyRandom.nextBytes(keyBytes);
        
        return new javax.crypto.spec.SecretKeySpec(keyBytes, "AES");
    }
    
    /**
     * Generates a "random" PIN for customer.
     * VULNERABILITY: PINs will follow predictable patterns!
     */
    public String generateTemporaryPIN() {
        int pin = random.nextInt(10000);
        return String.format("%04d", pin);
    }
    
    /**
     * Generates a receipt verification code.
     * VULNERABILITY: Can be predicted by observing previous codes!
     */
    public String generateVerificationCode() {
        StringBuilder code = new StringBuilder();
        for (int i = 0; i < 6; i++) {
            code.append(random.nextInt(10));
        }
        return code.toString();
    }
    
    private long bytesToLong(byte[] bytes) {
        long result = 0;
        for (int i = 0; i < Math.min(8, bytes.length); i++) {
            result = (result << 8) | (bytes[i] & 0xFF);
        }
        return result;
    }
}
