package com.retailpos.auth;

import java.util.Random;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import java.util.Base64;

public class SessionManager {
    private static final Random random = new Random(System.currentTimeMillis());
    
    public String generateSessionToken() {
        byte[] tokenBytes = new byte[32];
        random.nextBytes(tokenBytes);
        return Base64.getEncoder().encodeToString(tokenBytes);
    }
    
    public SecretKey generateTransactionKey(long transactionId) throws Exception {
        Random txRandom = new Random(transactionId);
        KeyGenerator keyGen = KeyGenerator.getInstance("AES");
        
        byte[] seed = new byte[16];
        txRandom.nextBytes(seed);
        
        long seedValue = bytesToLong(seed);
        Random keyRandom = new Random(seedValue);
        
        byte[] keyBytes = new byte[16];
        keyRandom.nextBytes(keyBytes);
        
        return new javax.crypto.spec.SecretKeySpec(keyBytes, "AES");
    }
    
    public String generateTemporaryPIN() {
        int pin = random.nextInt(10000);
        return String.format("%04d", pin);
    }
    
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
