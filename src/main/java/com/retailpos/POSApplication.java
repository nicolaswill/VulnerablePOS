package com.retailpos;

import com.retailpos.model.Customer;
import com.retailpos.model.Transaction;

/**
 * Main application entry point.
 * Demonstrates the vulnerable POS system in action.
 * 
 * This application intentionally contains security vulnerabilities for
 * educational purposes. It demonstrates cryptographic flaws that security
 * professionals should learn to identify and remediate.
 * 
 * WARNING: NEVER use this code in production!
 */
public class POSApplication {
    
    public static void main(String[] args) {
        System.out.println("╔═══════════════════════════════════════════════════════════════╗");
        System.out.println("║   VULNERABLE POS SYSTEM - SECURITY TRAINING DEMONSTRATION    ║");
        System.out.println("║                                                               ║");
        System.out.println("║   WARNING: This application contains intentional             ║");
        System.out.println("║   cryptographic vulnerabilities for educational purposes.    ║");
        System.out.println("║   NEVER use this code in production systems!                 ║");
        System.out.println("╚═══════════════════════════════════════════════════════════════╝");
        
        try {
            // Initialize the vulnerable POS system
            POSSystem pos = new POSSystem();
            System.out.println("\n✓ POS System initialized with vulnerable components");
            
            // Demonstrate vulnerabilities
            demonstrateVulnerabilities(pos);
            
        System.out.println("\n╔═══════════════════════════════════════════════════════════════╗");
        System.out.println("║                  DEMONSTRATION COMPLETE                       ║");
        System.out.println("║                                                               ║");
        System.out.println("║  Review the code to identify all vulnerability categories    ║");
        System.out.println("║  See VULNERABILITIES.md for detailed analysis                ║");
        System.out.println("╚═══════════════════════════════════════════════════════════════╝");        } catch (Exception e) {
            System.err.println("Error running demonstration: " + e.getMessage());
            e.printStackTrace();
        }
    }
    
    private static void demonstrateVulnerabilities(POSSystem pos) throws Exception {
        System.out.println("\n" + "=".repeat(65));
        System.out.println("VULNERABILITY DEMONSTRATIONS");
        System.out.println("=".repeat(65));
        
        // 1. Process a payment (demonstrates IV reuse, hash-as-IV, insecure random, deprecated algos)
        System.out.println("\n[1/8] Processing payment with multiple vulnerabilities...");
        Transaction tx1 = pos.processPayment(
            "CUST001",
            "4532123456789012",  // Fake card number
            "123",                // CVV
            999.99                // Amount
        );
        
        // Process another payment with same amount to show pattern
        System.out.println("\n[2/8] Processing second payment with same amount...");
        Transaction tx2 = pos.processPayment(
            "CUST002",
            "5425233430109903",  // Different fake card
            "456",
            999.99                // SAME amount - will this create patterns?
        );
        
        // 2. Store customer data (demonstrates ECB mode)
        System.out.println("\n[3/8] Storing customer data with ECB mode...");
        Customer customer = pos.getCustomer("CUST001");
        pos.storeCustomerData(customer);
        
        // 3. Archive transactions (demonstrates ECB pattern leakage)
        System.out.println("\n[4/8] Archiving transactions (ECB pattern leakage)...");
        pos.archiveTransactions();
        
        // 4. Send secure message (demonstrates MAC-then-decrypt on ciphertext)
        System.out.println("\n[5/9] Sending secure message (MAC-then-decrypt)...");
        pos.sendSecureMessage("Payment processed: $999.99");
        
        // 5. Store audit logs (demonstrates decrypt-then-MAC on plaintext)
        System.out.println("\n[6/9] Storing audit logs (decrypt-then-MAC)...");
        pos.storeAuditLog("User ADMIN processed payment TXN" + tx1.getTransactionId());
        pos.storeAuditLog("Customer CUST001 transaction completed");
        
        // 6. Sign receipt (demonstrates deprecated algorithms)
        System.out.println("\n[7/9] Signing receipt with SHA-1...");
        String receipt = "Receipt for Transaction: " + tx1.getTransactionId();
        pos.signReceipt(receipt);
        
        // 7. Generate security codes (demonstrates insecure random)
        System.out.println("\n[8/9] Generating security codes with insecure random...");
        pos.generateSecurityCodes();
        
        // 8. Show hardcoded keys (demonstrates hardcoded secrets)
        System.out.println("\n[9/9] Demonstrating hardcoded keys...");
        pos.demonstrateHardcodedKeys();
        
        // Summary
        System.out.println("\n" + "=".repeat(65));
        System.out.println("VULNERABILITY SUMMARY");
        System.out.println("=".repeat(65));
        System.out.println("✗ Static IV Reuse: PaymentEncryption uses same IV for all cards");
        System.out.println("✗ Hash-as-IV: TransactionEncryptor derives IV from transaction ID");
        System.out.println("✗ Insecure Random: SessionManager uses predictable PRNG");
        System.out.println("✗ Deprecated Algorithms: MD5, SHA-1, DES, RSA-1024 in use");
        System.out.println("✗ MAC-then-Decrypt (Ciphertext): SecureChannel decrypts before MAC verify");
        System.out.println("✗ Decrypt-then-MAC (Plaintext): EncryptedStorage MACs plaintext after decrypt");
        System.out.println("✗ Hardcoded Keys: EncryptionConfig embeds keys in source code");
        System.out.println("✗ Weak Key Derivation: KeyDerivation uses simple hashing");
        System.out.println("✗ ECB Mode: DataStorage preserves plaintext patterns");
        System.out.println("=".repeat(65));
    }
}
