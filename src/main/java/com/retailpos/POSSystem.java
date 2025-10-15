package com.retailpos;

import com.retailpos.auth.SessionManager;
import com.retailpos.config.EncryptionConfig;
import com.retailpos.crypto.KeyDerivation;
import com.retailpos.data.DataStorage;
import com.retailpos.model.Customer;
import com.retailpos.model.Product;
import com.retailpos.model.Transaction;
import com.retailpos.network.SecureChannel;
import com.retailpos.security.LegacyCrypto;
import com.retailpos.security.PaymentEncryption;
import com.retailpos.storage.EncryptedStorage;
import com.retailpos.transaction.TransactionEncryptor;

import javax.crypto.SecretKey;
import java.security.KeyPair;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Main Point-of-Sale System demonstrating multiple cryptographic vulnerabilities.
 * 
 * This is an intentionally vulnerable application for security training.
 * It demonstrates real-world-like vulnerable code patterns that security
 * professionals should learn to identify and remediate.
 * 
 * VULNERABILITIES DEMONSTRATED:
 * 1. Static IV Reuse (PaymentEncryption)
 * 2. Hash-as-IV (TransactionEncryptor)
 * 3. Insecure Random (SessionManager)
 * 4. Deprecated Algorithms (LegacyCrypto)
 * 5. MAC-then-Decrypt (SecureChannel)
 * 6. Hardcoded Keys (EncryptionConfig)
 * 7. Weak Key Derivation (KeyDerivation)
 * 8. ECB Mode (DataStorage)
 * 
 * WARNING: NEVER use this code in production systems!
 */
public class POSSystem {
    private SessionManager sessionManager;
    private PaymentEncryption paymentEncryption;
    private TransactionEncryptor transactionEncryptor;
    private LegacyCrypto legacyCrypto;
    private EncryptionConfig encryptionConfig;
    private KeyDerivation keyDerivation;
    private DataStorage dataStorage;
    private SecureChannel secureChannel;
    private EncryptedStorage encryptedStorage;
    
    private Map<String, Customer> customers;
    private Map<String, Product> products;
    private List<Transaction> transactions;
    private long transactionCounter;
    
    public POSSystem() throws Exception {
        // Initialize all vulnerable components
        this.sessionManager = new SessionManager();
        this.paymentEncryption = new PaymentEncryption(EncryptionConfig.getEncryptionKey().getEncoded());
        this.transactionEncryptor = new TransactionEncryptor(EncryptionConfig.getEncryptionKey().getEncoded());
        this.legacyCrypto = new LegacyCrypto();
        this.encryptionConfig = new EncryptionConfig();
        this.keyDerivation = new KeyDerivation();
        this.dataStorage = new DataStorage(EncryptionConfig.getEncryptionKey().getEncoded());
        
        // Initialize secure channel with hardcoded keys
        byte[] channelKey = EncryptionConfig.getEncryptionKey().getEncoded();
        byte[] macKey = "HmacKeyForChannel".getBytes();
        this.secureChannel = new SecureChannel(channelKey, macKey);
        
        // Initialize encrypted storage with hardcoded keys
        byte[] storageKey = EncryptionConfig.getEncryptionKey().getEncoded();
        byte[] storageMacKey = "StorageHmacKey123".getBytes();
        this.encryptedStorage = new EncryptedStorage(storageKey, storageMacKey);
        
        // Initialize data structures
        this.customers = new HashMap<>();
        this.products = new HashMap<>();
        this.transactions = new ArrayList<>();
        this.transactionCounter = 1000;
        
        // Load demo data
        loadDemoData();
    }
    
    /**
     * Loads demo customers and products.
     */
    private void loadDemoData() {
        // Add demo customers
        Customer customer1 = new Customer("CUST001", "John Doe", "john@example.com");
        customer1.setPhone("555-0100");
        customer1.setLoyaltyCardNumber("LOYAL123456");
        customers.put(customer1.getCustomerId(), customer1);
        
        Customer customer2 = new Customer("CUST002", "Jane Smith", "jane@example.com");
        customer2.setPhone("555-0101");
        customers.put(customer2.getCustomerId(), customer2);
        
        // Add demo products
        products.put("PROD001", new Product("PROD001", "Laptop", "Electronics", 999.99, 50));
        products.put("PROD002", new Product("PROD002", "Mouse", "Electronics", 29.99, 200));
        products.put("PROD003", new Product("PROD003", "Keyboard", "Electronics", 79.99, 150));
        products.put("PROD004", new Product("PROD004", "Monitor", "Electronics", 299.99, 75));
    }
    
    /**
     * Processes a credit card payment transaction.
     * Demonstrates multiple vulnerabilities in the payment flow.
     */
    public Transaction processPayment(String customerId, String cardNumber, 
                                     String cvv, double amount) throws Exception {
        System.out.println("\n=== Processing Payment ===");
        
        // Generate session token (VULNERABLE: uses insecure random)
        String sessionToken = sessionManager.generateSessionToken();
        System.out.println("Session Token: " + sessionToken);
        
        // Generate transaction ID
        String transactionId = "TXN" + (transactionCounter++);
        System.out.println("Transaction ID: " + transactionId);
        
        // Encrypt card data (VULNERABLE: static IV reuse)
        String encryptedCard = paymentEncryption.encryptCardData(cardNumber);
        String encryptedCVV = paymentEncryption.encryptCVV(cvv);
        System.out.println("Encrypted Card: " + encryptedCard);
        
        // Create transaction object
        Transaction transaction = new Transaction(transactionId, customerId, 
                                                  cardNumber, cvv, amount);
        
        // Encrypt transaction data (VULNERABLE: hash-as-IV)
        String transactionData = transaction.serialize();
        byte[] encryptedTransaction = transactionEncryptor.encryptTransaction(
            transactionId, transactionData);
        System.out.println("Encrypted Transaction: " + 
            java.util.Base64.getEncoder().encodeToString(encryptedTransaction));
        
        // Generate transaction-specific key (VULNERABLE: predictable seed)
        SecretKey txKey = sessionManager.generateTransactionKey(transactionCounter);
        
        // Hash password for verification (VULNERABLE: MD5)
        String passwordHash = legacyCrypto.hashPassword("customer_pin_1234");
        System.out.println("Password Hash (MD5): " + passwordHash);
        
        // Store transaction
        transactions.add(transaction);
        transaction.setStatus("COMPLETED");
        
        System.out.println("Payment processed successfully!");
        return transaction;
    }
    
    /**
     * Stores customer data encrypted.
     * Demonstrates ECB mode vulnerability.
     */
    public void storeCustomerData(Customer customer) throws Exception {
        System.out.println("\n=== Storing Customer Data ===");
        
        // Serialize customer data
        String customerData = customer.serialize();
        
        // Encrypt using ECB mode (VULNERABLE: pattern preservation)
        byte[] encryptedData = dataStorage.encryptCustomerData(customerData);
        System.out.println("Encrypted Customer Data: " + 
            java.util.Base64.getEncoder().encodeToString(encryptedData));
        
        // Derive key from customer ID (VULNERABLE: weak derivation)
        var derivedKey = keyDerivation.deriveKeyFromPassword(customer.getCustomerId());
        
        System.out.println("Customer data stored.");
    }
    
    /**
     * Batch encrypts multiple transaction records.
     * Demonstrates ECB mode pattern leakage.
     */
    public void archiveTransactions() throws Exception {
        System.out.println("\n=== Archiving Transactions ===");
        
        List<String> transactionRecords = new ArrayList<>();
        for (Transaction tx : transactions) {
            transactionRecords.add(tx.serialize());
        }
        
        // Encrypt all records (VULNERABLE: ECB mode shows patterns)
        List<byte[]> encryptedRecords = dataStorage.encryptRecords(transactionRecords);
        
        System.out.println("Archived " + encryptedRecords.size() + " transactions.");
        
        // Notice: If multiple transactions have the same amount,
        // the ciphertext blocks will be identical!
    }
    
    /**
     * Sends encrypted message over network.
     * Demonstrates MAC-then-decrypt vulnerability.
     */
    public void sendSecureMessage(String message) throws Exception {
        System.out.println("\n=== Sending Secure Message ===");
        
        // Send message (encrypt + MAC)
        SecureChannel.NetworkMessage netMsg = secureChannel.sendMessage(message);
        System.out.println("Message sent with MAC.");
        
        // Receive and decrypt (VULNERABLE: MAC-then-decrypt)
        String decrypted = secureChannel.receiveMessage(
            netMsg.iv, netMsg.ciphertext, netMsg.mac);
        System.out.println("Message received: " + decrypted);
    }
    
    /**
     * Signs a receipt using deprecated crypto.
     * Demonstrates use of SHA-1 signature.
     */
    public String signReceipt(String receiptData) throws Exception {
        System.out.println("\n=== Signing Receipt ===");
        
        // Generate key pair (VULNERABLE: RSA-1024, not PQC-ready)
        KeyPair keyPair = legacyCrypto.generateKeyPair();
        
        // Sign with SHA-1 (VULNERABLE: deprecated algorithm)
        String signature = legacyCrypto.signReceipt(receiptData, keyPair.getPrivate());
        System.out.println("Receipt signed with SHA1withRSA");
        
        // Verify signature
        boolean valid = legacyCrypto.verifyReceipt(
            receiptData, signature, keyPair.getPublic());
        System.out.println("Signature valid: " + valid);
        
        return signature;
    }
    
    /**
     * Generates various "secure" codes.
     * Demonstrates insecure random generation.
     */
    public void generateSecurityCodes() {
        System.out.println("\n=== Generating Security Codes ===");
        
        // All vulnerable to prediction attacks!
        String pin = sessionManager.generateTemporaryPIN();
        System.out.println("Temporary PIN: " + pin);
        
        String verificationCode = sessionManager.generateVerificationCode();
        System.out.println("Verification Code: " + verificationCode);
        
        String sessionToken = sessionManager.generateSessionToken();
        System.out.println("Session Token: " + sessionToken.substring(0, 20) + "...");
    }
    
    /**
     * Demonstrates hardcoded key usage.
     */
    public void demonstrateHardcodedKeys() throws Exception {
        System.out.println("\n=== Demonstrating Hardcoded Keys ===");
        
        System.out.println("API Key: " + encryptionConfig.getApiKey());
        System.out.println("Master Key: " + encryptionConfig.getMasterKey());
        System.out.println("Merchant Secret: " + encryptionConfig.getMerchantSecret());
        
        // All keys are hardcoded in source code!
        String encrypted = encryptionConfig.encryptData("Sensitive POS Data");
        System.out.println("Data encrypted with hardcoded key: " + encrypted);
    }
    
    /**
     * Stores audit logs with encrypted storage.
     * Demonstrates decrypt-then-MAC vulnerability on plaintext.
     */
    public void storeAuditLog(String logEntry) throws Exception {
        System.out.println("\n=== Storing Audit Log ===");
        
        String recordId = "AUDIT-" + System.currentTimeMillis();
        String auditData = String.format("[%s] %s", recordId, logEntry);
        
        // Store encrypted audit log
        encryptedStorage.storeEncrypted(recordId, auditData);
        System.out.println("Audit log encrypted and stored: " + recordId);
        
        // Retrieve and verify
        String retrieved = encryptedStorage.retrieveEncrypted(recordId);
        System.out.println("Audit log retrieved: " + retrieved);
        
        if (!auditData.equals(retrieved)) {
            throw new SecurityException("Audit log integrity check failed!");
        }
    }
    
    /**
     * Archives sensitive customer records with encryption.
     * Demonstrates the same decrypt-then-MAC pattern for customer PII.
     */
    public void archiveCustomerRecords(List<Customer> customersToArchive) throws Exception {
        System.out.println("\n=== Archiving Customer Records ===");
        
        for (Customer customer : customersToArchive) {
            String recordId = "ARCHIVE-CUST-" + customer.getCustomerId();
            String customerJson = customer.serialize();
            
            encryptedStorage.storeEncrypted(recordId, customerJson);
            System.out.println("Archived customer: " + customer.getCustomerId());
        }
        
        System.out.println("Archived " + customersToArchive.size() + " customer records.");
    }
    
    // Getters
    public Customer getCustomer(String customerId) {
        return customers.get(customerId);
    }
    
    public Product getProduct(String productId) {
        return products.get(productId);
    }
    
    public List<Transaction> getTransactions() {
        return new ArrayList<>(transactions);
    }
}
