package com.retailpos.model;

import java.util.Date;

/**
 * Represents a financial transaction in the POS system.
 */
public class Transaction {
    private String transactionId;
    private String customerId;
    private String cardNumber;
    private String cvv;
    private double amount;
    private Date timestamp;
    private String status;
    
    public Transaction(String transactionId, String customerId, String cardNumber, 
                      String cvv, double amount) {
        this.transactionId = transactionId;
        this.customerId = customerId;
        this.cardNumber = cardNumber;
        this.cvv = cvv;
        this.amount = amount;
        this.timestamp = new Date();
        this.status = "PENDING";
    }
    
    // Getters and setters
    public String getTransactionId() { return transactionId; }
    public void setTransactionId(String transactionId) { this.transactionId = transactionId; }
    
    public String getCustomerId() { return customerId; }
    public void setCustomerId(String customerId) { this.customerId = customerId; }
    
    public String getCardNumber() { return cardNumber; }
    public void setCardNumber(String cardNumber) { this.cardNumber = cardNumber; }
    
    public String getCvv() { return cvv; }
    public void setCvv(String cvv) { this.cvv = cvv; }
    
    public double getAmount() { return amount; }
    public void setAmount(double amount) { this.amount = amount; }
    
    public Date getTimestamp() { return timestamp; }
    public void setTimestamp(Date timestamp) { this.timestamp = timestamp; }
    
    public String getStatus() { return status; }
    public void setStatus(String status) { this.status = status; }
    
    @Override
    public String toString() {
        return String.format("Transaction{id='%s', customer='%s', amount=%.2f, status='%s'}", 
            transactionId, customerId, amount, status);
    }
    
    /**
     * Serializes transaction to string for encryption.
     */
    public String serialize() {
        return String.format("%s|%s|%s|%s|%.2f|%d", 
            transactionId, customerId, cardNumber, cvv, amount, timestamp.getTime());
    }
}
