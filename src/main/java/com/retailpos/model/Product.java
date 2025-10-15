package com.retailpos.model;

/**
 * Represents a product in the store inventory.
 */
public class Product {
    private String productId;
    private String name;
    private String category;
    private double price;
    private int quantityInStock;
    private String sku;
    
    public Product(String productId, String name, String category, double price, int quantity) {
        this.productId = productId;
        this.name = name;
        this.category = category;
        this.price = price;
        this.quantityInStock = quantity;
        this.sku = "SKU-" + productId;
    }
    
    // Getters and setters
    public String getProductId() { return productId; }
    public void setProductId(String productId) { this.productId = productId; }
    
    public String getName() { return name; }
    public void setName(String name) { this.name = name; }
    
    public String getCategory() { return category; }
    public void setCategory(String category) { this.category = category; }
    
    public double getPrice() { return price; }
    public void setPrice(double price) { this.price = price; }
    
    public int getQuantityInStock() { return quantityInStock; }
    public void setQuantityInStock(int quantityInStock) { 
        this.quantityInStock = quantityInStock; 
    }
    
    public String getSku() { return sku; }
    public void setSku(String sku) { this.sku = sku; }
    
    /**
     * Reduces stock quantity after a sale.
     */
    public boolean reduceStock(int quantity) {
        if (quantityInStock >= quantity) {
            quantityInStock -= quantity;
            return true;
        }
        return false;
    }
    
    @Override
    public String toString() {
        return String.format("Product{id='%s', name='%s', price=%.2f, stock=%d}", 
            productId, name, price, quantityInStock);
    }
    
    /**
     * Serializes product data for storage.
     */
    public String serialize() {
        return String.format("%s|%s|%s|%.2f|%d|%s", 
            productId, name, category, price, quantityInStock, sku);
    }
}
