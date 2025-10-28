package main

import (
	"fmt"
	"log"
	"os"
	"time"

	"github.com/kenm928/safedep"
)

func main() {
	// Example: Use a simple passcode for demonstration. In a real
	// application, obtain the passcode from a secure source.
	passcode := []byte("secret-passcode")

	// Create a temporary directory for the secret box
	dir := "example_secret_box"

	// Clean up any existing directory
	err := os.RemoveAll(dir)
	if err != nil {
		log.Fatalf("Error ensuring box directory does not exist: %v", err)
	}

	box, err := safedep.CreateBox(dir, passcode)
	safedep.Wipe(passcode)
	if err != nil {
		log.Fatalf("Error creating/opening box: %v", err)
	}
	//	defer box.Close() // This box gets closed in the middle of this function

	fmt.Println("=== Safedep Box Example ===")

	// Save sensitive data
	secretPath := "my/api/key"
	sensitiveData := []byte("my_super_secret_api_key_123")
	err = box.Save(secretPath, sensitiveData)
	safedep.Wipe(sensitiveData)
	if err != nil {
		log.Fatalf("Error saving secret: %v", err)
	}
	fmt.Printf("Secret saved to %s\n", secretPath)

	// Close the box and re-open it.
	box.Close()
	passcode = []byte("secret-passcode") // passcode was Wiped above.
	box, err = safedep.OpenBox(dir, passcode)
	if err != nil {
		log.Fatalf("Error opening box: %v", err)
	}
	defer box.Close()

	// Save another secret
	anotherSecret := "database/passcode"
	passcodeData := []byte("secure_passcode_456")
	err = box.Save(anotherSecret, passcodeData)
	safedep.Wipe(passcodeData)
	if err != nil {
		log.Fatalf("Error saving secret: %v", err)
	}
	fmt.Printf("Secret saved to %s\n", anotherSecret)

	// Load sensitive data
	loadedData, err := box.Load(secretPath)
	if err != nil {
		log.Fatalf("Error loading secret: %v", err)
	}
	fmt.Printf("Loaded secret: %s\n", string(loadedData))
	safedep.Wipe(loadedData)

	// Demonstrate passcode update
	fmt.Println("\n=== Key Rotation Example ===")
	err = box.NewPass([]byte("secret-number-2"))
	if err != nil {
		log.Fatalf("Error updating passcode: %v", err)
	}
	fmt.Println("Passcode change completed successfully")
	time.Sleep(100 * time.Millisecond) // Wait for update to rotate data.

	// Verify data is still accessible after rotation
	loadedData, err = box.Load(secretPath)
	if err != nil {
		log.Fatalf("Error loading secret after passcode change: %v", err)
	}
	fmt.Printf("Secret still accessible after passcode change: %s\n", string(loadedData))
	safedep.Wipe(loadedData)

	// Demonstrate secure memory wiping
	fmt.Println("\n=== Secure Memory Wiping Example ===")
	sensitiveBytes := []byte("sensitive_data_to_wipe")
	fmt.Printf("Before wipe: '%s'\n", string(sensitiveBytes))
	safedep.Wipe(sensitiveBytes)
	fmt.Printf("After wipe:  '%s' (should be empty or random)\n", string(sensitiveBytes))

	fmt.Println("\n=== Example completed successfully ===")
}
