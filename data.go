package safedep

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Save stores sensitive data at the given path
func (b *Box) Save(path string, data []byte) error {
	if b == nil {
		return fmt.Errorf("no box")
	}
	// Validate path
	if path == "" {
		return fmt.Errorf("path must not be empty")
	}
	fullPath := filepath.Join(b.dir, path)
	if !strings.HasPrefix(fullPath, b.dir+"/") {
		return fmt.Errorf("path outside box hierarchy: %s", path)
	}

	// Create directory structure if needed
	dir := filepath.Dir(fullPath)
	if err := os.MkdirAll(dir, b.dirPerm); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}
	stat, err := os.Stat(fullPath)
	if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("error checking %s: %w", path, err)
	} else if err == nil && stat.IsDir() {
		return fmt.Errorf("secret %s is a directory", path)
	}

	// Encrypt data
	encryptedData, err := b.encryptData(data)
	if err != nil {
		return fmt.Errorf("failed to encrypt data: %w", err)
	}

	return b.writeFile(fullPath, encryptedData)
}

// Load retrieves sensitive data from the given path
func (b *Box) Load(path string) ([]byte, error) {
	if b == nil {
		return nil, fmt.Errorf("no box")
	}
	// Validate path
	if path == "" {
		return nil, fmt.Errorf("path must not be empty")
	}
	fullPath := filepath.Join(b.dir, path)
	if !strings.HasPrefix(fullPath, b.dir+"/") {
		return nil, fmt.Errorf("path outside box hierarchy: %s", path)
	}

	// Read encrypted data
	encryptedData, err := b.readFile(fullPath)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, fmt.Errorf("secret not found: %s", path)
		}
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	// Decrypt data
	data, err := b.decryptData(encryptedData)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt data: %w", err)
	}

	return data, nil
}

// Delete removes sensitive data from the given path
func (b *Box) Delete(path string) error {
	if b == nil {
		return fmt.Errorf("no box")
	}
	// Clean and validate path
	fullPath := filepath.Clean(filepath.Join(b.dir, path))
	if !strings.HasPrefix(fullPath, b.dir) {
		return fmt.Errorf("path outside box hierarchy: %s", path)
	}

	if _, err := os.Stat(fullPath); err != nil {
		if os.IsNotExist(err) {
			return nil // The file wasn't there to begin with.
		}
		return err
	}

	// Exclusive lock before delete
	lk, err := b.lock(fullPath)
	if err != nil {
		return err
	}
	defer lk.unlock()

	return os.Remove(fullPath)
}

// encryptData encrypts data using the current key
func (b *Box) encryptData(data []byte) ([]byte, error) {
	switch b.currentKey.alg {
	case algAES256GCM:
		return b.encryptAES256GCM(data)
	default:
		return nil, fmt.Errorf("invalid default algorithm")
	}
}

func (b *Box) encryptAES256GCM(data []byte) ([]byte, error) {
	block, err := aes.NewCipher(b.currentKey.key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	encryptedData := gcm.Seal(nil, nonce, data, nil)

	// Create data file structure
	result := make([]byte, 1+len(nonce)+len(encryptedData))
	result[0] = b.currentKeyIndex
	copy(result[1:], nonce)
	copy(result[1+len(nonce):], encryptedData)

	return result, nil
}

// decryptData decrypts data using the appropriate key
func (b *Box) decryptData(encryptedData []byte) ([]byte, error) {
	if len(encryptedData) < 1 {
		return nil, fmt.Errorf("invalid encrypted data format")
	}

	keyIndex := encryptedData[0]

	// Get the key for this data
	var key *keyData
	if keyIndex == b.currentKeyIndex {
		key = b.currentKey
	} else {
		// Load the specific key
		var err error
		key, err = b.loadKey(keyIndex)
		if err != nil {
			return nil, fmt.Errorf("failed to load key %d: %w", keyIndex, err)
		}
	}

	switch key.alg {
	case algAES256GCM:
		return b.decryptAES256GCM(key.key, encryptedData)
	default:
		return nil, fmt.Errorf("invalid algorithm")
	}
}

func (b *Box) decryptAES256GCM(key []byte, encryptedData []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(encryptedData) < 1+nonceSize {
		return nil, fmt.Errorf("invalid encrypted data format")
	}

	nonce := encryptedData[1 : 1+nonceSize]
	ciphertext := encryptedData[1+nonceSize:]

	data, err := gcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt: %w", err)
	}
	if data == nil { // Return an empty byte slice instead of nil.
		data = make([]byte, 0)
	}

	return data, nil
}

// getKeyIndex returns the key index used to encrypt a file.
func (b *Box) getKeyIndex(file string) (uint8, error) {
	// Read encrypted data
	encryptedData, err := b.readFile(file)
	if err != nil {
		if os.IsNotExist(err) {
			return 0, fmt.Errorf("secret not found: %s", file)
		}
		return 0, fmt.Errorf("failed to read file %s: %w", file, err)
	}
	if len(encryptedData) < 1 {
		return 0, fmt.Errorf("corrupt file %s: %w", file, err)
	}
	return encryptedData[0], nil
}
