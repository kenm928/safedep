package safedep

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestBox_SaveLoadDelete(t *testing.T) {
	assert := assert.New(t)

	// Setup: Create a new box
	dir := filepath.Join(testBoxDir, "data_test_box")
	defer os.RemoveAll(dir) //nolint: errcheck

	box, err := newTestBox(dir)
	assert.NoError(err)
	assert.NotNil(box)
	defer box.Close()

	// Test case 1: Save and Load a secret successfully
	t.Run("Save and Load successful", func(t *testing.T) {
		secretPath := "my/test/secret"
		sensitiveData := []byte("this is a super secret message")

		err = box.Save(secretPath, sensitiveData)
		assert.NoError(err)

		loadedData, err := box.Load(secretPath)
		assert.NoError(err)
		assert.Equal(sensitiveData, loadedData)
	})

	// Test case 2: Overwrite an existing secret
	t.Run("Overwrite existing secret", func(t *testing.T) {
		secretPath := "my/test/secret_overwrite"
		oldData := []byte("old data")
		newData := []byte("new data")

		err = box.Save(secretPath, oldData)
		assert.NoError(err)

		err = box.Save(secretPath, newData)
		assert.NoError(err)

		loadedData, err := box.Load(secretPath)
		assert.NoError(err)
		assert.Equal(newData, loadedData)
	})

	// Test case 3: Load a non-existent secret
	t.Run("Load non-existent secret", func(t *testing.T) {
		secretPath := "non/existent/secret"
		loadedData, err := box.Load(secretPath)
		assert.Error(err)
		assert.Nil(loadedData)
		assert.Contains(err.Error(), "secret not found")
	})

	// Test case 4: Delete an existing secret
	t.Run("Delete existing secret", func(t *testing.T) {
		secretPath := "my/secret/to/delete"
		sensitiveData := []byte("data to be deleted")

		err = box.Save(secretPath, sensitiveData)
		assert.NoError(err)

		err = box.Delete(secretPath)
		assert.NoError(err)

		// Verify it's deleted
		_, err = box.Load(secretPath)
		assert.Error(err)
		assert.Contains(err.Error(), "secret not found")
	})

	// Test case 5: Delete a non-existent secret
	t.Run("Delete non-existent secret", func(t *testing.T) {
		secretPath := "non/existent/secret_to_delete"
		err = box.Delete(secretPath)
		assert.NoError(err)
	})

	// Test case 6: Path outside box hierarchy (Save)
	t.Run("Save path outside hierarchy", func(t *testing.T) {
		secretPath := "../outside/secret"
		sensitiveData := []byte("data")
		err = box.Save(secretPath, sensitiveData)
		assert.Error(err)
		assert.Contains(err.Error(), "path outside box hierarchy")
	})

	// Test case 7: Path outside box hierarchy (Load)
	t.Run("Load path outside hierarchy", func(t *testing.T) {
		secretPath := "../outside/secret"
		_, err := box.Load(secretPath)
		assert.Error(err)
		assert.Contains(err.Error(), "path outside box hierarchy")
	})

	// Test case 8: Path outside box hierarchy (Delete)
	t.Run("Delete path outside hierarchy", func(t *testing.T) {
		secretPath := "../outside/secret"
		err = box.Delete(secretPath)
		assert.Error(err)
		assert.Contains(err.Error(), "path outside box hierarchy")
	})

	// Test case 9: Save and load empty data
	t.Run("Save and load empty data", func(t *testing.T) {
		secretPath := "empty/data"
		sensitiveData := []byte("")

		err = box.Save(secretPath, sensitiveData)
		assert.NoError(err)

		loadedData, err := box.Load(secretPath)
		assert.NoError(err)
		assert.Equal(sensitiveData, loadedData)
	})

	// Test case 10: Check getKeyIndex
	t.Run("Get key index", func(t *testing.T) {
		secretPath := "key/index/test"
		sensitiveData := []byte("data for key index")
		err = box.Save(secretPath, sensitiveData)
		assert.NoError(err)

		fullPath := filepath.Join(box.dir, secretPath)
		keyIndex, err := box.getKeyIndex(fullPath)
		assert.NoError(err)
		assert.Equal(box.currentKeyIndex, keyIndex)
	})
}

func BenchmarkEncrypt(b *testing.B) {
	box := &Box{
		currentKeyIndex: 0,
	}
	box.currentKey = &keyData{
		alg: algAES256GCM,
		key: []byte("a_32_character_byte_splice_key12"),
	}

	data := []byte("secret data")
	b.ResetTimer()
	for b.Loop() {
		_, err := box.encryptData(data)
		if err != nil {
			fmt.Printf("failed to encrypt: %v\n", err)
			return
		}
	}
}

func BenchmarkDecrypt(b *testing.B) {
	box := &Box{
		currentKeyIndex: 0,
	}
	box.currentKey = &keyData{
		alg: algAES256GCM,
		key: []byte("a_32_character_byte_splice_key12"),
	}

	data := []byte("secret data")
	enc, err := box.encryptData(data)
	if err != nil {
		fmt.Printf("failed to encrypt: %v\n", err)
		return
	}

	b.ResetTimer()
	for b.Loop() {
		newData, err := box.decryptData(enc)
		if err != nil || string(newData) != string(data) {
			fmt.Printf("failed to decrypt: %v\n", err)
			return
		}
	}
}

func BenchmarkSaveCached(b *testing.B) {
	// Setup: Create a new box
	dir := filepath.Join(testBoxDir, "data_bench")
	_ = os.RemoveAll(dir)
	defer os.RemoveAll(dir) //nolint: errcheck

	box, err := newTestBox(dir)
	if err != nil {
		fmt.Printf("Failed to open box %s: %v\n", dir, err)
		return
	}
	defer box.Close()

	path := "cached_file"
	secret := []byte("secret")

	// Save it once to cache the disk block
	err = box.Save(path, secret)
	if err != nil {
		fmt.Printf("Failed to save secret %s: %v", path, err)
		return
	}

	b.ResetTimer()
	for b.Loop() {
		err := box.Save(path, secret)
		if err != nil {
			fmt.Printf("Failed to save secret %s: %v", path, err)
			return
		}
	}
}

func BenchmarkSave(b *testing.B) {
	// Setup: Create a new box
	dir := filepath.Join(testBoxDir, "data_bench")
	_ = os.RemoveAll(dir)
	// Do not delete this at the end of the test so BenchmarkLoad can
	// use the saved secrets from this benchmark.

	box, err := newTestBox(dir)
	if err != nil {
		fmt.Printf("Failed to open box %s: %v\n", dir, err)
		return
	}
	defer box.Close()

	i := 0

	b.ResetTimer()
	for b.Loop() {
		i++
		path := fmt.Sprintf("file%d", i)
		secret := []byte(fmt.Sprintf("secret%d", i))
		err := box.Save(path, secret)
		if err != nil {
			fmt.Printf("Failed to save secret %s: %v", path, err)
			return
		}
	}
}

func BenchmarkLoad(b *testing.B) {
	// Setup: Create a new box
	dir := filepath.Join(testBoxDir, "data_bench")
	defer os.RemoveAll(dir) //nolint: errcheck

	box, err := newTestBox(dir)
	if err != nil {
		fmt.Printf("Failed to open box %s: %v\n", dir, err)
		return
	}
	defer box.Close()

	i := 0
	loops := 0
	b.ResetTimer()
	for b.Loop() {
		i++
		path := fmt.Sprintf("file%d", i)
		expectedSecret := []byte(fmt.Sprintf("secret%d", i))
		secret, err := box.Load(path)
		if err != nil {
			i = 0 // Reached end of data saved by Save benchmark.
			loops++
		} else {
			if string(secret) != string(expectedSecret) {
				fmt.Printf("Failed to correctly load secret %s\n", path)
				return
			}
		}
	}
	fmt.Println("Load loops:", loops)
}
