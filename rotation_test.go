package safedep

import (
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

func TestBox_Rotate(t *testing.T) {
	assert := assert.New(t)

	// Setup: Create a new box
	dir := filepath.Join(testBoxDir, "rotate_test_box")
	defer os.RemoveAll(dir) //nolint: errcheck
	box, err := CreateBox(dir, testPasscode)
	assert.NoError(err)
	assert.NotNil(box)
	defer box.Close()

	// Save some data to be re-encrypted
	secretPath1 := "my/secret/data1"
	data1 := []byte("sensitive info 1")
	assert.NoError(box.Save(secretPath1, data1))

	secretPath2 := "another/secret/data2"
	data2 := []byte("sensitive info 2")
	assert.NoError(box.Save(secretPath2, data2))

	initialKeyIndex := box.currentKeyIndex

	// Test case 1: Successful key rotation
	t.Run("Successful rotation", func(t *testing.T) {
		err = box.rotate()
		assert.NoError(err)
		// New key index should be incremented
		assert.Equal(initialKeyIndex+1, box.currentKeyIndex)

		// Allow time for goroutine (updateFiles) to complete
		time.Sleep(20 * time.Millisecond)

		// Verify all files are re-encrypted with the new key
		loadedData1, err := box.Load(secretPath1)
		assert.NoError(err)
		assert.Equal(data1, loadedData1)

		loadedData2, err := box.Load(secretPath2)
		assert.NoError(err)
		assert.Equal(data2, loadedData2)

		// Verify old key file is deleted
		oldKeyFilePath := filepath.Join(box.keyDir, fmt.Sprintf("key%d", initialKeyIndex))
		_, err = os.Stat(oldKeyFilePath)
		assert.True(os.IsNotExist(err), "Old key file should be deleted")

		// Verify new key file exists
		newKeyFilePath := filepath.Join(box.keyDir, fmt.Sprintf("key%d", box.currentKeyIndex))
		_, err = os.Stat(newKeyFilePath)
		assert.NoError(err, "New key file should exist")
	})

	// Test case 2: Max key index rollover (simulate by setting currentKeyIndex to 255)
	t.Run("Key index rollover", func(t *testing.T) {
		box.currentKey, err = box.newKey(255)
		assert.NoError(err)
		box.currentKeyIndex = 255       // Set to max
		err = box.saveCurrentKeyIndex() // Save to disk
		assert.NoError(err)

		// Save some data to be re-encrypted (after setting currentKeyIndex)
		secretPath3 := "rollover/secret"
		data3 := []byte("rollover data")
		assert.NoError(box.Save(secretPath3, data3))

		data4, err := box.Load(secretPath3)
		assert.NoError(err)
		assert.Equal(data4, data3)

		err = box.rotate()
		assert.NoError(err)

		// New key index should roll over to 0
		assert.Equal(uint8(0), box.currentKeyIndex)

		// Allow time for goroutine (updateFiles) to complete
		time.Sleep(20 * time.Millisecond)

		// Verify data is still loadable
		loadedData3, err := box.Load(secretPath3)
		assert.NoError(err)
		assert.Equal(data3, loadedData3)
	})
}

func TestBox_listDataFiles(t *testing.T) {
	assert := assert.New(t)

	// Setup: Create a new box and populate with various files and directories
	dir := filepath.Join(testBoxDir, "list_data_files_test")
	absDir, _ := filepath.Abs(dir)
	defer os.RemoveAll(dir) //nolint: errcheck

	box, err := newTestBox(dir)
	assert.NoError(err)
	assert.NotNil(box)
	defer box.Close()

	// Create some dummy data files
	assert.NoError(box.Save("file1.txt", []byte("data1")))
	assert.NoError(box.Save("subdir/file2.txt", []byte("data2")))
	assert.NoError(box.Save("dir2/nested/file3.txt", []byte("data3")))

	// Create a non-secret file outside the box's data structure (should not be listed by listDataFiles)
	outsideFilePath := filepath.Join(dir, "../outsider.txt")
	assert.NoError(os.WriteFile(outsideFilePath, []byte("outsider data"), 0600))
	defer os.Remove(outsideFilePath) //nolint: errcheck

	// Test case 1: List files in a populated box
	t.Run("List files in populated box", func(t *testing.T) {
		files, err := box.listDataFiles()
		assert.NoError(err)
		assert.Len(files, 3) // Should only include the 3 data files

		expectedFiles := []string{
			filepath.Join(absDir, "file1.txt"),
			filepath.Join(absDir, "subdir", "file2.txt"),
			filepath.Join(absDir, "dir2", "nested", "file3.txt"),
		}
		// Sort to ensure consistent order for comparison
		sort.Strings(files)
		sort.Strings(expectedFiles)
		assert.Equal(expectedFiles, files)
	})

	// Test case 2: List files in an empty box (after deleting all data files)
	t.Run("List files in empty box", func(t *testing.T) {
		// Delete all previously created data files
		assert.NoError(box.Delete("file1.txt"))
		assert.NoError(box.Delete("subdir/file2.txt"))
		assert.NoError(box.Delete("dir2/nested/file3.txt"))

		files, err := box.listDataFiles()
		assert.NoError(err)
		assert.Len(files, 0)
	})
}

func TestBox_reencryptFile(t *testing.T) {
	assert := assert.New(t)

	// Setup: Create a new box
	dir := filepath.Join(testBoxDir, "reencrypt_file_test")
	defer os.RemoveAll(dir) //nolint: errcheck

	box, err := CreateBox(dir, testPasscode)
	assert.NoError(err)
	assert.NotNil(box)
	defer box.Close()
	assert.NoError(os.MkdirAll(box.tempDir, box.dirPerm))

	// Save an initial secret
	secretPath := "my/reencrypt/secret"
	fullPath := filepath.Join(dir, secretPath)
	originalData := []byte("data to be re-encrypted")
	assert.NoError(box.Save(secretPath, originalData))

	// Manually rotate the key to create an "old" key scenario
	// Generate new key
	newKey, err := box.newKey(1)
	assert.NoError(err)

	// Set current key
	box.currentKey = newKey
	box.currentKeyIndex = 1
	err = box.saveCurrentKeyIndex()
	assert.NoError(err)

	// Test case 1: Re-encrypt a file with an old key
	t.Run("Re-encrypt file with old key", func(t *testing.T) {
		// Before re-encryption, the file should still be encrypted with the old key
		origKeyIndex, err := box.getKeyIndex(fullPath)
		assert.NoError(err)
		assert.NotEqual(box.currentKeyIndex, origKeyIndex)
		box.reencryptFile(fullPath)

		// After re-encryption, the file should be encrypted with the current key
		newKeyIndex, err := box.getKeyIndex(fullPath)
		assert.NoError(err)
		assert.Equal(box.currentKeyIndex, newKeyIndex)

		loadedData, err := box.Load(secretPath)
		assert.NoError(err)
		assert.Equal(originalData, loadedData)
	})

	// Test case 2: Re-encrypt a file that is already using the current key
	t.Run("File already current key", func(t *testing.T) {
		// This file should already be using the current key from the previous test.
		initialModTime, err := os.Stat(fullPath)
		assert.NoError(err)

		box.reencryptFile(fullPath)

		// The file should not have been modified
		finalModTime, err := os.Stat(fullPath)
		assert.NoError(err)
		assert.Equal(initialModTime.ModTime(), finalModTime.ModTime())
	})

	// Test case 3: Handle corrupted file (unreadable)
	t.Run("Corrupted file (unreadable)", func(t *testing.T) {
		corruptedPath := filepath.Join(dir, "corrupted.bin")
		// Create a file but remove read permissions to simulate unreadable
		assert.NoError(os.WriteFile(corruptedPath, []byte("corrupt data"), 0000))
		defer os.Chmod(corruptedPath, 0600) //nolint: errcheck // Rebox permissions for cleanup

		// Re-encryption should not panic and ideally log an error (not directly testable here)
		assert.NotPanics(func() { box.reencryptFile(corruptedPath) })

		// File should still exist as reencryptFile only returns. No delete yet.
		_, err := os.Stat(corruptedPath)
		assert.NoError(err)
	})

	// Test case 4: Handle decryption failure (invalid encrypted data format)
	t.Run("Decryption failure", func(t *testing.T) {
		invalidDataPath := filepath.Join(dir, "invalid_encrypted.bin")
		assert.NoError(os.WriteFile(invalidDataPath, []byte{0x01, 0x02, 0x03}, 0600)) // Invalid encrypted data

		assert.NotPanics(func() { box.reencryptFile(invalidDataPath) })

		// File should still exist as reencryptFile only returns.
		_, err := os.Stat(invalidDataPath)
		assert.NoError(err)
	})
}
