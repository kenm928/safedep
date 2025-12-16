package safedep

import (
	"crypto/rand"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestCreateBox(t *testing.T) {
	assert := assert.New(t)

	// Test case 1: Create a new box in non-existent directory
	t.Run("New box in empty directory", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "new_box_test")
		defer os.RemoveAll(dir) //nolint: errcheck

		assert.NoError(os.RemoveAll(dir)) // Ensure dir does not exist.
		box, err := CreateBox(dir, testPasscode)
		assert.NoError(err)
		assert.NotNil(box)
		assert.NotNil(box.currentKey, "currentKey should not be nil")

		box.Close()
	})

	// Test case 2: Create a new box in an empty directory
	t.Run("New box in empty directory", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "new_box_test")
		defer os.RemoveAll(dir) //nolint: errcheck

		assert.NoError(os.RemoveAll(dir))      // Ensure dir does not exist.
		assert.NoError(os.MkdirAll(dir, 0700)) // Create empty directory.
		box, err := CreateBox(dir, testPasscode)
		assert.NoError(err)
		assert.NotNil(box)
		assert.NotNil(box.currentKey, "currentKey should not be nil")

		box.Close()
	})

	// Test case 3: Create a new box in non-empty directory
	t.Run("New box in empty directory", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "new_box_test")
		defer os.RemoveAll(dir) //nolint: errcheck

		assert.NoError(os.RemoveAll(dir))      // Ensure dir does not exist.
		assert.NoError(os.MkdirAll(dir, 0700)) // Create empty directory.
		filePath := filepath.Join(dir, ".notempty")
		assert.NoError(os.WriteFile(filePath, []byte("hello"), 0600))

		box, err := CreateBox(dir, testPasscode)
		assert.Error(err)
		assert.Nil(box)
		assert.Contains(err.Error(), "is not empty")

		box.Close()
	})

	// Test case 4: Empty passcode
	t.Run("Empty passcode", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "empty_passcode_test")
		defer os.RemoveAll(dir) //nolint: errcheck

		passcode := []byte("")
		box, err := CreateBox(dir, passcode)
		assert.Error(err)
		assert.Nil(box)
		assert.Contains(err.Error(), "passcode must not be empty")
	})

	// Test case 5: Directory exists but is a file
	t.Run("Directory is a file", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "file_instead_of_dir_test")
		assert.NoError(os.MkdirAll(dir, 0700))
		defer os.RemoveAll(dir) //nolint: errcheck

		filePath := filepath.Join(dir, "testfile.txt")
		err := os.WriteFile(filePath, []byte("hello"), 0600)
		assert.NoError(err)

		box, err := CreateBox(filePath, testPasscode)
		assert.Error(err)
		assert.Nil(box)
		//TODO:		assert.Contains(err.Error(), "is not a directory")
	})
}

func TestOpenBox(t *testing.T) {
	assert := assert.New(t)

	// Test case 1: Open an existing valid box
	t.Run("Open existing box", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "existing_box_test")
		defer os.RemoveAll(dir) //nolint: errcheck

		// Create an initial box
		box, err := CreateBox(dir, testPasscode)
		assert.NoError(err)
		assert.NotNil(box)
		box.Close()

		// Open the existing box
		box, err = OpenBox(dir, testPasscode)
		assert.NoError(err)
		assert.NotNil(box)
		assert.Equal(uint8(0), box.currentKeyIndex, "currentKeyIndex should be 0 after opening an existing box")
		box.Close()
	})

	// Test case 2: Empty passcode
	t.Run("Empty passcode", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "empty_passcode_test")
		defer os.RemoveAll(dir) //nolint: errcheck

		passcode := []byte("")
		box, err := OpenBox(dir, passcode)
		assert.Error(err)
		assert.Nil(box)
		assert.Contains(err.Error(), "passcode must not be empty")
	})

	// Test case 3: Directory exists but is a file
	t.Run("Directory is a file", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "file_instead_of_dir_test")
		assert.NoError(os.MkdirAll(dir, 0700))
		defer os.RemoveAll(dir) //nolint: errcheck

		filePath := filepath.Join(dir, "testfile.txt")
		err := os.WriteFile(filePath, []byte("hello"), 0600)
		assert.NoError(err)

		box, err := OpenBox(filePath, testPasscode)
		assert.Error(err)
		assert.Nil(box)
		//TODO:		assert.Contains(err.Error(), "is not a directory")
	})

	// Test case 5: Non-empty directory that is not a box
	t.Run("Non-empty non-box directory", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "non_empty_non_box_test")
		assert.NoError(os.MkdirAll(dir, 0700))
		defer os.RemoveAll(dir) //nolint: errcheck

		err := os.WriteFile(filepath.Join(dir, "random.txt"), []byte("data"), 0600)
		assert.NoError(err)

		box, err := OpenBox(dir, testPasscode)
		assert.Error(err)
		assert.Nil(box)
		//TODO: assert.Contains(err.Error(), "is not empty")
	})
}

func TestBox_Close(t *testing.T) {
	assert := assert.New(t)

	// Create a new box
	dir := filepath.Join(testBoxDir, "close_test")
	defer os.RemoveAll(dir) //nolint: errcheck

	box, err := newTestBox(dir)
	assert.NoError(err)
	assert.NotNil(box)

	// Save some data to ensure primaryKey and currentKey are populated
	box.primaryKey = []byte("some-primary-key-data-1234567890123")
	box.currentKey = &keyData{
		alg: algAES256GCM,
		key: []byte("some-current-key-data-1234567890123"),
	}

	box.Close()

	// Verify keys are wiped (all zeros)
	for _, b := range box.primaryKey {
		assert.Equal(byte(0), b, "primaryKey should be zeroed")
	}
	for _, b := range box.currentKey.key {
		assert.Equal(byte(0), b, "currentKey should be zeroed")
	}

	// Verify box fields are cleared
	assert.Equal("", box.dir)
	assert.Equal("", box.keyDir)
	assert.Equal("", box.saltFile)
	assert.Equal("", box.curKeyIdxFile)
}

func TestBox_NewPass(t *testing.T) {
	assert := assert.New(t)

	dir := filepath.Join(testBoxDir, "newpass")
	defer os.RemoveAll(dir) //nolint: errcheck

	box, err := newTestBox(dir)
	assert.NoError(err)
	newPwDirPath := filepath.Join(dir, newPwDirName)

	// Test case 1: Successful newpass
	t.Run("NewPass Success", func(t *testing.T) {
		err := box.NewPass([]byte("new_passcode"))
		assert.NoError(err)
		assert.False(checkDirExists(newPwDirPath))
	})

	// Test case 2: Empty new passcode
	t.Run("NewPass Empty Passcode", func(t *testing.T) {
		err := box.NewPass([]byte(""))
		assert.Error(err)
		assert.False(checkDirExists(newPwDirPath))
	})

	// Test case 3: Box locked
	t.Run("NewPass locked", func(t *testing.T) {
		lk, err := box.lock(box.lockFile)
		assert.NoError(err)
		defer lk.unlock()
		err = box.NewPass(testPasscode)
		assert.Error(err)
		assert.Contains(err.Error(), "is being modified")
		assert.False(checkDirExists(newPwDirPath))
	})

	// Test case 4: Successful newpass
	t.Run("NewPass Success", func(t *testing.T) {
		err := box.NewPass([]byte("new_passcode"))
		assert.NoError(err)
		assert.False(checkDirExists(newPwDirPath))
	})
}

func checkDirExists(dir string) bool {
	st, err := os.Stat(dir)
	if err == nil && st.IsDir() {
		return true
	}
	return false
}

func TestBox_checkForOldKeys(t *testing.T) {
	assert := assert.New(t)

	// Helper to create a box with multiple key files (simulating a crash during rotation)
	createCorruptedBox := func(dir string, passcode []byte) (*Box, error) {
		box, err := newTestBox(dir)
		if err != nil {
			return nil, err
		}

		// Create an old key file (key1) in addition to key0
		_, err = box.newKey(1) // This will create key1 and save it.
		if err != nil {
			return nil, err
		}
		box.Close()
		return box, nil
	}

	// Test case 1: No old keys (should do nothing)
	t.Run("No old keys", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "check_old_keys_no_old")
		defer os.RemoveAll(dir) //nolint: errcheck

		box, err := CreateBox(dir, testPasscode)
		assert.NoError(err)
		assert.NotNil(box)

		err = box.checkForOldKeys()
		assert.NoError(err)
		box.Close()
	})

	// Test case 2: Multiple key files (should trigger recovery)
	t.Run("Multiple key files", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "check_old_keys_multiple")
		defer os.RemoveAll(dir) //nolint: errcheck

		corruptedBox, err := createCorruptedBox(dir, testPasscode)
		assert.NoError(err)
		assert.NotNil(corruptedBox)

		// Open the box again, which will call checkForOldKeys
		box, err := newTestBox(dir)
		assert.NoError(err)
		assert.NotNil(box)
		// The recovery process runs in a goroutine, so we can't directly assert its immediate effect.
		// We can, however, check that checkForOldKeys itself returned no error.
		box.Close()
	})
}

func TestBox_checkAndRestoreOldKeysDir(t *testing.T) {
	assert := assert.New(t)

	// Test case 1: Old directory doesn't exist - should return error
	t.Run("Old directory does not exist", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "check_restore_no_old")
		defer os.RemoveAll(dir) //nolint: errcheck

		box, err := CreateBox(dir, testPasscode)
		assert.NoError(err)
		assert.NotNil(box)
		defer box.Close()

		// No old directory exists
		err = box.checkAndRestoreOldKeysDir()
		assert.Error(err)
		assert.Contains(err.Error(), "does not contain a safedep Box")
	})

	// Test case 2: Old directory exists, keyDir doesn't exist - should restore
	t.Run("Restore old directory when keyDir missing", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "check_restore_restore")
		defer os.RemoveAll(dir) //nolint: errcheck

		// Create a box
		box, err := CreateBox(dir, testPasscode)
		assert.NoError(err)
		assert.NotNil(box)
		keyDir := box.keyDir
		box.Close()

		// Simulate interrupted NewPass: move keyDir to oldDir
		oldDir := filepath.Join(dir, oldPwDirName)
		err = os.Rename(keyDir, oldDir)
		assert.NoError(err)

		// Verify keyDir doesn't exist
		_, err = os.Stat(keyDir)
		assert.True(os.IsNotExist(err))

		// Re-open box (which will call checkAndRestoreOldKeysDir)
		box2, err := OpenBox(dir, testPasscode)
		assert.NoError(err)
		assert.NotNil(box2)
		defer box2.Close()

		// Verify keyDir was restored
		_, err = os.Stat(box2.keyDir)
		assert.NoError(err, "keyDir should be restored")

		// Verify oldDir no longer exists
		_, err = os.Stat(oldDir)
		assert.True(os.IsNotExist(err), "oldDir should be moved to keyDir")
	})

	// Test case 3: Old directory exists, keyDir already exists - should do nothing
	t.Run("Old directory exists but keyDir already restored", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "check_restore_already_restored")
		defer os.RemoveAll(dir) //nolint: errcheck

		// Create a box
		box, err := CreateBox(dir, testPasscode)
		assert.NoError(err)
		assert.NotNil(box)
		keyDirPath := box.keyDir
		box.Close()

		// Create oldDir alongside existing keyDir (simulating race condition)
		oldDir := filepath.Join(dir, oldPwDirName)
		err = os.MkdirAll(oldDir, 0700)
		assert.NoError(err)

		// Create a dummy file in oldDir to make it look like a valid old keys dir
		dummyFile := filepath.Join(oldDir, "dummy")
		err = os.WriteFile(dummyFile, []byte("dummy"), 0600)
		assert.NoError(err)

		// Verify keyDir exists
		_, err = os.Stat(keyDirPath)
		assert.NoError(err)

		// Create a new box instance to call checkAndRestoreOldKeysDir
		box2 := &Box{
			dir:      dir,
			keyDir:   keyDirPath,
			dirPerm:  0700,
			filePerm: 0600,
		}

		// Call checkAndRestoreOldKeysDir - should do nothing since keyDir exists
		err = box2.checkAndRestoreOldKeysDir()
		assert.NoError(err)

		// Verify keyDir still exists
		_, err = os.Stat(keyDirPath)
		assert.NoError(err)

		// OldDir may or may not still exist (function doesn't clean it up in this case)
	})

	/*
		   // TODO: Use goroutine to unlock the lock.  Or mock lock failure.
		// Test case 4: Lock acquisition fails but keyDir exists - should return nil
		t.Run("Lock fails but keyDir exists", func(t *testing.T) {
			dir := filepath.Join(testBoxDir, "check_restore_lock_fail_keydir_exists")
			defer os.RemoveAll(dir) //nolint: errcheck

			// Create a box
			box, err := CreateBox(dir, testPasscode)
			assert.NoError(err)
			assert.NotNil(box)
			defer box.Close()

			// Create oldDir
			oldDir := filepath.Join(dir, oldPwDirName)
			err = os.MkdirAll(oldDir, 0700)
			assert.NoError(err)

			// Lock the oldDir lockfile to prevent checkAndRestoreOldKeysDir from acquiring it
			lockfile := filepath.Join(oldDir, lockFileName)
			err = os.MkdirAll(filepath.Dir(lockfile), 0700)
			assert.NoError(err)
			lockedFile, err := os.OpenFile(lockfile, os.O_CREATE|os.O_RDWR, 0600)
			assert.NoError(err)
			defer lockedFile.Close()

			// Acquire exclusive lock on the lockfile
			box2 := &Box{
				dir:      dir,
				keyDir:   box.keyDir,
				dirPerm:  0700,
				filePerm: 0600,
			}
			lk, err := box2.lock(lockfile)
			assert.NoError(err)
			defer lk.unlock()

			// Verify keyDir exists
			_, err = os.Stat(box.keyDir)
			assert.NoError(err)

			// Call checkAndRestoreOldKeysDir - should return nil since keyDir exists
			err = box.checkAndRestoreOldKeysDir()
			assert.NoError(err)
		})

		// Test case 5: Lock acquisition fails and keyDir doesn't exist - should return error
		t.Run("Lock fails and keyDir missing", func(t *testing.T) {
			dir := filepath.Join(testBoxDir, "check_restore_lock_fail_no_keydir")
			defer os.RemoveAll(dir) //nolint: errcheck

			// Create a box
			box, err := CreateBox(dir, testPasscode)
			assert.NoError(err)
			assert.NotNil(box)

			// Move keyDir to oldDir
			oldDir := filepath.Join(dir, oldPwDirName)
			err = os.Rename(box.keyDir, oldDir)
			assert.NoError(err)
			box.Close()

			// Lock the oldDir lockfile to prevent checkAndRestoreOldKeysDir from acquiring it
			lockfile := filepath.Join(oldDir, lockFileName)
			box2 := &Box{
				dir:      dir,
				keyDir:   filepath.Join(dir, keyDirName),
				dirPerm:  0700,
				filePerm: 0600,
			}
			lk, err := box2.lock(lockfile)
			assert.NoError(err)
			defer lk.unlock()

			// Verify keyDir doesn't exist
			_, err = os.Stat(box2.keyDir)
			assert.True(os.IsNotExist(err))

			// Call checkAndRestoreOldKeysDir - should return error since keyDir doesn't exist
			err = box2.checkAndRestoreOldKeysDir()
			assert.Error(err)
			assert.Contains(err.Error(), "error checking keys directory")
		})
	*/
	// Test case 6: Old directory disappears while waiting for lock - should return error
	t.Run("Old directory disappears during lock acquisition", func(t *testing.T) {
		dir := filepath.Join(testBoxDir, "check_restore_old_disappears")
		defer os.RemoveAll(dir) //nolint: errcheck

		// Create a box
		box, err := CreateBox(dir, testPasscode)
		assert.NoError(err)
		assert.NotNil(box)

		// Move keyDir to oldDir
		oldDir := filepath.Join(dir, oldPwDirName)
		err = os.Rename(box.keyDir, oldDir)
		assert.NoError(err)
		box.Close()

		// Create a new box instance
		box2 := &Box{
			dir:      dir,
			keyDir:   filepath.Join(dir, keyDirName),
			dirPerm:  0700,
			filePerm: 0600,
		}

		// Remove oldDir after box2 is created but before checkAndRestoreOldKeysDir is called
		// This simulates the oldDir being removed by another process
		err = os.RemoveAll(oldDir)
		assert.NoError(err)

		// Call checkAndRestoreOldKeysDir - should return error since oldDir doesn't exist
		err = box2.checkAndRestoreOldKeysDir()
		assert.Error(err)
		assert.Contains(err.Error(), "does not contain a safedep Box")
	})
}

func TestDeriveKeyFromPasscode(t *testing.T) {
	assert := assert.New(t)

	salt := []byte("16_byte_salt_foo")
	shortSalt := []byte("short_salt")

	// Test case 1: Successful key derivation with valid salt
	t.Run("Successful key derivation", func(t *testing.T) {
		key, err := deriveKeyFromPasscode(testPasscode, salt)
		assert.NoError(err)
		assert.NotNil(key)
		assert.Len(key, int(argon2KeyLen))

		// Ensure deterministic output for same input
		key2, err := deriveKeyFromPasscode(testPasscode, salt)
		assert.NoError(err)
		assert.Equal(key, key2)
	})

	// Test case 2: Short salt (should return error)
	t.Run("Short salt", func(t *testing.T) {
		key, err := deriveKeyFromPasscode(testPasscode, shortSalt)
		assert.Error(err)
		assert.Nil(key)
		assert.Contains(err.Error(), "salt must be at least 16 bytes")
	})

	// Test case 3: Empty passcode (Argon2id handles this, but we should ensure no crash)
	t.Run("Empty passcode", func(t *testing.T) {
		emptyPasscode := []byte("")
		key, err := deriveKeyFromPasscode(emptyPasscode, salt)
		assert.NoError(err)
		assert.NotNil(key)
		assert.Len(key, int(argon2KeyLen))
	})

	// Test case 4: Nil passcode
	t.Run("Nil passcode", func(t *testing.T) {
		key, err := deriveKeyFromPasscode(nil, salt)
		assert.NoError(err)
		assert.NotNil(key)
		assert.Len(key, int(argon2KeyLen))
	})
}

func TestGenerateSalt(t *testing.T) {
	assert := assert.New(t)

	// Test case 1: Successful salt generation
	t.Run("Successful salt generation", func(t *testing.T) {
		salt1, err := generateSalt()
		assert.NoError(err)
		assert.NotNil(salt1)
		assert.Len(salt1, 16)

		// Ensure salts are random (highly unlikely to be equal)
		salt2, err := generateSalt()
		assert.NoError(err)
		assert.NotNil(salt2)
		assert.Len(salt2, 16)
		assert.NotEqual(salt1, salt2)
	})
}

func BenchmarkArgon2id(b *testing.B) {
	salt := make([]byte, 16)
	passcode := make([]byte, 16)

	b.ResetTimer() // Do not time the initial derivation
	for b.Loop() {
		_, _ = rand.Read(salt)
		_, _ = rand.Read(passcode)
		_, _ = deriveKeyFromPasscode(testPasscode, salt)
	}
}

/*
func BenchmarkArgon2id2Gig(b *testing.B) {
	salt := make([]byte, 16)
	passcode := make([]byte, 16)
	argon2Time = 1
	argon2Memory = 2 * 1024 * 1024

	b.ResetTimer()	// Do not time the initial derivation
	for b.Loop() {
		_, _ = rand.Read(salt)
		_, _ = rand.Read(passcode)
		_, _ = deriveKeyFromPasscode(testPasscode, salt)
	}
}
*/
