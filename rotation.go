package safedep

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/fsnotify/fsnotify"
)

// rotate generates a new encryption key and re-encrypts all data
func (b *Box) rotate() error {
	lk, err := b.lock(b.lockFile)
	if err != nil {
		return fmt.Errorf("key rotation currently in process; cannot start a new one")
	}
	defer lk.unlock()

	// Stop any other updates that might be happening.
	select {
	case b.stopUpdateChan <- struct{}{}:
	default:
	}

	// Calculate new key index (roll over to 0 if at 255)
	newKeyIndex := b.currentKeyIndex + 1

	newKeyFilePath := filepath.Join(b.keyDir, fmt.Sprintf("key%d", newKeyIndex))
	_, err = os.Stat(newKeyFilePath)
	if !os.IsNotExist(err) {
		return fmt.Errorf("too many existing keys")
	}

	// Generate new key
	newKey, err := b.newKey(newKeyIndex)
	if err != nil {
		return fmt.Errorf("failed to save new key: %w", err)
	}

	// Set current key
	b.currentKey = newKey
	b.currentKeyIndex = newKeyIndex
	err = b.saveCurrentKeyIndex()
	if err != nil {
		return fmt.Errorf("failed to save key index file: %w", err)
	}

	go b.updateFiles(0)
	return nil
}

func (b *Box) updateFiles(calls int) {
	// Make sure we don't loop forever.  This is called recursively,
	// so only go 10 levels deep.  If we haven't succeeded by then,
	// something is very wrong.
	if calls > 10 {
		// TODO: Write unit test for this case.
		return
	}
	err := os.MkdirAll(b.tempDir, b.dirPerm)
	if err != nil {
		// Could not create temporary directory.
		// TODO: Log an error message.
		return
	}

	// Get list of all files to re-encrypt
	files, err := b.listDataFiles()
	if err != nil {
		return
	}
	for _, file := range files {
		select {
		case <-b.stopUpdateChan:
			return
		default:
			b.reencryptFile(file)
		}
	}

	// Clean up old keys if this successfully updated all fileb.
	newKeyIndex := b.currentKeyIndex
	// Get list of all files again, just to make sure there weren't new oneb.
	files, err = b.listDataFiles()
	if err != nil {
		return
	}
	for _, file := range files {
		i, err := b.getKeyIndex(file)
		if err != nil || i != newKeyIndex {
			b.updateFiles(calls + 1) // Didn't get them all, redo the update.
			return
		}
	}
	lk, err := b.lock(b.lockFile)
	if err != nil {
		return
	}
	// Don't defer the unlock until after knowing if recursive call will be made
	if b.currentKeyIndex != newKeyIndex {
		// A rotation happened while checking, can't delete old keyb.  Redo.
		lk.unlock()
		b.updateFiles(calls + 1)
		return
	}
	defer lk.unlock()
	curKeyPath := filepath.Join(b.keyDir, fmt.Sprintf("key%d", newKeyIndex))
	allKeys, err := filepath.Glob(filepath.Join(b.keyDir, "key*"))
	if err != nil {
		return
	}
	for _, keyFile := range allKeys {
		if keyFile != curKeyPath {
			_ = os.Remove(keyFile)
		}
	}
	_ = os.RemoveAll(b.tempDir)
}

// listDataFiles returns all data files (excluding key files)
func (b *Box) listDataFiles() ([]string, error) {
	var files []string

	err := filepath.Walk(b.dir, func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}

		// Skip the keys directory but recurse into other directories
		if info.IsDir() {
			if strings.HasPrefix(path, b.keyDir) {
				return filepath.SkipDir
			}
			return nil
		}

		files = append(files, path)
		return nil
	})

	return files, err
}

// reencryptFile re-encrypts a single file with the new key
func (b *Box) reencryptFile(path string) {
	lk, err := b.lock(path)
	if err != nil {
		b.dbg("failed to acquire lock for %s", path)
		return
	}
	defer lk.unlock()

	// Read and decrypt with old key
	encryptedData, err := os.ReadFile(path)
	if err != nil {
		// Failed to read file.  Delete it.
		b.dbg("failed to read %s: %s", path, err.Error())
		_ = os.Remove(path)
		return
	}

	if len(encryptedData) < 1 {
		// Invalid file format, so no useful data.  Delete this file.
		b.dbg("zero length file: %s", path)
		_ = os.Remove(path)
		return
	}

	oldKeyIndex := encryptedData[0]

	if oldKeyIndex == b.currentKeyIndex {
		// Already updated, no need to re-encrypt.
		return
	}

	data, err := b.decryptData(encryptedData)
	if err != nil {
		// Failed to decrypt, so this data is uselesb.  Delete this file.
		b.dbg("failed to decrypt %s: %s", path, err.Error())
		_ = os.Remove(path)
		return
	}

	// Encrypt with new key
	newEncryptedData, err := b.encryptData(data)
	if err != nil {
		// failed to encrypt with new key, just return leaving file
		// encrypted by old key
		b.dbg("failed to encrypt %s: %s", path, err.Error())
		return
	}

	// Write newly encrypted file to a temp file, then move it into place
	// to make the write as atomic as possible.
	f, err := os.CreateTemp(b.tempDir, filepath.Base(path))
	if err != nil {
		b.dbg("failed to create temp file %s: %s", path, err.Error())
		return
	}
	tmpPath := f.Name()
	defer f.Close() //nolint:errcheck
	if err = f.Chmod(b.filePerm); err != nil {
		b.dbg("failed to chmod temp file %s: %s", path, err.Error())
		_ = os.Remove(tmpPath)
		return
	}
	_, err = f.Write(newEncryptedData)
	if err != nil {
		// Failed to write newly encrypted file.
		// Delete the possibly partially written temp file but
		// leave the original file encrypted by old key
		b.dbg("failed to write to temp file %s: %s", path, err.Error())
		_ = os.Remove(tmpPath)
		return
	}

	err = os.Rename(tmpPath, path)
	if err != nil {
		b.dbg("failed to move temp file %s: %s", path, err.Error())
		return
	}
}

// startRotateWatch initializes an fsnotify watch on the keys directory
// to see if any other process has done a key rotation.
func (b *Box) startRotateWatch() error {
	w, err := fsnotify.NewWatcher()
	if err != nil {
		return err
	}
	err = w.Add(b.keyDir)
	if err != nil {
		return err
	}
	go b.rotateWatch(w)
	return nil
}

// rotateWatch is the goroutine that handles fsnotify messages from the
// keys directory to see if any other process has done a key rotation.
func (b *Box) rotateWatch(watcher *fsnotify.Watcher) {
	defer watcher.Close() //nolint: errcheck
	for {
		select {
		case <-b.stopWatchChan:
			// Stop signal received, exit gracefully
			return
		case event, ok := <-watcher.Events:
			if !ok {
				return
			}
			if event.Has(fsnotify.Write) && event.Name == b.curKeyIdxFile {
				lk, err := b.rLock(b.lockFile)
				if err != nil {
					return
				}
				err = b.loadCurrentKey()
				lk.unlock()
				if err != nil {
					return
				}
			}
		case err, ok := <-watcher.Errors:
			if !ok {
				return
			}
			if err != nil {
				return
			}
		}
	}
}
