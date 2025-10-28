package safedep

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"

	"golang.org/x/crypto/argon2"
)

const (
	// File names
	keyDirName      = ".safedepkeys"
	primarySaltFile = "primarysalt"
	curKeyIdxFile   = "currentkey"
	lockFileName    = ".keylock"
	tempDirName     = "tempfiles"
	newPwDirName    = ".safedepkeys.newpw"
	oldPwDirName    = ".safedepkeys.oldpw"

	// Argon2id key derivation constants
	// These parameters provide strong security while being reasonably fast
	argon2Time    = uint32(3)         // Number of iterations
	argon2Memory  = uint32(48 * 1024) // 48 MB memory usage
	argon2Threads = uint8(4)          // Number of threads
	argon2KeyLen  = uint32(32)        // Output key length
	saltLength    = 16                // Number of bytes for salt == 128 bits
)

type algorithm uint8

// Algorithms
const (
	algAES256GCM algorithm = iota
	invalidAlgorithm
)

// Box represents a secure storage for sensitive data
type Box struct {
	dir             string
	keyDir          string
	saltFile        string
	curKeyIdxFile   string
	lockFile        string
	tempDir         string
	primaryKey      []byte
	currentKey      *keyData
	currentKeyIndex uint8
	dirPerm         os.FileMode
	filePerm        os.FileMode
	stopWatchChan   chan struct{}
	stopUpdateChan  chan struct{}
	alg             algorithm
	Debug           bool // Whether to log debug messages or not
}

type keyData struct {
	alg algorithm
	key []byte
}

// TODO: Figure out a way to do logging appropriate to the calling program.
func (b *Box) dbg(format string, args ...interface{}) {
	if b.Debug {
		fmt.Println("dbg:", fmt.Sprintf(format, args...))
	}
}

// TODO: Ensure keys cannot be written to swap or core files.

// CreateBox creates a new Box at dirpath.
func CreateBox(dirpath string, passcode []byte) (*Box, error) {
	box, err := initBox(dirpath, passcode)
	if err != nil {
		return nil, err
	}

	stat, err := os.Stat(box.dir)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("error accessing %s: %w", box.dir, err)
	}
	if err == nil {
		if !stat.IsDir() {
			return nil, fmt.Errorf("%s is not a directory: %w", box.dir, err)
		}
		// Dir exists, make sure it's empty.
		dirFiles, err := os.ReadDir(box.dir)
		if err != nil || len(dirFiles) != 0 {
			return nil, fmt.Errorf("%s is not empty", box.dir)
		}
	}

	err = box.createNewBox(passcode) // passcode needed to set salt.
	if err != nil {
		return nil, err
	}

	// Start watcher for key rotation done by other processes
	err = box.startRotateWatch()
	if err != nil {
		return nil, err
	}

	return box, nil
}

// OpenBox opens the existing Box at dirpath.
func OpenBox(dirpath string, passcode []byte) (*Box, error) {
	box, err := initBox(dirpath, passcode)
	if err != nil {
		return nil, err
	}

	stat, err := os.Stat(box.dir)
	if os.IsNotExist(err) {
		return nil, fmt.Errorf("%s does not exist", box.dir)
	} else if err != nil {
		return nil, fmt.Errorf("error accessing %s: %w", box.dir, err)
	} else if !stat.IsDir() {
		return nil, fmt.Errorf("%s is not a directory: %w", box.dir, err)
	}

	// Directory exists, check if it's a valid box
	_, err = os.Stat(box.keyDir)
	if os.IsNotExist(err) {
		// No keys directory, check for old keys directory
		err = box.checkAndRestoreOldKeysDir()
		if err != nil {
			return nil, err
		}
	} else if err != nil {
		return nil, fmt.Errorf("error accessing %s: %w", box.keyDir, err)
	}

	// Check that the primary key salt, currentkeyindex, and keyN files
	// are all there.
	_, err = os.Stat(box.saltFile)
	if err != nil {
		return nil, fmt.Errorf("%s is not a valid box, no salt file", box.dir)
	}
	data, err := os.ReadFile(box.curKeyIdxFile)
	if err != nil || len(data) != 1 {
		return nil, fmt.Errorf("%s is not a valid box, no key index", box.dir)
	}
	curKeyIdxFile := filepath.Join(box.keyDir, fmt.Sprintf("key%d", data[0]))
	_, err = os.Stat(curKeyIdxFile)
	if err != nil {
		return nil, fmt.Errorf("%s is not a valid box, no key file", box.dir)
	}

	err = box.openExistingBox(passcode) // passcode needed for primary key.
	if err != nil {
		return nil, err
	}

	// Start recovery process if needed
	if err = box.checkForOldKeys(); err != nil {
		return nil, err
	}

	// Start watcher for key rotation done by other processes
	err = box.startRotateWatch()
	if err != nil {
		return nil, err
	}

	return box, nil
}

// Close closes the box and cleans up resources
func (b *Box) Close() {
	if b == nil {
		return
	}
	// Send stop signal to rotateWatch goroutine
	if b.stopWatchChan != nil {
		select {
		case <-b.stopWatchChan:
			// Channel already closed, do nothing
		default:
			close(b.stopWatchChan)
		}
	}

	// Send stop signal to rotateWatch goroutine
	if b.stopUpdateChan != nil {
		select {
		case <-b.stopUpdateChan:
			// Channel already closed, do nothing
		default:
			close(b.stopUpdateChan)
		}
	}

	// Clear sensitive data from memory
	Wipe(b.primaryKey)
	Wipe(b.currentKey.key)

	// Ensure future references fail:
	b.dir = ""
	b.keyDir = ""
	b.saltFile = ""
	b.curKeyIdxFile = ""
}

// NewPass re-encrypts the decryption key on-disk with a new passcode.
// It will write zeroes over the old on-disk key before writing the new
// key, just to ensure that the old passcode can no longer be used to
// decrypt the key to this box.
//
// WARNING:  If multiple processes are accessing the same Box, processes
// other than the one that called this function will lose access to the
// box until they re-open it with the new passcode.
func (b *Box) NewPass(newpasscode []byte) error {
	if len(newpasscode) == 0 {
		return fmt.Errorf("passcode must not be empty")
	}

	lk, err := b.lockNB(b.lockFile)
	if err != nil {
		return fmt.Errorf("box at %s is being modified: %w", b.dir, err)
	}
	defer lk.unlock()

	// This first copies the `.safedepkeys` directory into a new
	// directory, `.safedepkeys.newpw`.  Then it updates all the keys in
	// the new directory with the new passcode, then renames the current
	// `.safedepkeys` directory to `.safedepkeys.oldpw`, renames
	// `.safedepkeys.newpw` to `.safedepkeys`, then deletes
	// `.safedepkeys.oldpw`.  This guarantees that if the NewPass process
	// is interrupted at any point, the box will still be accessible
	// from either the old passcode or new passcode.

	// Copy `.safedepkeys` to `.safedepkeys.newpw`.
	// TODO: Do this in Golang, but since no library currently exists that
	// I could find, relying on bash is the best option.
	newdir := filepath.Join(b.dir, newPwDirName)
	cmd := exec.Command("/bin/cp", "-pr", b.keyDir, newdir)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("failed to create new keys directory with %s: %w",
			out, err)
	}
	defer newpassCleanup(newdir) // Deletes .newpw directory if failure happens.
	// On success, the .newpw directory won't exist any more, so this is safe.

	// Generate salt, then get new primaryKey with Argon2id
	salt, err := generateSalt()
	if err != nil {
		return fmt.Errorf("failed to generate random salt: %w", err)
	}
	err = b.writeFile(filepath.Join(newdir, primarySaltFile), salt)
	if err != nil {
		return fmt.Errorf("failed to write salt for new primary key: %w", err)
	}
	newPrimaryKey, err := deriveKeyFromPasscode(newpasscode, salt)
	if err != nil {
		return fmt.Errorf("failed to generate new primary key: %w", err)
	}

	keys, err := filepath.Glob(filepath.Join(newdir, "key*"))
	if err != nil {
		return fmt.Errorf("failed to read keys directory: %w", err)
	}
	for _, keyPath := range keys {
		key, err := b.loadKeyFromPath(keyPath)
		if err != nil {
			return fmt.Errorf("failed to read key %s: %w", keyPath, err)
		}
		encKey, err := b.encryptKey(key, newPrimaryKey)
		if err != nil {
			return fmt.Errorf("failed to encrypt %s: %w", keyPath, err)
		}
		err = b.writeFile(keyPath, encKey)
		if err != nil {
			return fmt.Errorf("failed to write key %s: %w", keyPath, err)
		}
	}
	oldDir := filepath.Join(b.dir, oldPwDirName)
	err = os.Rename(b.keyDir, oldDir)
	if err != nil {
		return fmt.Errorf("failed to move keys dir to .oldpw: %w", err)
	}
	err = os.Rename(newdir, b.keyDir)
	// This had better have succeeded, or we're borked.
	if err != nil {
		// Try to recover by restoring the original keydir.  If that fails,
		// there's nothing we can do to recover the box.
		_ = os.Rename(oldDir, b.keyDir)
		return fmt.Errorf("failed to move new keys dir: %w", err)
	}

	// New key dir is in place.  Start using new passcode.
	b.primaryKey = newPrimaryKey
	zeroOldKeys(oldDir)

	return nil
}

// Code common to both CreateBox() and OpenBox()
func initBox(dirpath string, passcode []byte) (*Box, error) {
	if len(passcode) == 0 {
		return nil, fmt.Errorf("passcode must not be empty")
	}

	boxPath, err := filepath.Abs(dirpath)
	if err != nil {
		return nil, fmt.Errorf("error parsing directory %s: %w", dirpath, err)
	}

	box := &Box{
		dir:            boxPath,
		keyDir:         filepath.Join(boxPath, keyDirName),
		saltFile:       filepath.Join(boxPath, keyDirName, primarySaltFile),
		curKeyIdxFile:  filepath.Join(boxPath, keyDirName, curKeyIdxFile),
		lockFile:       filepath.Join(boxPath, keyDirName, lockFileName),
		tempDir:        filepath.Join(boxPath, keyDirName, tempDirName),
		alg:            algAES256GCM,
		stopUpdateChan: make(chan struct{}),
		stopWatchChan:  make(chan struct{}),
		Debug:          false,
	}

	return box, nil
}

func (b *Box) checkAndRestoreOldKeysDir() error {
	// Check if old keydir from NewPass() exists.
	oldDir := filepath.Join(b.dir, oldPwDirName)
	_, err := os.Stat(oldDir)
	if err != nil {
		return fmt.Errorf("%s does not contain a safedep Box", b.dir)
	}
	// Old directory is here, restore it.  NewPass() failed between
	// moving the keydir to .oldpw and moving .newpw to the keydir.

	// First make sure no one else is restoring or restored the
	// directory.
	lockfile := filepath.Join(oldDir, lockFileName)
	lk, err := b.lock(lockfile)
	if err != nil {
		// Directory could have been moved before the lock could be
		// acquired.
		_, err := os.Stat(b.keyDir)
		if err != nil {
			return fmt.Errorf("error checking keys directory: %w", err)
		}
		return nil
	}
	defer lk.unlock()
	_, err = os.Stat(b.keyDir)
	if err != nil {
		// Nothing else moved this to the normal keys directory while
		// waiting for the lock. Now make sure the oldDir still exists.
		_, err = os.Stat(oldDir)
		if err != nil {
			// Something went terribly wrong.
			return fmt.Errorf("keys directory corrupted: %w", err)
		}
		err = os.Rename(oldDir, b.keyDir)
		if err != nil {
			// Again, something went terribly wrong.
			return fmt.Errorf("could not restore keys directory: %w", err)
		}
	}
	// The old directory has been restored.
	return nil
}

func (b *Box) createNewBox(passcode []byte) error {
	// Create keys directory, which will auto-create box dir if it
	// does not already exist.
	b.dirPerm = 0700
	b.filePerm = 0600

	if err := os.MkdirAll(b.keyDir, b.dirPerm); err != nil {
		return fmt.Errorf("failed to create keys directory: %w", err)
	}

	// TODO: Double check that this works.  Evaluate race conditions carefully.
	lk, err := b.lockNB(b.lockFile)
	if err != nil {
		return fmt.Errorf("error locking %s: %w", b.lockFile, err)
	}
	defer lk.unlock()

	if err := b.createPrimaryKey(passcode); err != nil {
		return fmt.Errorf("failed to extract primary key from passcode")
	}

	// Generate initial key
	key, err := b.newKey(0)
	if err != nil {
		return fmt.Errorf("failed to create key0: %w", err)
	}

	// Set current key
	b.currentKey = key
	b.currentKeyIndex = 0

	// Save current key index
	if err := b.saveCurrentKeyIndex(); err != nil {
		return fmt.Errorf("failed to initialize box: %w", err)
	}

	return nil
}

func (b *Box) openExistingBox(passcode []byte) error {
	lk, err := b.rLock(b.lockFile)
	if err != nil {
		return fmt.Errorf("error locking %s: %w", b.keyDir, err)
	}
	defer lk.unlock()

	err = b.getPrimaryKey(passcode) // passcode needed to retrieve salt.
	if err != nil {
		return err
	}
	err = b.loadCurrentKey()
	if err != nil {
		return err
	}
	stat, err := os.Stat(b.dir)
	if err != nil {
		return err // This should never fail.
	}
	b.dirPerm = stat.Mode() & os.ModePerm
	b.filePerm = b.dirPerm & 0666 // Remove execute bit

	// In case a NewPass() call was interrupted in the middle, blow away
	// any existing new passcode directory.
	_ = os.RemoveAll(filepath.Join(b.dir, newPwDirName))

	return nil
}

func (b *Box) createPrimaryKey(passcode []byte) error {
	// Generate salt, save it, and then get primaryKey with Argon2
	salt, err := generateSalt()
	if err != nil {
		return fmt.Errorf("failed to generate random salt: %w", err)
	}
	err = b.writeFile(b.saltFile, salt)
	if err != nil {
		return fmt.Errorf("failed to write salt for key: %w", err)
	}
	b.primaryKey, err = deriveKeyFromPasscode(passcode, salt)
	if err != nil {
		return fmt.Errorf("failed to generate key: %w", err)
	}
	return nil
}

func (b *Box) getPrimaryKey(passcode []byte) error {
	// Read salt, then get primaryKey with Argon2
	salt, err := b.readFile(b.saltFile)
	if err != nil {
		return fmt.Errorf("failed to read primary key salt: %w", err)
	}
	b.primaryKey, err = deriveKeyFromPasscode(passcode, salt)
	if err != nil {
		return fmt.Errorf("failed to generate key: %w", err)
	}
	return nil
}

// loadCurrentKey loads the current encryption key
func (b *Box) loadCurrentKey() error {
	// Read current key index
	data, err := b.readFile(b.curKeyIdxFile)
	if err != nil {
		return fmt.Errorf("failed to read current key file: %w", err)
	}

	if len(data) != 1 {
		return fmt.Errorf("invalid current key file format")
	}

	b.currentKeyIndex = data[0]

	// Load the key
	key, err := b.loadKey(b.currentKeyIndex)
	if err != nil {
		return fmt.Errorf("failed to load key %d: %w", b.currentKeyIndex, err)
	}

	b.currentKey = key
	return nil
}

// saveCurrentKeyIndex saves the current key index
func (b *Box) saveCurrentKeyIndex() error {
	return b.writeFile(b.curKeyIdxFile, []byte{b.currentKeyIndex})
}

// newKey generates, encrypts, and saves a key
func (b *Box) newKey(index uint8) (*keyData, error) {
	keyPath := filepath.Join(b.keyDir, fmt.Sprintf("key%d", index))

	// Generate the key.
	keydata := make([]byte, 32)
	if _, err := rand.Read(keydata); err != nil {
		return nil, fmt.Errorf("failed to generate key: %w", err)
	}

	key := &keyData{
		alg: algAES256GCM,
		key: keydata,
	}

	encKey, err := b.encryptKey(key, b.primaryKey)
	if err != nil {
		return nil, err
	}
	err = b.writeFile(keyPath, encKey)
	if err != nil {
		return nil, err
	}
	return key, nil
}

func (b *Box) encryptKey(rawKey *keyData, encKey []byte) ([]byte, error) {
	switch b.alg {
	case algAES256GCM:
		return encryptKeyAES256GCM(rawKey, encKey)
	default:
		return nil, fmt.Errorf("invalid algorithm")
	}
}

func encryptKeyAES256GCM(rawKey *keyData, encKey []byte) ([]byte, error) {
	// Encrypt the key with primary key using AES-GCM
	block, err := aes.NewCipher(encKey)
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

	// Create key data structure
	key := &keyData{
		alg: rawKey.alg,
		key: gcm.Seal(nil, nonce, rawKey.key, nil),
	}

	// Serialize key data
	data := make([]byte, 1+len(key.key)+len(nonce))
	data[0] = byte(key.alg)
	copy(data[1:], nonce)
	copy(data[1+len(nonce):], key.key)

	return data, nil
}

// loadKey loads and decrypts a key based on the key index.
func (b *Box) loadKey(index uint8) (*keyData, error) {
	keyPath := filepath.Join(b.keyDir, fmt.Sprintf("key%d", index))

	return b.loadKeyFromPath(keyPath)
}

// loadKeyFromPath loads and decrypts a key given the path to the key file.
func (b *Box) loadKeyFromPath(path string) (*keyData, error) {
	data, err := b.readFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to read key file: %w", err)
	}

	if len(data) < 1 {
		return nil, fmt.Errorf("invalid key file format")
	}

	algorithm := algorithm(data[0])
	if algorithm >= invalidAlgorithm {
		return nil, fmt.Errorf("unsupported algorithm: %d", algorithm)
	}

	// TODO: Enable ability to use something other than AES256GCM for
	// encrypting keys.
	block, err := aes.NewCipher(b.primaryKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create GCM: %w", err)
	}

	nonceSize := gcm.NonceSize()
	if len(data) < 1+nonceSize {
		return nil, fmt.Errorf("invalid key file format")
	}

	nonce := data[1 : 1+nonceSize]
	encryptedKey := data[1+nonceSize:]

	key, err := gcm.Open(nil, nonce, encryptedKey, nil)
	if err != nil {
		return nil, fmt.Errorf("failed to decrypt key: %w", err)
	}

	retval := &keyData{
		alg: algorithm,
		key: key,
	}

	return retval, nil
}

// checkForOldKeys checks for inconsistent key usage and recovers if needed
func (b *Box) checkForOldKeys() error {
	// Get list of key files
	lk, err := b.rLock(b.lockFile)
	if err != nil {
		return fmt.Errorf("error locking %s: %w", b.keyDir, err)
	}
	keys, err := filepath.Glob(filepath.Join(b.keyDir, "key*"))
	lk.unlock()
	if err != nil {
		return fmt.Errorf("failed to read keys directory: %w", err)
	}
	if len(keys) > 1 {
		go b.updateFiles(0)
	}
	return nil
}

// Removes .newpw directory if it exists.
func newpassCleanup(dir string) {
	_ = os.RemoveAll(dir)
}

// zeroOldKeys writes zeroes over top of all old key files.
func zeroOldKeys(dir string) {
	defer os.RemoveAll(dir) //nolint: errcheck

	keys, err := filepath.Glob(filepath.Join(dir, "key*"))
	if err != nil {
		// Nothing we can do to zero the keys.
		return
	}
	for _, keyPath := range keys {
		st, err := os.Stat(keyPath)
		if err != nil {
			continue
		}
		f, err := os.OpenFile(keyPath, os.O_WRONLY, 0600)
		if err != nil {
			continue
		}
		if st.Size() > 256*1024 {
			// Key files should be MUCH less than 256k, so to make
			// sure zeroes doesn't get too huge, make this check.
			continue
		}
		zeroes := make([]byte, st.Size())
		_, _ = f.WriteAt(zeroes, 0)
	}
}

// deriveKeyFromPasscode derives a key from a passcode using Argon2id
// Argon2id is the recommended passcode hashing function by OWASP and provides
// strong resistance against both side-channel and timing attacks.
func deriveKeyFromPasscode(passcode []byte, salt []byte) ([]byte, error) {
	if len(salt) < saltLength {
		return nil, fmt.Errorf("salt must be at least %d bytes", saltLength)
	}

	// Use Argon2id for key derivation
	key := argon2.IDKey(passcode, salt,
		argon2Time, argon2Memory, argon2Threads, argon2KeyLen)

	return key, nil
}

// generateSalt generates a random salt for key derivation
func generateSalt() ([]byte, error) {
	salt := make([]byte, saltLength)
	_, err := rand.Read(salt)
	return salt, err
}
