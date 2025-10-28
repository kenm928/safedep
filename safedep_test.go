package safedep

import (
	"os"
	"path/filepath"
)

const (
	testBoxDir = "test_boxes"
)

var (
	testPasscode = []byte("a-very-secret-passcode-that-is-long-enough")
)

// Helper function to create a new box for testing
func newTestBox(dir string) (*Box, error) {
	fullPath, err := filepath.Abs(dir)
	if err != nil {
		return nil, err
	}
	box := &Box{
		dir:           fullPath,
		keyDir:        filepath.Join(fullPath, keyDirName),
		saltFile:      filepath.Join(fullPath, keyDirName, primarySaltFile),
		curKeyIdxFile: filepath.Join(fullPath, keyDirName, curKeyIdxFile),
		lockFile:      filepath.Join(fullPath, keyDirName, lockFileName),
	}
	box.dirPerm = 0700
	box.filePerm = 0600

	if err := os.MkdirAll(box.keyDir, box.dirPerm); err != nil {
		return nil, err
	}

	salt := make([]byte, saltLength)
	if err := box.writeFile(box.saltFile, salt); err != nil {
		return nil, err
	}
	box.primaryKey = make([]byte, 32)
	_, err = box.newKey(0)
	if err != nil {
		return nil, err
	}
	box.currentKey = &keyData{
		alg: algAES256GCM,
		key: []byte("a_32_character_byte_splice_key12"),
	}
	box.currentKeyIndex = 0
	if err := box.saveCurrentKeyIndex(); err != nil {
		return nil, err
	}
	return box, nil
}
