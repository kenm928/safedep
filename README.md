
# safedep

Golang package to securely save passwords, keys, and other sensitive
data.

This package provides a simple and secure way to save sensitive
information like passwords and API keys.  It encrypts and stores data
persistently, ensuring availability across program restarts and
protecting against corruption from multiple process access.  Data is
protected by a passcode that must be managed by the calling program.

## Features
- Secure encryption and decryption of sensitive data
- Persistent storage of secrets on disk
- Thread-safe and process-safe access to secrets
- Support for key and passcode rotation

## Installation

To install the `safedep` package, use `go get`:

```bash
go get github.com/kenm928/safedep
```

This package requires Go 1.24 or later.

## Overview

A set of data protected by a single passcode is called a 'box'.  Each
safedep box lives in its own directory.  The data is protected by a
symmetric encryption algorithm.  Currently only AES256GCM is supported,
but the library is designed to support any symmetric key algorithm in
the future.

The passcode must be secured by the calling program.  It should *not* be
saved with the safedep box, as that would defeat the purpose of
encrypting the data.  The passcode is hashed with Argon2id then used to
encrypt a randomly-generated key (the "KEK", or key-encrypted key) that
is then used to encrypt the data in the box.

The KEK exists to allow for reliable key rotation.  When a passcode is
changed, it could take a long time for all the data to be re-encrypted
with the new passcode.  So with a KEK, when a passcode is changed, only
the KEK needs to be re-encrypted, then a new KEK can be generated and
all the data in the box can be re-encrypted asynchronously, keeping both
the old and new KEK until all the data has been updated.

## Usage

### Creating a new Box

To create a new `safedep.Box`, use
```go
safedep.CreateBox(dirpath string, passcode []byte)
```
`dirpath` must either be an empty directory or not exist at all, else an
error will be returned.

To open an existing `box`, use
```go
safedep.OpenBox(dirpath string, passcode []byte)
```

### Updating Passcode

The `box.NewPass()` method allows the user to change the passcode for a
box.  This function is guaranteed to succeed or fail without leaving the
box in an unaccessible state, even if the program panics or system halts
in the middle of the `NewPass()` call.  Once the KEK has been
re-encrypted, a new goroutine will be created to generated a new KEK and
re-encrypt all the data with the new KEK.

### Logging

Because the re-encryption process runs in its own goroutine, it cannot
return an error to the calling program.  For now it uses the standard
`log` package to write timestamped log messages to stderr.  TODO: Make
it possible for a calling program to define what log package to use, so
that if a program needs log messages to be written elsewhere, or in a
different format, it can.

### Zeroization

Never put sensitive data in a string, always use a byte slice.  Byte
slices can be zeroed when the data is no longer needed, but strings
cannot be zeroed in Go.

Use the `safedep.Wipe()` function to zero out sensitive data when that
data is no longer needed.  This is required for FIPS-140 and Common
Criteria compliance.

### Example

```go
package main

import (
	"fmt"
	"os"

	"github.com/kenm928/safedep"
)

func main() {
	// Example: Use a simple passcode for demonstration. In a real
	// application, obtain the passcode from a secure source.
	passcode := []byte("secret-password")

	// Create a temporary directory for the secret box
	dir, err := os.MkdirTemp("", "secret_box")
	if err != nil {
		fmt.Printf("Error creating temp directory: %v\n", err)
		return
	}
	defer os.RemoveAll(dir) // Clean up the directory when done

	box, err := safedep.CreateBox(dir, passcode)
	if err != nil {
		fmt.Printf("Error creating box: %v\n", err)
		return
	}
	safedep.Wipe(passcode)

	// Save sensitive data
	secretPath := "my/api/key"
	sensitiveData := []byte("my_super_secret_api_key_123")
	err = box.Save(secretPath, sensitiveData)
	if err != nil {
		fmt.Printf("Error saving secret: %v\n", err)
		return
	}
	fmt.Printf("Secret saved to %s\n", secretPath)

	// Load sensitive data
	loadedData, err := box.Load(secretPath)
	if err != nil {
		fmt.Printf("Error loading secret: %v\n", err)
		return
	}
	fmt.Printf("Loaded secret: %s\n", string(loadedData))
}
```

## Implementation Details

Every `safedep.Box` directory contains a `.safedep` subdirectory. This
directory manages the KEK(s) for the box.

### Key Management

In the `.safedep` directory, you will find:
- `currentkey`: A single byte file indicating which key number (0-255)
  is currently used for newly encrypted data.
- `key<N>`: One or more binary files, where `<N>` is a number between 0
  and 255. Each `key<N>` file contains the encryption key for that
  index. The first byte of a `key<N>` file indicates the encryption
  algorithm used (currently, only algorithm 0, AES256GCM, is defined),
  followed by the key itself, encrypted with the key passed in to
  `safedep.CreateBox()` or `safedep.NewPass()`.
- `primarysalt`: A binary file containing the salt used for hashing the
  box's passcode with Argon2id.
- `.keylock`: An empty file used with flock(2) to prevent multiple
  threads or processes from accessing the keys directory simultaneously.

### Data Storage

All other files in the `safedep.Box` directory are encrypted user
data. When `box.Save(path, data)` is called:
- The `path` is cleaned and validated to ensure it remains within the
  box's hierarchy.
- The `data` is encrypted.
- The first byte of the saved data file indicates the key number used
  for encryption, followed by the encrypted data.

### Box Initialization and Key Generation

When `safedep.CreateBox()` is called:
- It initializes `currentkey` to 0.
- Generates, encrypts, and saves `key0`.

### Passcode Update Process

The `box.NewPass()` function performs the following:
1. Copies the `.safedepkeys` directory to a new `.safedepkeys.newpw`
   directory.
2. Re-encrypts the current KEK with the new passcode and saves that
   in the `.newpw` directory.
3. Renames the `.safedepkeys` directory to `.safedepkeys.oldpw`.
4. Renames the `.safedepkeys.newpw directory to `.safedepkeys`.
5. Deletes the `.oldpw` directory.
6. Spawns a goroutine to generate a new KEK and re-encrypt all data.
7. Returns success to caller.

Note that if something kills the process between steps 3 and 4, leaving
the box without a `.safedepkeys` directory, the next time anything calls
OpenBox() on that box, it will rename the `.oldpw` directory to
`.safedepkeys`.

The goroutine started by the Passcode change does the following:
1. Generates a new key, incrementing the `currentkey` index (rolling
   over to 0 if `currentkey` is 255).
2. Saves the new key in a `key<N>` file.
3. Updates `currentkey` in the config file to point to the new key.
4. Re-encrypts all existing data in the box with the new key.
5. Deletes all old keys once all data is confirmed to be re-encrypted.

### Concurrency and Crash Recovery

The library aims to be thread-safe and process-safe using file
`rwlocks`.

When `OpenBox()` is called:
- It verifies the existence of the `currentkey` file and associated key
  file.
- If multiple key files are present (indicating a potential incomplete
  rotation from a previous crash), a goroutine is launched to walk
  through the box hierarchy. This goroutine re-encrypts any data not
  using `currentkey` with the `currentkey`.

- To handle concurrent rotations or crashes during re-encryption,
  mechanisms are in place (e.g., monitoring the config file for changes
  via `inotify`) to stop ongoing re-encryption goroutines if a new
  rotation is initiated. This ensures data consistency and prevents
  corruption. The responsibility for updating secrets shifts to the
  latest rotation process.  These mechanisms are not fool-proof, though,
  so the file update code is designed to handle simultaneous updates
  from multiple processes.
