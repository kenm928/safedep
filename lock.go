package safedep

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// fileLock wraps an os.File used for advisory flock-based locking.
type fileLock struct {
	f *os.File
}

// lock acquires an exclusive lock on the given file path.  This call is
// blocking, so if the lock is already held, the function will wait
// until it has been released.  The containing directory is created if
// needed. The returned lock must be released by calling unlock().
func (b *Box) lock(path string) (*fileLock, error) {
	return b.writeLock(path, syscall.LOCK_EX)
}

// lockNB acquires an exclusive lock on the given file path.  This call
// is non-blocking, so if the lock is already held, an error will be
// returned.  The containing directory is created if needed. The
// returned lock must be released by calling unlock().
func (b *Box) lockNB(path string) (*fileLock, error) {
	return b.writeLock(path, syscall.LOCK_EX|syscall.LOCK_NB)
}

func (b *Box) writeLock(path string, bits int) (*fileLock, error) {
	var f *os.File
	stat, err := os.Stat(path)
	if err != nil {
		if err = os.MkdirAll(filepath.Dir(path), b.dirPerm); err != nil {
			return nil, err
		}
		f, err = os.OpenFile(path, os.O_CREATE|os.O_RDWR, b.filePerm)
		if err != nil {
			return nil, err
		}
	} else if stat.IsDir() {
		return nil, fmt.Errorf("lock 'file' %s is a directory", path)
	} else {
		f, err = os.OpenFile(path, os.O_RDWR, b.filePerm)
		if err != nil {
			return nil, err
		}
	}
	if err := syscall.Flock(int(f.Fd()), bits); err != nil {
		_ = f.Close()
		return nil, err
	}
	return &fileLock{f: f}, nil
}

// rLock acquires a shared lock on the given file path. The file must
// exist.  This call is blocking, so if the lock is already held, the
// function will wait until it has been released.  The returned lock
// must be released by calling unlock().
func (b *Box) rLock(path string) (*fileLock, error) {
	return b.readLock(path, syscall.LOCK_SH)
}

/*
// rLockNB acquires a shared lock on the given file path. The file
// must exist.  This call is non-blocking, so if the lock is already
// held, an error will be returned.  The returned lock must be released
// by calling unlock().
func (b *Box) rLockNB(path string) (*fileLock, error) {
	return b.readLock(path, syscall.LOCK_SH|syscall.LOCK_NB)
}
*/

func (b *Box) readLock(path string, bits int) (*fileLock, error) {
	f, err := os.OpenFile(path, os.O_RDONLY, b.filePerm)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), bits); err != nil {
		_ = f.Close()
		return nil, err
	}
	return &fileLock{f: f}, nil
}

// unlock releases the lock and closes the file descriptor.
func (l *fileLock) unlock() {
	if l == nil || l.f == nil {
		return
	}
	_ = syscall.Flock(int(l.f.Fd()), syscall.LOCK_UN)
	_ = l.f.Close()
	l.f = nil
}
