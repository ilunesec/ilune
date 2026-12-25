package cli

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strings"
)

// FileSuffix is added to a variable name, as in ILUNE_TOKEN_FILE. That variable
// holds the path of a file with the secret. A file keeps the secret out of the
// environment, where child processes and crash reports can see it.
const FileSuffix = "_FILE"

// SecretFromEnvironment reads a secret from the variable name, or from the file
// that name+"_FILE" points to. It returns "" if neither is set, and an error if
// both are.
func SecretFromEnvironment(name string) (string, error) {
	value := strings.TrimSpace(os.Getenv(name))
	path := strings.TrimSpace(os.Getenv(name + FileSuffix))
	switch {
	case value != "" && path != "":
		return "", fmt.Errorf("set %s or %s%s, not both", name, name, FileSuffix)
	case path != "":
		return ReadSecretFile(path, name+FileSuffix)
	default:
		return value, nil
	}
}

// maxSecretFile limits the size of a secret file, so that a wrong path does not
// load a large file.
const maxSecretFile = 64 << 10

// ReadSecretFile reads a one-line secret from a file, without surrounding space
// or a byte order mark. source says where the path came from. Errors never show
// the path, because someone may have put the secret there by mistake.
func ReadSecretFile(path, source string) (string, error) {
	file, err := openSecretFile(path, source)
	if err != nil {
		return "", err
	}
	defer file.Close() //nolint:errcheck // Read-only; nothing to do about a failed close.
	data, err := io.ReadAll(io.LimitReader(file, maxSecretFile+1))
	if err != nil {
		return "", fmt.Errorf("%s: cannot read the file it names: %w", source, unwrapPath(err))
	}
	if len(data) > maxSecretFile {
		return "", fmt.Errorf("%s: the file it names is over %d KiB; it should hold only the "+
			"secret", source, maxSecretFile>>10)
	}
	secret := strings.TrimSpace(strings.TrimPrefix(string(data), "\ufeff"))
	switch {
	case secret == "":
		return "", fmt.Errorf("%s: the file it names is empty", source)
	case strings.ContainsAny(secret, "\r\n"):
		return "", fmt.Errorf("%s: the file it names holds more than one line; put only the "+
			"secret in it", source)
	default:
		return secret, nil
	}
}

// openSecretFile only opens regular files. Opening a named pipe with no writer
// would wait forever and ignore Ctrl+C. Symbolic links are followed, so mounted
// secrets work.
func openSecretFile(path, source string) (*os.File, error) {
	info, err := os.Stat(path) //nolint:gosec // G703: the secret file the user names.
	if err == nil && !info.Mode().IsRegular() {
		return nil, fmt.Errorf("%s: the path it names is not a regular file", source)
	}
	file, err := os.Open(path) //nolint:gosec // G304: the secret file the user names.
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return nil, fmt.Errorf("%s names no file; give the path to a file that holds the "+
			"secret, not the secret itself", source)
	case err != nil:
		return nil, fmt.Errorf("%s: cannot read the file it names: %w", source, unwrapPath(err))
	default:
		return file, nil
	}
}

// unwrapPath removes the path from a file error.
func unwrapPath(err error) error {
	var pathError *fs.PathError
	if errors.As(err, &pathError) {
		return pathError.Err
	}
	return err
}
