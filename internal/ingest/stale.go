package ingest

import (
	"errors"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
)

// spoolTally counts spool files and their bytes. unsized counts the files whose
// size is unknown, and bytes does not include them.
type spoolTally struct {
	files, bytes, unsized int64
}

func (t *spoolTally) add(size int64) {
	t.files++
	t.bytes += size
}

// spoolCleanUp is one run of RemoveStaleSpools.
type spoolCleanUp struct {
	logger        *slog.Logger
	dir           string
	removed, left spoolTally
	// listed is false if the directory could not be read to the end.
	listed bool
}

// RemoveStaleSpools removes spool files left behind in the temporary directory,
// which TMPDIR sets. Call it at start-up, before the server accepts uploads,
// because it would also remove the file of a running upload.
//
// It removes only regular files whose names match the spool pattern. It does not
// touch directories or symbolic links, and it never follows a link. It logs how
// many files it removed and left. A file it cannot remove is logged, and the
// caller is not stopped.
func RemoveStaleSpools(logger *slog.Logger) {
	pass := spoolCleanUp{logger: logger, dir: os.TempDir(), listed: true}
	entries, err := os.ReadDir(pass.dir)
	if err != nil {
		pass.listed = false
		logger.Warn("could not list the temporary directory, so stale upload spool files "+
			"in it may be left; check that the directory exists and can be read",
			"directory", pass.dir, "error", err)
	}
	for _, entry := range entries {
		if isSpoolName(entry.Name()) && entry.Type().IsRegular() {
			pass.remove(entry)
		}
	}
	pass.log()
}

// isSpoolName reports whether os.CreateTemp could have made the name from
// spoolPattern.
func isSpoolName(name string) bool {
	prefix, suffix, _ := strings.Cut(spoolPattern, "*")
	return strings.HasPrefix(name, prefix) && strings.HasSuffix(name, suffix)
}

// remove deletes one spool file. A file that is already gone is not counted. If
// the file has been replaced by a link since it was listed, only the link is
// removed.
func (p *spoolCleanUp) remove(entry fs.DirEntry) {
	path := filepath.Join(p.dir, entry.Name())
	info, err := entry.Info()
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		p.logger.Warn("could not read a stale upload spool file, so it was left; "+
			"remove it by hand", "path", path, "error", err)
		p.left.files++
		p.left.unsized++
		return
	}
	err = os.Remove(path)
	if errors.Is(err, fs.ErrNotExist) {
		return
	}
	if err != nil {
		p.logger.Warn("could not remove a stale upload spool file, so it was left; "+
			"remove it by hand", "path", path, "error", err)
		p.left.add(info.Size())
		return
	}
	p.removed.add(info.Size())
}

// log writes the result. It logs a warning if a file was left or the directory
// could not be read to the end.
func (p *spoolCleanUp) log() {
	attrs := []any{
		"directory", p.dir, "removed_files", p.removed.files, "removed_bytes", p.removed.bytes,
	}
	if p.left.files == 0 && p.listed {
		p.logger.Info("removed stale upload spool files", attrs...)
		return
	}
	attrs = append(attrs, "left_files", p.left.files, "left_bytes", p.left.bytes,
		"listed_all", p.listed)
	if p.left.unsized > 0 {
		attrs = append(attrs, "left_files_of_unknown_size", p.left.unsized)
	}
	p.logger.Warn("stale upload spool files may be left in the temporary directory; "+
		"the warnings above name the cause", attrs...)
}
