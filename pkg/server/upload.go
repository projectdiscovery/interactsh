package server

import (
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sync"
	"sync/atomic"
	"time"

	"github.com/asaskevich/govalidator"
	"github.com/pkg/errors"
	"github.com/projectdiscovery/gologger"
	"github.com/rs/xid"
)

const (
	uploadSessionDirPerm = 0o700
	uploadFilePerm       = 0o600

	// uploadsDirName is the single directory, directly under the upload root,
	// that holds every session's uploaded files.
	//
	// Sessions live one level down rather than at the root so that the root can
	// be a shared -ftp-dir full of the operator's own files: the janitor and the
	// startup purge only ever read, and delete, inside this directory, so no
	// amount of coincidence between an operator's directory name and a
	// correlation id can put their content at risk. The leading dot keeps it out
	// of the way of an operator listing their own FTP root; it is not a security
	// measure, since ftpSession.ReadDir is what actually hides it (see
	// ftp_server.go).
	uploadsDirName = ".interactsh-user-uploads"

	// deleteQueueSize bounds the backlog of session directories awaiting
	// removal. Sends are non-blocking, so a full queue drops the request and
	// leaves the directory for the janitor.
	deleteQueueSize = 1024

	// maxSweepInterval caps how long the janitor sleeps regardless of TTL.
	maxSweepInterval = 10 * time.Minute
	minSweepInterval = 1 * time.Minute

	// removalAttempts and removalRetryDelay bound how hard a directory removal
	// is retried before its failure is logged. A file still held open by a
	// scanner or an indexer is the usual reason, and it clears in milliseconds.
	removalAttempts   = 3
	removalRetryDelay = 20 * time.Millisecond
)

// uploadNameRe is a strict allowlist for uploaded file names. It is applied
// identically on upload and on serve.
//
// This is deliberately an allowlist rather than a sanitiser: the user needs the
// exact byte-for-byte name to reference the file from a DTD or XSLT payload, so
// silently mangling a name is worse than rejecting it. It also means the name
// never needs escaping when it is placed in a Content-Disposition header.
//
// Rejects: path separators, "..", NUL and control characters, leading dots,
// absolute paths, and over-long names.
var uploadNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// isSafeUploadName reports whether name is acceptable as an uploaded file name.
func isSafeUploadName(name string) bool {
	if !uploadNameRe.MatchString(name) {
		return false
	}
	// Belt and braces: the regexp already excludes "/" and "\", so no traversal
	// sequence can survive, but a bare ".." must never slip through either.
	return name != "." && name != ".."
}

// UploadErrorKind classifies upload failures so the HTTP layer can map them to
// status codes without matching on error strings.
type UploadErrorKind int

const (
	UploadErrOther UploadErrorKind = iota
	UploadErrBadName
	UploadErrTooLarge
	UploadErrTooManyFiles
	UploadErrOutOfSpace
)

// UploadError is a failure attributable to the uploaded content or to server
// capacity, as opposed to an internal error.
type UploadError struct {
	Kind UploadErrorKind
	Err  error
}

func (e *UploadError) Error() string { return e.Err.Error() }
func (e *UploadError) Unwrap() error { return e.Err }

func uploadErr(kind UploadErrorKind, format string, args ...interface{}) *UploadError {
	return &UploadError{Kind: kind, Err: errors.Errorf(format, args...)}
}

// UploadStore owns the on-disk lifecycle of client-uploaded files.
//
// Layout is <root>/<uploadsDirName>/<correlationID>/<filename>. The session
// directory is named by correlation ID because FTP has no Host header, so the
// identifier has to be carried in the path for the FTP view to work. The
// uploadsDirName level exists so that the root may be shared with -ftp-dir
// without this store ever touching an operator's files.
type UploadStore struct {
	root string
	// sessionsRoot is <root>/<uploadsDirName>: everything this store creates,
	// enumerates and deletes lives under it, and nothing above it is ours.
	sessionsRoot string
	// rootFS is an openat-rooted handle used for the serving path. Names there
	// come from a URL, and os.Root refuses any resolution that escapes the root
	// or traverses a symlink out of it, on every platform we build for.
	rootFS      *os.Root
	maxFileSize int64
	maxFiles    int
	maxTotal    int64
	ttl         time.Duration

	// correlationIDLength is used to recognise session directories inside
	// sessionsRoot, and to reject implausible identifiers before they reach a
	// filepath.Join.
	correlationIDLength int

	totalBytes atomic.Int64

	deleteCh chan deleteRequest
	closeCh  chan struct{}
	closeWG  sync.WaitGroup
	closeAt  sync.Once
	// closeMu guards closed, which admits work onto closeWG: without it a
	// removal accepted just as Close starts could be added to the WaitGroup
	// after Wait has already returned, and would run against a closed rootFS.
	closeMu sync.Mutex
	closed  bool

	// removeAll is the directory deletion itself, kept as a field so a test can
	// force the failure path without leaning on filesystem permissions.
	removeAll func(dir string) error

	// overflow carries removals that found the delete queue full, and
	// overflowWake has one slot to say there is work. One worker drains them:
	// removals are serialized by removeMu anyway, so a goroutine per evicted id
	// would grow with the cache rather than with the work.
	overflowMu   sync.Mutex
	overflow     []deleteRequest
	overflowWake chan struct{}

	// removeMu serializes directory removals. Two of them for the same id -
	// the deregister handler's and the deleter's, or an overflow goroutine's -
	// would each read the directory's size before either deletion finished and
	// then subtract it twice, leaving totalBytes below what is on disk.
	removeMu sync.Mutex

	// removing holds the completion signal of every queued directory removal,
	// so a caller that has to know when the directory is really gone - the
	// storage layer, before it lets a replacement use the id again - can wait
	// for it instead of guessing.
	removingMu sync.Mutex
	removing   map[string]chan struct{}
}

// deleteRequest is one queued session-directory removal. done is closed once the
// directory is gone.
type deleteRequest struct {
	correlationID string
	done          chan struct{}
}

// NewUploadStore prepares the upload root and returns a store. It does not
// start the background goroutines; call Start for that.
func NewUploadStore(options *Options) (*UploadStore, error) {
	root := options.UploadDirectory
	switch {
	case root != "":
	case options.FTPDirectory != "":
		// Share the FTP root so that -ftp serves uploads with no extra config.
		root = options.FTPDirectory
	default:
		var err error
		if root, err = os.MkdirTemp("", "interactsh-uploads-"); err != nil {
			return nil, errors.Wrap(err, "could not create temporary upload directory")
		}
	}

	abs, err := filepath.Abs(root)
	if err != nil {
		return nil, errors.Wrap(err, "could not resolve upload directory")
	}

	// Creating the sessions directory creates the root along with it, so every
	// branch above ends up with both present before os.OpenRoot needs them --
	// including a -ftp-dir that does not exist yet, which the FTP server itself
	// never required.
	sessionsRoot := filepath.Join(abs, uploadsDirName)
	if err := os.MkdirAll(sessionsRoot, uploadSessionDirPerm); err != nil {
		return nil, errors.Wrap(err, "could not create upload directory")
	}

	// MkdirAll succeeds on a directory that already exists but cannot be written
	// to -- a read-only mount, or one owned by another user -- and the failure
	// would otherwise surface only when a client's first upload 500s, long after
	// startup. Probe it now so the server refuses to start with a clear reason.
	if err := checkUploadDirWritable(sessionsRoot); err != nil {
		return nil, err
	}

	rootFS, err := os.OpenRoot(abs)
	if err != nil {
		return nil, errors.Wrap(err, "could not open upload directory")
	}

	s := &UploadStore{
		root:                abs,
		sessionsRoot:        sessionsRoot,
		rootFS:              rootFS,
		maxFileSize:         options.UploadMaxFileSize,
		maxFiles:            options.UploadMaxFiles,
		maxTotal:            options.UploadMaxTotalSize,
		ttl:                 options.UploadTTL,
		correlationIDLength: options.CorrelationIdLength,
		deleteCh:            make(chan deleteRequest, deleteQueueSize),
		removing:            make(map[string]chan struct{}),
		overflowWake:        make(chan struct{}, 1),
		removeAll:           rootFS.RemoveAll,
		closeCh:             make(chan struct{}),
	}

	// Upload metadata lives only in the cache, so no session survives a
	// restart; anything already here is by definition an orphan.
	s.purge()
	return s, nil
}

// checkUploadDirWritable verifies that files can actually be created in dir, by
// doing it. Permission bits are not consulted directly: they answer the question
// for the wrong subject on a setuid binary, and they do not answer it at all for
// a read-only mount, an exhausted filesystem or a restrictive ACL.
func checkUploadDirWritable(dir string) error {
	f, err := os.CreateTemp(dir, ".writable-*")
	if err != nil {
		return errors.Wrapf(err, "upload directory %s is not writable", dir)
	}
	name := f.Name()
	defer func() { _ = os.Remove(name) }()

	// Written to as well as created, so that a filesystem which allows the
	// create but refuses the write is caught here rather than mid-upload.
	if _, err := f.Write([]byte("interactsh")); err != nil {
		_ = f.Close()
		return errors.Wrapf(err, "upload directory %s is not writable", dir)
	}
	if err := f.Close(); err != nil {
		return errors.Wrapf(err, "upload directory %s is not writable", dir)
	}
	return nil
}

// Root returns the directory uploaded files are stored under.
func (s *UploadStore) Root() string { return s.root }

// MaxFileSize returns the per-file byte limit.
func (s *UploadStore) MaxFileSize() int64 { return s.maxFileSize }

// MaxFiles returns the per-session file count limit.
func (s *UploadStore) MaxFiles() int { return s.maxFiles }

// Start launches the deleter and janitor goroutines.
func (s *UploadStore) Start() {
	s.closeWG.Add(3)
	go s.runDeleter()
	go s.runOverflowWorker()
	go s.runJanitor()
}

// Close stops the background goroutines and releases the rooted handle.
func (s *UploadStore) Close() error {
	s.closeAt.Do(func() {
		s.closeMu.Lock()
		s.closed = true
		s.closeMu.Unlock()
		close(s.closeCh)
	})
	s.closeWG.Wait()
	return s.rootFS.Close()
}

// looksLikeSessionDir reports whether a directory entry name could be one of
// our session directories.
//
// Operator files are kept safe structurally, by everything of ours living under
// uploadsDirName; this check is the second line of defence, so that anything
// unexpected inside that directory is left alone rather than deleted.
func (s *UploadStore) looksLikeSessionDir(name string) bool {
	return len(name) == s.correlationIDLength && govalidator.IsAlphanumeric(name)
}

// sessionDir returns the directory for a correlation ID, or "" if the ID is not
// a plausible correlation ID. Validating before any filepath.Join is what keeps
// a hostile identifier from escaping the root.
func (s *UploadStore) sessionDir(correlationID string) string {
	relative := s.sessionPath(correlationID)
	if relative == "" {
		return ""
	}
	return filepath.Join(s.root, relative)
}

// sessionPath returns a validated path relative to rootFS.
func (s *UploadStore) sessionPath(correlationID string) string {
	if !s.looksLikeSessionDir(correlationID) {
		return ""
	}
	return filepath.Join(uploadsDirName, correlationID)
}

// stagedUpload is a file written into its session directory under a temporary
// name, with its quota already reserved, waiting to be renamed into place.
//
// Staging exists so that a multi-file upload is all-or-nothing. Writing straight
// to the final name would commit each file as it went, and a failure part-way
// through a batch -- the per-session file cap, the global quota, a full disk --
// left the earlier files on disk holding quota while the caller discarded the
// metadata that made them reachable.
type stagedUpload struct {
	correlationID string
	// name is the final name; tmp is where the bytes are until Commit.
	name string
	tmp  string
	size int64
	// delta is the quota reserved for this file: the net change, since
	// overwriting a name replaces the bytes it already occupied.
	delta  int64
	sha256 string
	// overwrites records that the final name already held a file, which is what
	// makes discarding a committed file unsafe: the previous content is gone.
	overwrites bool
	committed  bool
}

// Stage validates one file, reserves its quota and writes it under a temporary
// name in its session directory. Nothing is reachable until Commit.
//
// It is called from inside Storage.UpdateUploads, i.e. under the correlation
// ID's lock, so the caller's quota check and this write are atomic with respect
// to other uploads for the same session.
func (s *UploadStore) Stage(correlationID, name string, data []byte, existingSize int64) (*stagedUpload, error) {
	if !isSafeUploadName(name) {
		return nil, uploadErr(UploadErrBadName, "invalid file name %q", name)
	}
	size := int64(len(data))
	if size == 0 {
		return nil, uploadErr(UploadErrBadName, "file %q is empty", name)
	}
	if size > s.maxFileSize {
		return nil, uploadErr(UploadErrTooLarge, "file %q is %d bytes, limit is %d", name, size, s.maxFileSize)
	}

	dir := s.sessionPath(correlationID)
	if dir == "" {
		return nil, uploadErr(UploadErrOther, "invalid correlation-id")
	}

	// Reserve space before writing. existingSize is what this name already
	// occupies, since overwriting replaces rather than adds.
	delta := size - existingSize
	if delta > 0 {
		if s.totalBytes.Add(delta) > s.maxTotal {
			s.totalBytes.Add(-delta)
			return nil, uploadErr(UploadErrOutOfSpace, "server upload capacity exhausted")
		}
	} else {
		s.totalBytes.Add(delta)
	}

	release := func() { s.totalBytes.Add(-delta) }

	if err := s.rootFS.MkdirAll(dir, uploadSessionDirPerm); err != nil {
		release()
		return nil, errors.Wrap(err, "could not create session directory")
	}

	tmp := filepath.Join(dir, ".upload-"+xid.New().String())
	if err := s.rootFS.WriteFile(tmp, data, uploadFilePerm); err != nil {
		release()
		return nil, errors.Wrap(err, "could not write uploaded file")
	}

	sum := sha256.Sum256(data)
	return &stagedUpload{
		correlationID: correlationID,
		name:          name,
		tmp:           tmp,
		size:          size,
		delta:         delta,
		sha256:        hex.EncodeToString(sum[:]),
		overwrites:    existingSize > 0,
	}, nil
}

// Commit renames a staged file into place, making it reachable. Writing to a
// temporary name and renaming is also what stops a reader -- the HTTP handler or
// the FTP file driver -- from ever observing a partially written file.
func (s *UploadStore) Commit(st *stagedUpload) error {
	dir := s.sessionPath(st.correlationID)
	if dir == "" {
		return uploadErr(UploadErrOther, "invalid correlation-id")
	}
	if !isSafeUploadName(st.name) {
		return uploadErr(UploadErrBadName, "invalid file name")
	}
	if err := s.rootFS.Rename(st.tmp, filepath.Join(dir, st.name)); err != nil {
		return errors.Wrap(err, "could not commit uploaded file")
	}
	st.committed = true
	return nil
}

// Abort discards a staged file and releases its reservation.
//
// A file that was never committed is only a temp file, so it goes without
// question. A committed one is a narrower case -- a later rename in the same
// batch failed -- and is only removed when it did not overwrite anything: the
// previous content of an overwritten name is already gone, so deleting it would
// turn a leaked file into lost data. Everything Abort touches resolves to
// <sessionsRoot>/<correlationID>/<validated name>, so it can never reach another
// session's files.
func (s *UploadStore) Abort(st *stagedUpload) {
	if !st.committed {
		if err := s.rootFS.Remove(st.tmp); err != nil && !os.IsNotExist(err) {
			gologger.Debug().Msgf("Could not remove staged upload %s: %s\n", st.tmp, err)
		}
		s.totalBytes.Add(-st.delta)
		return
	}
	if st.overwrites {
		gologger.Warning().Msgf("Uploaded file %s/%s replaced an existing file and cannot be rolled back\n",
			st.correlationID, st.name)
		return
	}
	dir := s.sessionPath(st.correlationID)
	if dir == "" {
		return
	}
	if !isSafeUploadName(st.name) {
		return
	}
	if err := s.rootFS.Remove(filepath.Join(dir, st.name)); err != nil && !os.IsNotExist(err) {
		gologger.Debug().Msgf("Could not roll back uploaded file %s/%s: %s\n", st.correlationID, st.name, err)
		return
	}
	s.totalBytes.Add(-st.delta)
}

// Save stages and immediately commits one file, for callers handling a single
// file with nothing to unwind.
func (s *UploadStore) Save(correlationID, name string, data []byte, existingSize int64) (int64, string, error) {
	st, err := s.Stage(correlationID, name, data, existingSize)
	if err != nil {
		return 0, "", err
	}
	if err := s.Commit(st); err != nil {
		s.Abort(st)
		return 0, "", err
	}
	return st.size, st.sha256, nil
}

// Open returns a readable handle to an uploaded file. The name is re-validated
// here rather than trusted from the caller.
func (s *UploadStore) Open(correlationID, name string) (*os.File, os.FileInfo, error) {
	if !isSafeUploadName(name) {
		return nil, nil, errors.New("invalid file name")
	}
	if !s.looksLikeSessionDir(correlationID) {
		return nil, nil, errors.New("invalid correlation-id")
	}

	// Resolved through the rooted handle, so neither component can escape the
	// upload directory even if the root is operator-supplied and contains a
	// planted symlink.
	f, err := s.rootFS.Open(filepath.Join(uploadsDirName, correlationID, name))
	if err != nil {
		return nil, nil, err
	}
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, nil, err
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, nil, errors.New("not a regular file")
	}
	return f, fi, nil
}

// RemoveSession queues a session's directory for deletion. It is safe to call
// from the storage cache's event goroutine: the send is non-blocking, so
// filesystem latency can never back-pressure cache maintenance.
func (s *UploadStore) RemoveSession(correlationID string) {
	s.queueRemoval(correlationID)
}

// SessionRemovalDone returns a channel that is closed once the directory queued
// by the last RemoveSession for this id has been removed - retried, and logged
// with its consequence if it cannot be. It returns an already-closed channel
// when no removal is outstanding, so a caller can always wait on it, and the
// signal always closes: a removal that cannot succeed must not strand the id.
//
// This is what lets the storage layer hold a replacement that re-registered an
// evicted id until the predecessor's files are really removed: the directory is
// keyed by the id, so a replacement that wrote first would lose the writes to
// the deletion.
func (s *UploadStore) SessionRemovalDone(correlationID string) <-chan struct{} {
	s.removingMu.Lock()
	defer s.removingMu.Unlock()
	if done, ok := s.removing[correlationID]; ok {
		return done
	}
	return closedSignal()
}

// queueRemoval queues one directory removal and returns the signal for its
// completion. A removal already queued for the same id is reused: the directory
// goes away once, and both callers wait for that.
func (s *UploadStore) queueRemoval(correlationID string) chan struct{} {
	if s.sessionPath(correlationID) == "" {
		return closedSignal()
	}
	s.removingMu.Lock()
	if done, ok := s.removing[correlationID]; ok {
		s.removingMu.Unlock()
		return done
	}
	done := make(chan struct{})
	s.removing[correlationID] = done
	s.removingMu.Unlock()

	// The send happens under closeMu, the lock Close takes before it closes
	// closeCh: either the request lands in the queue before the drain starts,
	// or shutdown is already under way and the request is declined here. A
	// request accepted after the deleter had drained would sit in the channel
	// forever with nothing to close its signal.
	s.closeMu.Lock()
	if s.closed {
		s.closeMu.Unlock()
		// Shutdown has begun and the store is going away; nothing is left to
		// remove this for, and the signal must still close.
		s.finishRemoval(correlationID)
		return done
	}
	select {
	case s.deleteCh <- deleteRequest{correlationID: correlationID, done: done}:
		s.closeMu.Unlock()
	default:
		// The queue is full. The janitor would collect the directory later, but
		// a caller waiting on completion needs it gone now, so it goes to the
		// overflow worker instead of blocking the caller. Admitted while closeMu
		// is held, so Close cannot pass Wait before the worker has drained it.
		gologger.Debug().Msgf("Upload delete queue full, queueing %s for direct removal\n", correlationID)
		// Queued while closeMu is still held: otherwise Close could run in
		// between, the worker could see an empty queue and exit, and this
		// request would sit in overflow with nothing to answer it.
		s.queueOverflow(deleteRequest{correlationID: correlationID, done: done})
		s.closeMu.Unlock()
	}
	return done
}

// queueOverflow hands a removal to the overflow worker. The worker is already
// on closeWG, so nothing is added per request.
func (s *UploadStore) queueOverflow(req deleteRequest) {
	s.overflowMu.Lock()
	s.overflow = append(s.overflow, req)
	s.overflowMu.Unlock()
	select {
	case s.overflowWake <- struct{}{}:
	default:
	}
}

// runOverflowWorker removes what the bounded delete queue could not take. It
// drains on shutdown too, so a removal admitted before Close still finishes.
func (s *UploadStore) runOverflowWorker() {
	defer s.closeWG.Done()
	for {
		select {
		case <-s.overflowWake:
			s.drainOverflow()
		case <-s.closeCh:
			s.drainOverflow()
			return
		}
	}
}

func (s *UploadStore) drainOverflow() {
	for {
		s.overflowMu.Lock()
		if len(s.overflow) == 0 {
			s.overflowMu.Unlock()
			return
		}
		req := s.overflow[0]
		// drop the consumed entry before reslicing: the backing array would
		// otherwise hold its correlation id and completion channel for as long
		// as the slice has room, which is a whole burst of ids kept alive while
		// the worker is idle
		s.overflow[0] = deleteRequest{}
		s.overflow = s.overflow[1:]
		if len(s.overflow) == 0 {
			s.overflow = nil
		}
		s.overflowMu.Unlock()
		s.removeSessionNow(req.correlationID)
		s.finishRemoval(req.correlationID)
	}
}

// finishRemoval closes the completion signal for an id whose directory is gone.
func (s *UploadStore) finishRemoval(correlationID string) {
	s.removingMu.Lock()
	done, ok := s.removing[correlationID]
	delete(s.removing, correlationID)
	s.removingMu.Unlock()
	if ok {
		close(done)
	}
}

func closedSignal() chan struct{} {
	done := make(chan struct{})
	close(done)
	return done
}

// removeSessionNow deletes a session directory synchronously.
func (s *UploadStore) removeSessionNow(correlationID string) {
	s.removeMu.Lock()
	defer s.removeMu.Unlock()
	dir := s.sessionPath(correlationID)
	if dir == "" {
		return
	}
	freed := s.dirSize(dir)
	var err error
	// A removal that fails leaves the predecessor's files exactly where a
	// replacement for this id would write, so retry before giving up: a file
	// still held open is the usual reason and it clears.
	for attempt := 0; attempt < removalAttempts; attempt++ {
		if err = s.removeAll(dir); err == nil {
			break
		}
		if attempt+1 < removalAttempts {
			time.Sleep(removalRetryDelay)
		}
	}
	if err != nil {
		// Report the consequence, not just the error: the directory is still
		// there, so a session that reuses this id can see what it holds. The
		// completion signal still closes - a permanent failure must not strand
		// the id for good - but it is now visible.
		gologger.Warning().Msgf("Could not remove upload directory for %s after %d attempts: %s; a session reusing this id may see its files\n",
			correlationID, removalAttempts, err)
		return
	}
	if freed > 0 {
		s.totalBytes.Add(-freed)
	}
}

func (s *UploadStore) runDeleter() {
	defer s.closeWG.Done()
	for {
		select {
		case req := <-s.deleteCh:
			s.removeSessionNow(req.correlationID)
			s.finishRemoval(req.correlationID)
		case <-s.closeCh:
			// Drain whatever is already queued, then stop.
			for {
				select {
				case req := <-s.deleteCh:
					s.removeSessionNow(req.correlationID)
					s.finishRemoval(req.correlationID)
				default:
					return
				}
			}
		}
	}
}

// runJanitor is the authoritative garbage collector for uploaded files.
//
// It cannot be left to cache eviction: goburrow/cache has no background
// janitor, so expiry is only processed on cache activity. An idle server would
// never evict, and would therefore leak every uploaded file indefinitely.
func (s *UploadStore) runJanitor() {
	defer s.closeWG.Done()

	interval := s.ttl / 10
	if interval > maxSweepInterval {
		interval = maxSweepInterval
	}
	if interval < minSweepInterval {
		interval = minSweepInterval
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ticker.C:
			s.sweep()
		case <-s.closeCh:
			return
		}
	}
}

// sweep removes session directories older than the TTL and recomputes the
// global byte total.
//
// Liveness is judged by directory mtime, never by asking the cache. A cache
// lookup would refresh the entry's access time, so under the default sliding
// eviction strategy probing every swept session would make exactly those
// sessions immortal.
func (s *UploadStore) sweep() {
	entries, err := fs.ReadDir(s.rootFS.FS(), uploadsDirName)
	if err != nil {
		gologger.Warning().Msgf("Could not read upload directory: %s\n", err)
		return
	}

	var total int64
	for _, entry := range entries {
		if !entry.IsDir() || !s.looksLikeSessionDir(entry.Name()) {
			continue
		}
		dir := filepath.Join(uploadsDirName, entry.Name())
		info, err := entry.Info()
		if err != nil {
			continue
		}
		// Directory mtime advances when a file is added or removed, so this is
		// effectively "time since the last upload". Reads do not touch it.
		if time.Since(info.ModTime()) > s.ttl {
			if err := s.rootFS.RemoveAll(dir); err != nil {
				gologger.Warning().Msgf("Could not sweep upload directory %s: %s\n", dir, err)
				total += s.dirSize(dir)
			}
			continue
		}
		total += s.dirSize(dir)
	}
	s.totalBytes.Store(total)
}

// purge removes every session directory in the root, leaving anything that does
// not look like one untouched.
func (s *UploadStore) purge() {
	entries, err := fs.ReadDir(s.rootFS.FS(), uploadsDirName)
	if err != nil {
		return
	}
	for _, entry := range entries {
		if entry.IsDir() && s.looksLikeSessionDir(entry.Name()) {
			_ = s.rootFS.RemoveAll(filepath.Join(uploadsDirName, entry.Name()))
		}
	}
	s.totalBytes.Store(0)
}

// dirSize sums the regular files directly inside dir.
func (s *UploadStore) dirSize(dir string) int64 {
	// The rooted filesystem takes slash-separated names on every platform, and
	// filepath.Join produces backslashes on Windows: without this the read fails
	// there and every removal and sweep releases nothing, leaving the quota
	// counting bytes that are no longer on disk.
	entries, err := fs.ReadDir(s.rootFS.FS(), filepath.ToSlash(dir))
	if err != nil {
		return 0
	}
	var total int64
	for _, entry := range entries {
		if info, err := entry.Info(); err == nil && info.Mode().IsRegular() {
			total += info.Size()
		}
	}
	return total
}
