// Package gitwalk reads git object storage and scans blobs for secrets. Its
// defining trick is content-addressed dedup: git blobs are identified by the
// hash of their content, so a file that is identical across 1,000 commits is
// ONE blob and gets scanned exactly once, no matter how deep the history.
package gitwalk

import (
	"bytes"
	"io"

	"github.com/go-git/go-git/v5/plumbing"
	"github.com/go-git/go-git/v5/plumbing/object"
	"github.com/manavdoshi-dev/exhume/internal/detect"
)

// MaxBlobSize caps how much of a blob we read; secrets live in text/config,
// not multi-megabyte binaries, and scanning huge blobs wastes time.
const MaxBlobSize = 5 << 20 // 5 MiB

// BlobScanner scans blobs through a detect.Engine, caching results by blob
// hash so each unique blob is scanned once.
type BlobScanner struct {
	eng   *detect.Engine
	cache map[plumbing.Hash][]detect.Hit
	// Stats for the "we scanned N unique blobs out of M references" story.
	Unique int
	Lookups int
}

// NewBlobScanner builds a scanner backed by eng.
func NewBlobScanner(eng *detect.Engine) *BlobScanner {
	return &BlobScanner{eng: eng, cache: make(map[plumbing.Hash][]detect.Hit)}
}

// Scan returns the secrets in blob b, scanning at most once per unique hash.
func (bs *BlobScanner) Scan(b *object.Blob) ([]detect.Hit, error) {
	bs.Lookups++
	if hits, ok := bs.cache[b.Hash]; ok {
		return hits, nil
	}
	bs.Unique++

	r, err := b.Reader()
	if err != nil {
		return nil, err
	}
	defer r.Close()

	content, err := io.ReadAll(io.LimitReader(r, MaxBlobSize))
	if err != nil {
		return nil, err
	}
	var hits []detect.Hit
	if !isBinary(content) {
		hits = bs.eng.Scan(content)
	}
	bs.cache[b.Hash] = hits
	return hits, nil
}

// FileHit is a secret found at a specific path within a commit's tree.
type FileHit struct {
	Path string
	Hit  detect.Hit
}

// CommitSecrets walks a commit's tree and returns every secret present, keyed
// by fingerprint (one representative location per fingerprint per commit).
func (bs *BlobScanner) CommitSecrets(c *object.Commit) (map[string]FileHit, error) {
	tree, err := c.Tree()
	if err != nil {
		return nil, err
	}
	out := make(map[string]FileHit)
	files := tree.Files()
	defer files.Close()
	err = files.ForEach(func(f *object.File) error {
		hits, err := bs.Scan(&f.Blob)
		if err != nil {
			return nil // skip unreadable blob, keep going
		}
		for _, h := range hits {
			if _, ok := out[h.Fingerprint]; !ok {
				out[h.Fingerprint] = FileHit{Path: f.Name, Hit: h}
			}
		}
		return nil
	})
	return out, err
}

// isBinary uses the classic git heuristic: a NUL byte in the first 8 KiB.
func isBinary(b []byte) bool {
	n := len(b)
	if n > 8000 {
		n = 8000
	}
	return bytes.IndexByte(b[:n], 0) >= 0
}
