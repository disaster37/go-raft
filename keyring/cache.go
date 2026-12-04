package keyring

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/disaster37/go-raft/internal/fileutil"
)

// CacheFormatVersion is the durable keyring cache envelope version.
const CacheFormatVersion = 1

// MaxCacheSize bounds the cache envelope before it is decoded.
const MaxCacheSize = 4 * 1024 * 1024

// CacheFileName is the default cache file name under the TLS directory.
const CacheFileName = "keyring.json"

type cacheEnvelope struct {
	Format     int         `json:"format"`
	ClusterID  string      `json:"cluster_id"`
	Generation uint64      `json:"generation"`
	Keyring    *TLSKeyring `json:"keyring"`
	Digest     string      `json:"digest"`
	Checksum   string      `json:"checksum"`
}

type cacheBody struct {
	Format     int         `json:"format"`
	ClusterID  string      `json:"cluster_id"`
	Generation uint64      `json:"generation"`
	Keyring    *TLSKeyring `json:"keyring"`
	Digest     string      `json:"digest"`
}

// CachePath returns the default cache path for a TLS directory.
func CachePath(dir string) string {
	if dir == "" {
		return ""
	}
	return filepath.Join(dir, CacheFileName)
}

// ErrCacheClusterMismatch is returned when a cache belongs to another cluster.
var ErrCacheClusterMismatch = errors.New("keyring cache belongs to a different cluster")

// LoadCache reads and validates the versioned keyring cache at path. A missing
// file returns (nil, nil). The cache is only a transport hint and is never
// allowed to advance FSM state.
func LoadCache(path, clusterID string) (*TLSKeyring, error) {
	env, err := readCacheEnvelope(path, clusterID)
	if err != nil || env == nil {
		return nil, err
	}
	return env.Keyring.Clone(), nil
}

// LoadCacheState reads the cache and returns its keyring and metadata. When
// expectedClusterID is non-empty the cache must belong to that cluster.
func LoadCacheState(path, expectedClusterID string) (*TLSKeyring, string, uint64, error) {
	env, err := readCacheEnvelope(path, expectedClusterID)
	if err != nil || env == nil {
		return nil, "", 0, err
	}
	return env.Keyring.Clone(), env.ClusterID, env.Generation, nil
}

func readCacheEnvelope(path, expectedClusterID string) (*cacheEnvelope, error) {
	if path == "" {
		return nil, nil
	}
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("stat keyring cache: %w", err)
	}
	if info.Size() > MaxCacheSize {
		return nil, fmt.Errorf("keyring cache size %d exceeds max %d", info.Size(), MaxCacheSize)
	}
	//nolint:gosec // cache path is a fixed file under the configured TLS dir
	raw, err := os.ReadFile(path) // #nosec G304
	if err != nil {
		return nil, fmt.Errorf("read keyring cache: %w", err)
	}
	if len(raw) > MaxCacheSize {
		return nil, fmt.Errorf("keyring cache size %d exceeds max %d", len(raw), MaxCacheSize)
	}
	var env cacheEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return nil, fmt.Errorf("decode keyring cache: %w", err)
	}
	if env.Format != CacheFormatVersion {
		return nil, fmt.Errorf("unsupported keyring cache format %d", env.Format)
	}
	if env.Keyring == nil {
		return nil, fmt.Errorf("keyring cache has no keyring")
	}
	if expectedClusterID != "" && env.ClusterID != expectedClusterID {
		return nil, fmt.Errorf("%w: got %q want %q", ErrCacheClusterMismatch, env.ClusterID, expectedClusterID)
	}
	if err := env.Keyring.Validate(); err != nil {
		return nil, fmt.Errorf("validate cached keyring: %w", err)
	}
	digest, err := env.Keyring.CanonicalDigest(env.ClusterID)
	if err != nil {
		return nil, err
	}
	if env.Digest == "" || digest != env.Digest {
		return nil, fmt.Errorf("cached keyring digest mismatch")
	}
	checksum, err := cacheChecksum(cacheBody{
		Format:     env.Format,
		ClusterID:  env.ClusterID,
		Generation: env.Generation,
		Keyring:    env.Keyring,
		Digest:     env.Digest,
	})
	if err != nil {
		return nil, err
	}
	if env.Checksum == "" || checksum != env.Checksum {
		return nil, fmt.Errorf("keyring cache checksum mismatch")
	}
	return &env, nil
}

// SaveCache atomically persists kr as the durable cache for clusterID.
func SaveCache(path, clusterID string, generation uint64, kr *TLSKeyring) error {
	if path == "" {
		return fmt.Errorf("save keyring cache: empty path")
	}
	if kr == nil {
		return fmt.Errorf("save keyring cache: nil keyring")
	}
	if clusterID == "" {
		return fmt.Errorf("save keyring cache: empty cluster ID")
	}
	if err := kr.Validate(); err != nil {
		return fmt.Errorf("save keyring cache: %w", err)
	}
	digest, err := kr.CanonicalDigest(clusterID)
	if err != nil {
		return err
	}
	body := cacheBody{
		Format:     CacheFormatVersion,
		ClusterID:  clusterID,
		Generation: generation,
		Keyring:    kr.Clone(),
		Digest:     digest,
	}
	checksum, err := cacheChecksum(body)
	if err != nil {
		return err
	}
	env := cacheEnvelope{
		Format:     body.Format,
		ClusterID:  body.ClusterID,
		Generation: body.Generation,
		Keyring:    body.Keyring,
		Digest:     body.Digest,
		Checksum:   checksum,
	}
	raw, err := json.Marshal(env)
	if err != nil {
		return fmt.Errorf("marshal keyring cache: %w", err)
	}
	if len(raw) > MaxCacheSize {
		return fmt.Errorf("keyring cache size %d exceeds max %d", len(raw), MaxCacheSize)
	}
	if err := fileutil.AtomicWriteFile0600(path, raw); err != nil {
		return fmt.Errorf("write keyring cache: %w", err)
	}
	return nil
}

// DeleteCache removes the versioned cache and the atomically written leaf.
func DeleteCache(path string) error {
	if path == "" {
		return nil
	}
	if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove keyring cache: %w", err)
	}
	return nil
}

func cacheChecksum(body cacheBody) (string, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return "", fmt.Errorf("marshal keyring cache body: %w", err)
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// SelectNewest returns the keyring with the highest (Term, AppliedIndex), or
// nil when no candidate is non-nil. Equal versions with different digests are
// treated as divergence and returned as an error.
func SelectNewest(clusterID string, candidates ...*TLSKeyring) (*TLSKeyring, error) {
	var best *TLSKeyring
	for _, candidate := range candidates {
		if candidate == nil {
			continue
		}
		if best == nil {
			best = candidate
			continue
		}
		switch candidate.CompareVersion(best) {
		case 1:
			best = candidate
		case 0:
			bestDigest, err := best.CanonicalDigest(clusterID)
			if err != nil {
				return nil, err
			}
			candidateDigest, err := candidate.CanonicalDigest(clusterID)
			if err != nil {
				return nil, err
			}
			if bestDigest != candidateDigest {
				return nil, fmt.Errorf("keyring version divergence at term=%d index=%d", candidate.Term, candidate.AppliedIndex)
			}
		}
	}
	return best, nil
}
