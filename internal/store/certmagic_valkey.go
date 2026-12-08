package store

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
	"time"

	"github.com/caddyserver/certmagic"
	"github.com/mholt/acmez/v3/acme"
	"github.com/redis/go-redis/v9"
)

const (
	cmKeysSet      = "certmagic:keys"
	cmDataPrefix   = "certmagic:data:"
	cmLockPrefix   = "certmagic:lock:"
	cmLockDuration = 5 * time.Minute
)

type certmagicRecord struct {
	Value    []byte    `json:"v"`
	Modified time.Time `json:"m"`
}

// ValkeyCertStorage implements certmagic.Storage over Valkey so multiple capture-edge
// replicas share ACME wildcard certificates and renewal locks seamlessly.
type ValkeyCertStorage struct {
	client *redis.Client
}

func NewValkeyCertStorage(client *redis.Client) *ValkeyCertStorage {
	return &ValkeyCertStorage{client: client}
}

func normalizeCMKey(key string) string {
	return strings.Trim(path.Clean("/"+key), "/")
}

func (v *ValkeyCertStorage) Lock(ctx context.Context, name string) error {
	lockKey := cmLockPrefix + normalizeCMKey(name)
	for {
		ok, err := v.client.SetNX(ctx, lockKey, time.Now().UTC().Format(time.RFC3339Nano), cmLockDuration).Result()
		if err != nil {
			return err
		}
		if ok {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(250 * time.Millisecond):
		}
	}
}

func (v *ValkeyCertStorage) Unlock(ctx context.Context, name string) error {
	return v.client.Del(ctx, cmLockPrefix+normalizeCMKey(name)).Err()
}

func (v *ValkeyCertStorage) Store(ctx context.Context, key string, value []byte) error {
	norm := normalizeCMKey(key)
	rec, err := json.Marshal(certmagicRecord{Value: value, Modified: time.Now().UTC()})
	if err != nil {
		return err
	}
	pipe := v.client.TxPipeline()
	pipe.Set(ctx, cmDataPrefix+norm, rec, 0)
	pipe.SAdd(ctx, cmKeysSet, norm)
	_, err = pipe.Exec(ctx)
	return err
}

func (v *ValkeyCertStorage) Load(ctx context.Context, key string) ([]byte, error) {
	norm := normalizeCMKey(key)
	raw, err := v.client.Get(ctx, cmDataPrefix+norm).Bytes()
	if errors.Is(err, redis.Nil) {
		return nil, fs.ErrNotExist
	}
	if err != nil {
		return nil, err
	}
	var rec certmagicRecord
	if err := json.Unmarshal(raw, &rec); err != nil {
		return nil, err
	}
	return rec.Value, nil
}

func (v *ValkeyCertStorage) Delete(ctx context.Context, key string) error {
	norm := normalizeCMKey(key)
	all, err := v.client.SMembers(ctx, cmKeysSet).Result()
	if err != nil {
		return err
	}
	prefix := norm + "/"
	var delData []string
	var delMembers []any
	for _, k := range all {
		if k == norm || strings.HasPrefix(k, prefix) {
			delData = append(delData, cmDataPrefix+k)
			delMembers = append(delMembers, k)
		}
	}
	if len(delData) == 0 {
		return nil
	}
	pipe := v.client.TxPipeline()
	pipe.Del(ctx, delData...)
	pipe.SRem(ctx, cmKeysSet, delMembers...)
	_, err = pipe.Exec(ctx)
	return err
}

func (v *ValkeyCertStorage) Exists(ctx context.Context, key string) bool {
	norm := normalizeCMKey(key)
	if n, err := v.client.Exists(ctx, cmDataPrefix+norm).Result(); err == nil && n > 0 {
		return true
	}
	all, err := v.client.SMembers(ctx, cmKeysSet).Result()
	if err != nil {
		return false
	}
	prefix := norm + "/"
	for _, k := range all {
		if strings.HasPrefix(k, prefix) {
			return true
		}
	}
	return false
}

func (v *ValkeyCertStorage) List(ctx context.Context, prefixPath string, recursive bool) ([]string, error) {
	norm := normalizeCMKey(prefixPath)
	all, err := v.client.SMembers(ctx, cmKeysSet).Result()
	if err != nil {
		return nil, err
	}
	seen := make(map[string]struct{})
	prefix := ""
	if norm != "" {
		prefix = norm + "/"
	}
	for _, k := range all {
		if prefix != "" && !strings.HasPrefix(k, prefix) {
			continue
		}
		if recursive {
			seen[k] = struct{}{}
			continue
		}
		rel := strings.TrimPrefix(k, prefix)
		if rel == "" {
			continue
		}
		first := strings.SplitN(rel, "/", 2)[0]
		if prefix != "" {
			seen[prefix+first] = struct{}{}
		} else {
			seen[first] = struct{}{}
		}
	}
	if len(seen) == 0 {
		return nil, fs.ErrNotExist
	}
	out := make([]string, 0, len(seen))
	for k := range seen {
		out = append(out, k)
	}
	sort.Strings(out)
	return out, nil
}

func (v *ValkeyCertStorage) Stat(ctx context.Context, key string) (certmagic.KeyInfo, error) {
	norm := normalizeCMKey(key)
	raw, err := v.client.Get(ctx, cmDataPrefix+norm).Bytes()
	if err == nil {
		var rec certmagicRecord
		if err := json.Unmarshal(raw, &rec); err != nil {
			return certmagic.KeyInfo{}, err
		}
		return certmagic.KeyInfo{
			Key:        norm,
			Modified:   rec.Modified,
			Size:       int64(len(rec.Value)),
			IsTerminal: true,
		}, nil
	}
	if !errors.Is(err, redis.Nil) {
		return certmagic.KeyInfo{}, err
	}
	if v.Exists(ctx, norm) {
		return certmagic.KeyInfo{Key: norm, IsTerminal: false}, nil
	}
	return certmagic.KeyInfo{}, fs.ErrNotExist
}

// SelfHostedDNSSolver implements acmez.Solver by writing _acme-challenge TXT records into Valkey,
// where capture-edge's authoritative DNS listener serves them immediately.
type SelfHostedDNSSolver struct {
	Store Store
}

func (s *SelfHostedDNSSolver) Present(ctx context.Context, chal acme.Challenge) error {
	fqdn := "_acme-challenge." + strings.TrimPrefix(strings.ToLower(chal.Identifier.Value), "*.")
	if err := s.Store.AddACMETXT(ctx, fqdn, chal.DNS01KeyAuthorization(), 5*time.Minute); err != nil {
		return fmt.Errorf("present acme txt %s: %w", fqdn, err)
	}
	return nil
}

func (s *SelfHostedDNSSolver) CleanUp(ctx context.Context, chal acme.Challenge) error {
	fqdn := "_acme-challenge." + strings.TrimPrefix(strings.ToLower(chal.Identifier.Value), "*.")
	return s.Store.RemoveACMETXT(ctx, fqdn, chal.DNS01KeyAuthorization())
}
