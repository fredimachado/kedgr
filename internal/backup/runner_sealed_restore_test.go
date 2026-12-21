package backup

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/iotest"

	"kedgr/internal/backupcrypt"
	"kedgr/internal/manifest"
	"kedgr/internal/objectstore"
	"kedgr/internal/state"
)

const sealedChunk = backupcrypt.ChunkSize + backupcrypt.Overhead

func randomBytes(t *testing.T, n int) []byte {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return b
}

// replaceObject stores body under key and rewrites the sidecar's size and SHA-256 to match it, as someone with write access to
// the bucket could.
func (g *rig) replaceObject(key string, body []byte) {
	g.t.Helper()
	g.objs.put(key, body)
	sc := g.sidecarOf(key)
	sc.Size, sc.SHA256 = int64(len(body)), sum(string(body))
	b, err := json.Marshal(sc)
	if err != nil {
		g.t.Fatal(err)
	}
	g.objs.put(sidecarKeyOf(key), b)
}

func (g *rig) stored(key string) []byte {
	g.objs.mu.Lock()
	defer g.objs.mu.Unlock()
	return append([]byte(nil), g.objs.objects[key]...)
}

func TestAnEncryptedVolumeBackupRestoresAfterTheKeyWasRotatedAndForgotten(t *testing.T) {
	g := newRig(t)
	encrypt(g, "uploads")
	g.archive("the-archive-bytes")
	res := g.run("uploads")
	ctx := context.Background()
	if _, err := g.st.RotateKey(ctx, state.Actor{ID: "admin-id", Name: "alice"}, false); err != nil {
		t.Fatal(err)
	}
	if err := g.st.ForgetPreviousKey(ctx, g.st.KeyID()); err != nil {
		t.Fatal(err)
	}
	if g.st.HasPreviousKey() || g.sidecarOf(res.Key).KeyID == g.st.KeyID() {
		t.Fatal("the backup is not sealed with a retired key")
	}
	g.docker = fresh(g, "restore")
	if err := g.runner.Restore(ctx, g.m, res.Key, "restored-1", "op-1"); err != nil {
		t.Fatalf("restore: %v", err)
	}
	if got := g.docker.stdinSeen.String(); got != "the-archive-bytes" {
		t.Fatalf("the helper was fed %q", got)
	}
	labels, ok := g.docker.volumes["restored-1"]
	if !ok || labels["kedgr.restored-from"] != res.Key || labels[RestoreOperationLabel] != "op-1" {
		t.Fatalf("volume %v %v", ok, labels)
	}
}

func TestAlteredCiphertextWithAMatchingSidecarNeverReachesTheHelper(t *testing.T) {
	g := newRig(t)
	encrypt(g, "uploads")
	archive := randomBytes(t, 3*backupcrypt.ChunkSize)
	g.archive(string(archive))
	res := g.run("uploads")
	original := g.stored(res.Key)
	if len(original) != backupcrypt.HeaderLen+3*sealedChunk {
		t.Fatalf("sealed archive is %d bytes", len(original))
	}
	altered := append([]byte(nil), original...)
	altered[backupcrypt.HeaderLen+sealedChunk+100] ^= 1
	for i, body := range [][]byte{altered, original[:backupcrypt.HeaderLen+2*sealedChunk]} {
		g.replaceObject(res.Key, body)
		g.docker = fresh(g, "")
		into := []string{"restored-1", "restored-2"}[i]
		if err := g.runner.Restore(context.Background(), g.m, res.Key, into, "op-1"); !errors.Is(err, ErrDecrypt) {
			t.Fatalf("case %d: restore: %v, want ErrDecrypt", i, err)
		}
		if _, ok := g.docker.volumes[into]; ok {
			t.Fatalf("case %d: the new volume was kept", i)
		}
		// Only authenticated chunks reach the helper: at most chunk 1, for the alteration in chunk 2; chunks 1 and 2 for the cut,
		// whose last chunk is missing.
		seen := g.docker.stdinSeen.Bytes()
		if len(seen) > (i+1)*backupcrypt.ChunkSize || !bytes.Equal(seen, archive[:len(seen)]) {
			t.Fatalf("case %d: the helper was fed %d bytes", i, len(seen))
		}
	}
}

func TestARunsCiphertextUnderAnotherRunsKeyDoesNotDecrypt(t *testing.T) {
	g := newRig(t)
	encrypt(g, "uploads")
	g.archive("first-archive-bytes")
	r1 := g.run("uploads")
	g.archive("second-archive-bytes")
	r2 := g.run("uploads")
	g.replaceObject(r2.Key, g.stored(r1.Key))
	g.docker = fresh(g, "")
	if err := g.runner.Restore(context.Background(), g.m, r2.Key, "restored-x", "op-x"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("restore: %v, want ErrDecrypt", err)
	}
	if _, ok := g.docker.volumes["restored-x"]; ok {
		t.Fatal("the new volume was kept")
	}
	if n := g.docker.stdinSeen.Len(); n != 0 {
		t.Fatalf("the helper was fed %d bytes", n)
	}
}

// sealedCommandRig is a command backup of 3 chunks of random output, sealed and stored, with the command runs cleared.
func sealedCommandRig(t *testing.T) (*rig, *fakeCommands, Result) {
	t.Helper()
	g, cmds := commandRig(t)
	encrypt(g, "main-db")
	cmds.out = [][]byte{randomBytes(t, 3*backupcrypt.ChunkSize)}
	res := g.run("main-db")
	if res.Run.Status != "succeeded" {
		t.Fatalf("setup: %+v", res.Run)
	}
	cmds.mu.Lock()
	cmds.calls = nil
	cmds.mu.Unlock()
	return g, cmds, res
}

func TestAnEncryptedCommandRestoreAuthenticatesEveryChunkBeforeTheCommandStarts(t *testing.T) {
	g, cmds, res := sealedCommandRig(t)
	stored := g.stored(res.Key)
	chunks := (len(stored) - backupcrypt.HeaderLen + sealedChunk - 1) / sealedChunk
	if chunks < 3 {
		t.Fatalf("sealed output has %d chunks", chunks)
	}
	g.replaceObject(res.Key, stored[:backupcrypt.HeaderLen+(chunks-1)*sealedChunk])
	if _, err := g.runner.RestoreCommand(context.Background(), g.m, res.Key, restoreJob, "op-1"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("restore: %v, want ErrDecrypt", err)
	}
	if calls := cmds.ran(); len(calls) != 0 {
		t.Fatalf("the command ran: %+v", calls)
	}
}

func TestAnEncryptedCommandBackupRestoresIntoTheCommand(t *testing.T) {
	g, cmds, res := sealedCommandRig(t)
	out, err := g.runner.RestoreCommand(context.Background(), g.m, res.Key, restoreJob, "op-1")
	if err != nil || out.Exit == nil || *out.Exit != 0 {
		t.Fatalf("restore: %+v %v", out, err)
	}
	cmds.mu.Lock()
	in := cmds.in
	cmds.mu.Unlock()
	if !bytes.Equal(in, cmds.out[0]) {
		t.Fatalf("the command read %d bytes, not the %d backed up", len(in), len(cmds.out[0]))
	}
}

func TestARestoreOfABackupWhoseKeyIsNotHeldIsRefusedByTheCheck(t *testing.T) {
	g, _, command := sealedCommandRig(t)
	encrypt(g, "uploads")
	g.archive("the-archive-bytes")
	volume := g.run("uploads")
	for _, key := range []string{command.Key, volume.Key} {
		sc := g.sidecarOf(key)
		sc.KeyID = "0000000000000000"
		b, err := json.Marshal(sc)
		if err != nil {
			t.Fatal(err)
		}
		g.objs.put(sidecarKeyOf(key), b)
	}
	if _, err := g.runner.Check(context.Background(), g.m, volume.Key, "restored"); !errors.Is(err, ErrBackupKey) {
		t.Fatalf("restore --into check: %v, want ErrBackupKey", err)
	}
	if _, err := g.runner.CheckCommand(context.Background(), g.m, command.Key); !errors.Is(err, ErrBackupKey) {
		t.Fatalf("restore --exec check: %v, want ErrBackupKey", err)
	}
	if r, ok := PublicReason(ErrBackupKey); !ok || r.Text() != string(ErrBackupKey) {
		t.Fatalf("the refusal is not public: %+v %v", r, ok)
	}
}

// cutStore cuts every read of a backup object after a number of bytes, as a dropped connection does; sidecars are read whole.
type cutStore struct {
	*memStore
	at int64
	// after is how many reads of each object are whole before the cut starts.
	after int
	mu    sync.Mutex
	gets  map[string]int
}

func (s *cutStore) Get(ctx context.Context, key string) (io.ReadCloser, objectstore.ObjectInfo, error) {
	body, info, err := s.memStore.Get(ctx, key)
	if err != nil || strings.HasSuffix(key, sidecarSuffix) {
		return body, info, err
	}
	s.mu.Lock()
	if s.gets == nil {
		s.gets = map[string]int{}
	}
	s.gets[key]++
	n := s.gets[key]
	s.mu.Unlock()
	if n <= s.after {
		return body, info, nil
	}
	return io.NopCloser(io.MultiReader(io.LimitReader(body, s.at), iotest.ErrReader(io.ErrUnexpectedEOF))), info, nil
}

func (g *rig) cutReads(at int64, after int) {
	cs := &cutStore{memStore: g.objs, at: at, after: after}
	g.runner.Objects = func(context.Context, manifest.Destination) (objectstore.Store, error) { return cs, nil }
}

func TestAStorageCutDuringASealedRestoreIsNotADecryptionFailure(t *testing.T) {
	g, cmds, res := sealedCommandRig(t)
	g.cutReads(70000, 0)
	_, err := g.runner.RestoreCommand(context.Background(), g.m, res.Key, restoreJob, "op-1")
	if !errors.Is(err, ErrStorage) || errors.Is(err, ErrDecrypt) {
		t.Fatalf("command restore: %v, want ErrStorage", err)
	}
	if calls := cmds.ran(); len(calls) != 0 {
		t.Fatalf("the command ran: %+v", calls)
	}

	v := newRig(t)
	encrypt(v, "uploads")
	v.archive(string(randomBytes(t, 3*backupcrypt.ChunkSize)))
	vol := v.run("uploads")
	v.cutReads(70000, 0)
	v.docker = fresh(v, "")
	err = v.runner.Restore(context.Background(), v.m, vol.Key, "restored-1", "op-1")
	if err == nil || errors.Is(err, ErrDecrypt) {
		t.Fatalf("volume restore: %v, want a failure that is not ErrDecrypt", err)
	}
	if _, ok := v.docker.volumes["restored-1"]; ok {
		t.Fatal("the new volume was kept")
	}
}

func TestACutOnTheSecondReadAfterAPassingVerificationIsAStorageError(t *testing.T) {
	for _, tc := range []struct {
		name        string
		at          int64
		failOnInput bool
		exit1       bool
		ran         int
	}{
		{"inside the header", 10, false, false, 0},
		{"after chunk 1, the runner reports the input", backupcrypt.HeaderLen + sealedChunk + 100, true, false, 1},
		{"after chunk 1, the command exits non-zero", backupcrypt.HeaderLen + sealedChunk + 100, false, true, 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g, cmds, res := sealedCommandRig(t)
			g.cutReads(tc.at, 1)
			cmds.mu.Lock()
			cmds.failOnInput = tc.failOnInput
			if tc.exit1 {
				cmds.outcome = exited(1)
			}
			cmds.mu.Unlock()
			_, err := g.runner.RestoreCommand(context.Background(), g.m, res.Key, restoreJob, "op-1")
			var refusal Refusal
			var failure *CommandError
			if !errors.Is(err, ErrStorage) || errors.Is(err, ErrChecksumMismatch) || errors.Is(err, ErrDecrypt) ||
				(errors.As(err, &refusal) && refusal == "restore command could not be run") || errors.As(err, &failure) {
				t.Fatalf("restore: %v, want ErrStorage", err)
			}
			if calls := cmds.ran(); len(calls) != tc.ran {
				t.Fatalf("the command ran %d times, want %d", len(calls), tc.ran)
			}
		})
	}
}
