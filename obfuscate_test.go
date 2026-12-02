package celo

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"testing"
)

func TestComputeSparseRanges(t *testing.T) {
	cfg := DefaultSparseConfig() // Head=1MiB, Tail=64KiB, Stride=16MiB, Block=4KiB

	r0, err := ComputeSparseRanges(0, cfg)
	if err != nil || len(r0) != 0 {
		t.Fatalf("0B ranges = %v, err=%v", r0, err)
	}

	rSmall, err := ComputeSparseRanges(512_000, cfg)
	if err != nil || len(rSmall) != 1 || rSmall[0] != (ByteRange{Offset: 0, Length: 512_000}) {
		t.Fatalf("512KB ranges = %v, err=%v", rSmall, err)
	}

	exact := int64(cfg.HeadSize) + int64(cfg.TailSize)
	rExact, err := ComputeSparseRanges(exact, cfg)
	if err != nil || len(rExact) != 1 || rExact[0] != (ByteRange{Offset: 0, Length: exact}) {
		t.Fatalf("exact Head+Tail ranges = %v, err=%v", rExact, err)
	}

	const size35M = 35 << 20
	r35, err := ComputeSparseRanges(size35M, cfg)
	if err != nil {
		t.Fatalf("35MiB err=%v", err)
	}
	want := []ByteRange{
		{Offset: 0, Length: int64(cfg.HeadSize)},
		{Offset: 16 << 20, Length: int64(cfg.StrideBlockSize)},
		{Offset: 32 << 20, Length: int64(cfg.StrideBlockSize)},
		{Offset: size35M - int64(cfg.TailSize), Length: int64(cfg.TailSize)},
	}
	if len(r35) != len(want) {
		t.Fatalf("35MiB ranges = %+v, want %+v", r35, want)
	}
	for i := range want {
		if r35[i] != want[i] {
			t.Fatalf("range[%d] = %+v, want %+v", i, r35[i], want[i])
		}
		if i > 0 && r35[i].Offset < r35[i-1].Offset+r35[i-1].Length {
			t.Fatalf("overlapping ranges at %d: %+v vs %+v", i, r35[i-1], r35[i])
		}
	}

	// Hostile zero stride config (Review Focus #1).
	if _, err := ComputeSparseRanges(size35M, SparseConfig{HeadSize: 1024, TailSize: 1024, StrideInterval: 0, StrideBlockSize: 4096}); !errors.Is(err, ErrCorruptFooter) {
		t.Fatalf("zero stride interval: got %v, want ErrCorruptFooter", err)
	}
}

func TestObfuscateUnobfuscateRoundTrips(t *testing.T) {
	phraseCred, _ := FromPhrase([]byte("obfuscate-phrase"))
	keyCred, _ := FromKeyBytes(bytes.Repeat([]byte{0x9c}, KeySize))
	creds := []struct {
		name string
		cred Credential
	}{
		{"keyless", Keyless()},
		{"phrase", phraseCred},
		{"keyfile", keyCred},
	}
	sizes := []int64{0, 1024, (1 << 20) + (512 << 10)}

	for _, c := range creds {
		for _, sz := range sizes {
			t.Run(fmt.Sprintf("%s/%dB", c.name, sz), func(t *testing.T) {
				dir := t.TempDir()
				p := filepath.Join(dir, "sample.bin")
				orig := make([]byte, sz)
				_, _ = rand.Read(orig)
				if err := os.WriteFile(p, orig, 0o644); err != nil {
					t.Fatal(err)
				}
				origHash := sha256.Sum256(orig)

				obfPath, err := ObfuscateFile(t.Context(), p, c.cred, ObfuscateOptions{KDF: testFastKDF()})
				if err != nil {
					t.Fatalf("ObfuscateFile: %v", err)
				}
				if obfPath != p+".celob" {
					t.Fatalf("obfPath = %q, want %q", obfPath, p+".celob")
				}
				fi, err := os.Stat(obfPath)
				if err != nil || fi.Size() != sz+ObfuscateFooterSize {
					t.Fatalf("obf size = %d (err=%v), want %d", fi.Size(), err, sz+ObfuscateFooterSize)
				}

				unobfCred := c.cred
				if c.cred.Mode() == KeyModeKeyless {
					unobfCred = Keyless()
				}
				restoredPath, err := UnobfuscateFile(t.Context(), obfPath, unobfCred, ObfuscateOptions{})
				if err != nil {
					t.Fatalf("UnobfuscateFile: %v", err)
				}
				if restoredPath != p {
					t.Fatalf("restoredPath = %q, want %q", restoredPath, p)
				}
				restored, err := os.ReadFile(restoredPath)
				if err != nil {
					t.Fatal(err)
				}
				if sha256.Sum256(restored) != origHash {
					t.Fatalf("restored hash mismatch")
				}
			})
		}
	}

	// 20 MiB sparse verification: interior gap untouched, head/stride/tail changed, exact restore.
	t.Run("20MiB-sparse", func(t *testing.T) {
		dir := t.TempDir()
		p := filepath.Join(dir, "movie.mp4")
		const size20M = 20 << 20
		f, err := os.Create(p)
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(size20M); err != nil {
			_ = f.Close()
			t.Fatal(err)
		}
		headMarker := bytes.Repeat([]byte("HEAD"), 16)
		interiorMarker := bytes.Repeat([]byte("GAP!"), 16)
		strideMarker := bytes.Repeat([]byte("STRD"), 16)
		tailMarker := bytes.Repeat([]byte("TAIL"), 16)
		_, _ = f.WriteAt(headMarker, 0)
		_, _ = f.WriteAt(interiorMarker, 2<<20)
		_, _ = f.WriteAt(strideMarker, 16<<20)
		_, _ = f.WriteAt(tailMarker, size20M-64)
		if err := f.Close(); err != nil {
			t.Fatal(err)
		}

		obfPath, err := ObfuscateFile(t.Context(), p, Keyless(), ObfuscateOptions{})
		if err != nil {
			t.Fatalf("ObfuscateFile 20MiB: %v", err)
		}

		of, err := os.Open(obfPath)
		if err != nil {
			t.Fatal(err)
		}
		buf := make([]byte, 64)
		_, _ = of.ReadAt(buf, 0)
		if bytes.Equal(buf, headMarker) {
			t.Fatalf("head range was not obfuscated")
		}
		_, _ = of.ReadAt(buf, 2<<20)
		if !bytes.Equal(buf, interiorMarker) {
			t.Fatalf("interior gap at 2MiB was unexpectedly modified")
		}
		_, _ = of.ReadAt(buf, 16<<20)
		if bytes.Equal(buf, strideMarker) {
			t.Fatalf("stride range at 16MiB was not obfuscated")
		}
		_, _ = of.ReadAt(buf, size20M-64)
		if bytes.Equal(buf, tailMarker) {
			t.Fatalf("tail range was not obfuscated")
		}
		_ = of.Close()

		restoredPath, err := UnobfuscateFile(t.Context(), obfPath, Keyless(), ObfuscateOptions{})
		if err != nil {
			t.Fatalf("UnobfuscateFile 20MiB: %v", err)
		}
		rf, err := os.Open(restoredPath)
		if err != nil {
			t.Fatal(err)
		}
		defer rf.Close()
		rfi, _ := rf.Stat()
		if rfi.Size() != size20M {
			t.Fatalf("restored size = %d, want %d", rfi.Size(), size20M)
		}
		for _, chk := range []struct {
			off  int64
			want []byte
		}{
			{0, headMarker},
			{2 << 20, interiorMarker},
			{16 << 20, strideMarker},
			{size20M - 64, tailMarker},
		} {
			_, _ = rf.ReadAt(buf, chk.off)
			if !bytes.Equal(buf, chk.want) {
				t.Fatalf("offset %d mismatch after restore", chk.off)
			}
		}
	})
}

func TestObfuscateSafetyInvariants(t *testing.T) {
	dir := t.TempDir()
	phraseCred, _ := FromPhrase([]byte("right-phrase"))
	wrongPhrase, _ := FromPhrase([]byte("wrong-phrase"))
	keyCred, _ := FromKeyBytes(bytes.Repeat([]byte{0x12}, KeySize))

	// 1. Wrong phrase leaves obfuscated file 100% untouched.
	src := filepath.Join(dir, "doc.pdf")
	orig := bytes.Repeat([]byte("PDFDATA"), 256)
	_ = os.WriteFile(src, orig, 0o644)

	obfPath, err := ObfuscateFile(t.Context(), src, phraseCred, ObfuscateOptions{KDF: testFastKDF()})
	if err != nil {
		t.Fatal(err)
	}
	obfBytesBefore, _ := os.ReadFile(obfPath)

	if _, err := UnobfuscateFile(t.Context(), obfPath, wrongPhrase, ObfuscateOptions{}); !errors.Is(err, ErrAuthFailed) {
		t.Fatalf("wrong phrase: got %v, want ErrAuthFailed", err)
	}
	obfBytesAfter, _ := os.ReadFile(obfPath)
	if !bytes.Equal(obfBytesBefore, obfBytesAfter) {
		t.Fatalf("file was mutated despite wrong phrase!")
	}

	// 2. Double-obfuscation guard.
	if _, err := ObfuscateFile(t.Context(), obfPath, Keyless(), ObfuscateOptions{}); !errors.Is(err, ErrAlreadyObfuscated) {
		t.Fatalf("double obfuscate: got %v, want ErrAlreadyObfuscated", err)
	}

	// 3. Obfuscating an already-encrypted file fails with ErrAlreadyEncrypted.
	plain2 := filepath.Join(dir, "enc_src.txt")
	_ = os.WriteFile(plain2, []byte("secret"), 0o644)
	encPath, err := EncryptFile(t.Context(), plain2, keyCred, FileOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ObfuscateFile(t.Context(), encPath, Keyless(), ObfuscateOptions{}); !errors.Is(err, ErrAlreadyEncrypted) {
		t.Fatalf("obfuscate encrypted: got %v, want ErrAlreadyEncrypted", err)
	}

	// 4. Review Focus #3: destination exists with Overwrite=false MUST fail BEFORE mutating source!
	colSrc := filepath.Join(dir, "video.mp4")
	colData := []byte("ORIGINAL-VIDEO-BYTES-1234567890")
	_ = os.WriteFile(colSrc, colData, 0o644)
	colDst := colSrc + ".celob"
	_ = os.WriteFile(colDst, []byte("existing-obf"), 0o644)

	if _, err := ObfuscateFile(t.Context(), colSrc, Keyless(), ObfuscateOptions{Overwrite: false}); !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("collision obfuscate: got %v, want ErrDestinationExists", err)
	}
	stillOrig, _ := os.ReadFile(colSrc)
	if !bytes.Equal(stillOrig, colData) {
		t.Fatalf("source file was mutated before collision check!")
	}

	// Same collision check on UnobfuscateFile: destination exists with Overwrite=false must not mutate .celob.
	_ = os.WriteFile(src, []byte("existing-plain"), 0o644)
	if _, err := UnobfuscateFile(t.Context(), obfPath, phraseCred, ObfuscateOptions{Overwrite: false}); !errors.Is(err, ErrDestinationExists) {
		t.Fatalf("collision unobfuscate: got %v, want ErrDestinationExists", err)
	}
	obfAfterCollision, _ := os.ReadFile(obfPath)
	if !bytes.Equal(obfAfterCollision, obfBytesBefore) {
		t.Fatalf(".celob file was mutated before unobfuscate collision check!")
	}
}
