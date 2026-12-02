package celo

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"testing"
)

func FuzzUnmarshalEncryptHeader(f *testing.F) {
	hdr := EncryptHeader{
		Version:     FormatVersion,
		KeyMode:     KeyModeKeyFile,
		ChunkSize:   DefaultChunkSize,
		Salt:        [32]byte{1, 2, 3},
		NoncePrefix: [8]byte{4, 5, 6},
	}
	raw, _ := hdr.Seal(bytes.Repeat([]byte{0x11}, KeySize))
	f.Add(raw[:])
	f.Add([]byte("plain"))
	f.Add(EncryptMagic[:])

	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := UnmarshalEncryptHeader(data)
		if err != nil {
			return
		}
		if err := parsed.Validate(); err != nil {
			t.Fatalf("parsed header failed Validate: %v", err)
		}
	})
}

func FuzzUnmarshalObfuscateFooter(f *testing.F) {
	ftr := ObfuscateFooter{
		Version:      FormatVersion,
		KeyMode:      KeyModeKeyless,
		OriginalSize: 1024,
		Sparse:       DefaultSparseConfig(),
		EmbeddedKey:  [32]byte{7, 8, 9},
	}
	raw, _ := ftr.Seal(bytes.Repeat([]byte{0x22}, KeySize), sha256.Sum256(nil))
	f.Add(raw[:])
	f.Add([]byte("short"))

	f.Fuzz(func(t *testing.T, data []byte) {
		parsed, err := UnmarshalObfuscateFooter(data)
		if err != nil {
			return
		}
		if _, err := ComputeSparseRanges(int64(parsed.OriginalSize), parsed.Sparse); err != nil {
			// Exceeding MaxSparseRanges is an expected bounded rejection.
			return
		}
	})
}

func FuzzParseKeyFile(f *testing.F) {
	valid := KeyFilePrefix + base64.StdEncoding.EncodeToString(bytes.Repeat([]byte{0x33}, KeySize)) + "\n"
	f.Add([]byte(valid))
	f.Add([]byte(""))
	f.Add([]byte(KeyFilePrefix + "invalid"))

	f.Fuzz(func(t *testing.T, data []byte) {
		raw, err := ParseKeyFile(data)
		if err != nil {
			return
		}
		defer clear(raw)
		if len(raw) != KeySize || isAllZero(raw) {
			t.Fatalf("invalid decoded key accepted: len=%d", len(raw))
		}
	})
}

func FuzzComputeSparseRanges(f *testing.F) {
	def := DefaultSparseConfig()
	f.Add(int64(0), def.HeadSize, def.TailSize, def.StrideInterval, def.StrideBlockSize)
	f.Add(int64(35<<20), def.HeadSize, def.TailSize, def.StrideInterval, def.StrideBlockSize)
	f.Add(int64(1<<30), uint32(1), uint32(0), uint32(1), uint32(1))

	f.Fuzz(func(t *testing.T, origSize int64, head, tail, interval, block uint32) {
		ranges, err := ComputeSparseRanges(origSize, SparseConfig{
			HeadSize:        head,
			TailSize:        tail,
			StrideInterval:  interval,
			StrideBlockSize: block,
		})
		if err != nil {
			return
		}
		if len(ranges) > MaxSparseRanges {
			t.Fatalf("range count %d exceeded MaxSparseRanges %d", len(ranges), MaxSparseRanges)
		}
		for i, r := range ranges {
			if r.Offset < 0 || r.Length <= 0 || r.Offset+r.Length > origSize {
				t.Fatalf("out-of-bounds range %+v for origSize %d", r, origSize)
			}
			if i > 0 && r.Offset < ranges[i-1].Offset+ranges[i-1].Length {
				t.Fatalf("overlapping ranges %+v and %+v", ranges[i-1], r)
			}
		}
	})
}

func FuzzEncryptDecryptStream(f *testing.F) {
	f.Add([]byte{}, uint32(MinChunkSize))
	f.Add([]byte("hello celo"), uint32(MinChunkSize))
	f.Add(bytes.Repeat([]byte{0xab}, int(MinChunkSize)*2), uint32(MinChunkSize))

	keyCred, err := FromKeyBytes(bytes.Repeat([]byte{0x5a}, KeySize))
	if err != nil {
		f.Fatal(err)
	}

	f.Fuzz(func(t *testing.T, plain []byte, chunkSize uint32) {
		if len(plain) > 256<<10 {
			plain = plain[:256<<10]
		}
		cSize := MinChunkSize + (chunkSize % (DefaultChunkSize - MinChunkSize + 1))

		var enc bytes.Buffer
		if err := EncryptStream(t.Context(), &enc, bytes.NewReader(plain), keyCred, StreamOptions{
			ChunkSize: cSize,
		}); err != nil {
			t.Fatalf("EncryptStream: %v", err)
		}

		var dec bytes.Buffer
		if err := DecryptStream(t.Context(), &dec, bytes.NewReader(enc.Bytes()), keyCred, StreamOptions{}); err != nil {
			t.Fatalf("DecryptStream: %v", err)
		}
		if !bytes.Equal(dec.Bytes(), plain) {
			t.Fatalf("round-trip mismatch for %d bytes", len(plain))
		}
	})
}
