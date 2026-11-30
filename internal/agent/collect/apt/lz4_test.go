package apt

import (
	"bytes"
	"encoding/binary"
	"io"
	"strings"
	"testing"
)

func frame(flg byte, blocks ...[]byte) []byte {
	var b bytes.Buffer
	binary.Write(&b, binary.LittleEndian, uint32(lz4Magic))
	b.Write([]byte{flg, 0x40, 0x00}) // 64 KiB blocks, header checksum (ignored)
	for _, blk := range blocks {
		b.Write(blk)
	}
	binary.Write(&b, binary.LittleEndian, uint32(0)) // end mark
	return b.Bytes()
}

func block(data []byte, uncompressed bool) []byte {
	var b bytes.Buffer
	size := uint32(len(data))
	if uncompressed {
		size |= 0x80000000
	}
	binary.Write(&b, binary.LittleEndian, size)
	b.Write(data)
	return b.Bytes()
}

func TestLZ4(t *testing.T) {
	// "abc" + match(offset 3, length 9) + "X"
	b1 := []byte{0x35, 'a', 'b', 'c', 0x03, 0x00, 0x10, 'X'}
	// Token 0xF0: 20 literals (15 + extra byte 5) and a 4-byte match at
	// offset 33, which reaches back into block 1 (linked blocks); then "!".
	lit := "0123456789ABCDEFGHIJ"
	b2 := append([]byte{0xF0, 5}, lit...)
	b2 = append(b2, 33, 0x00, 0x10, '!')

	data := frame(0x40, block(b1, false), block(b2, false), block([]byte("raw"), true))
	got, err := io.ReadAll(newLZ4Reader(bytes.NewReader(data)))
	if err != nil {
		t.Fatal(err)
	}
	want := "abcabcabcabcX" + lit + "abca" + "!" + "raw"
	if string(got) != want {
		t.Fatalf("got %q\nwant %q", got, want)
	}
}

func TestLZ4Corrupt(t *testing.T) {
	bad := frame(0x60, block([]byte{0x05, 'a', 0x09, 0x00}, false)) // offset beyond output
	if _, err := io.ReadAll(newLZ4Reader(bytes.NewReader(bad))); err == nil {
		t.Fatal("expected error")
	}
	if _, err := io.ReadAll(newLZ4Reader(strings.NewReader("not lz4 at all"))); err == nil {
		t.Fatal("expected bad magic error")
	}
}

func TestLZ4PackagesList(t *testing.T) {
	src := "Package: openssl\nArchitecture: amd64\nVersion: 9.9\n"
	data := frame(0x60, block([]byte(src), true))
	installed := map[string]installedPkg{"openssl:amd64": {Name: "openssl", Arch: "amd64", Version: "1.0"}}
	res, errs := computePending(installed, []listFile{{Name: "x_dists_noble-security_main_binary-amd64_Packages.lz4", Security: true}},
		func(listFile) (io.ReadCloser, error) {
			return io.NopCloser(newLZ4Reader(bytes.NewReader(data))), nil
		})
	if len(errs) > 0 || res.Pending != 1 || len(res.Security) != 1 {
		t.Fatalf("res = %+v, errs = %v", res, errs)
	}
}
