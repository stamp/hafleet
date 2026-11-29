package apt

import (
	"bufio"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
)

// A minimal streaming decoder for the LZ4 frame format, used for apt
// indexes stored with Acquire::GzipIndexes / lz4 compression (the default
// in Ubuntu container images). Checksums are skipped, not verified.

const (
	lz4Magic         = 0x184D2204
	lz4SkippableMask = 0xFFFFFFF0
	lz4SkippableBase = 0x184D2A50
	lz4Window        = 64 << 10
)

var errLZ4Corrupt = errors.New("lz4: corrupt input")

type lz4Reader struct {
	r        *bufio.Reader
	hist     []byte // last lz4Window bytes of output plus the current block
	out      []byte // decoded bytes not yet returned
	blockSum bool
	contSum  bool
	inFrame  bool
	maxBlock int
	err      error
}

func newLZ4Reader(r io.Reader) io.Reader {
	return &lz4Reader{r: bufio.NewReaderSize(r, 256<<10)}
}

func (z *lz4Reader) Read(p []byte) (int, error) {
	for len(z.out) == 0 {
		if z.err != nil {
			return 0, z.err
		}
		z.err = z.next()
	}
	n := copy(p, z.out)
	z.out = z.out[n:]
	return n, nil
}

func (z *lz4Reader) u32() (uint32, error) {
	var b [4]byte
	if _, err := io.ReadFull(z.r, b[:]); err != nil {
		return 0, err
	}
	return binary.LittleEndian.Uint32(b[:]), nil
}

// next decodes the next block, starting a new frame if needed.
func (z *lz4Reader) next() error {
	if !z.inFrame {
		magic, err := z.u32()
		if err != nil {
			if errors.Is(err, io.EOF) {
				return io.EOF
			}
			return err
		}
		if magic&lz4SkippableMask == lz4SkippableBase {
			size, err := z.u32()
			if err != nil {
				return err
			}
			_, err = z.r.Discard(int(size))
			return err
		}
		if magic != lz4Magic {
			return fmt.Errorf("lz4: bad magic %#x", magic)
		}
		var hdr [2]byte
		if _, err := io.ReadFull(z.r, hdr[:]); err != nil {
			return err
		}
		flg, bd := hdr[0], hdr[1]
		if flg>>6 != 1 {
			return errors.New("lz4: unsupported frame version")
		}
		z.blockSum = flg&0x10 != 0
		z.contSum = flg&0x04 != 0
		skip := 1 // header checksum
		if flg&0x08 != 0 {
			skip += 8 // content size
		}
		if flg&0x01 != 0 {
			skip += 4 // dictionary id
		}
		if _, err := z.r.Discard(skip); err != nil {
			return err
		}
		switch (bd >> 4) & 7 {
		case 4:
			z.maxBlock = 64 << 10
		case 5:
			z.maxBlock = 256 << 10
		case 6:
			z.maxBlock = 1 << 20
		case 7:
			z.maxBlock = 4 << 20
		default:
			return errors.New("lz4: bad block size")
		}
		z.hist = z.hist[:0]
		z.inFrame = true
	}

	size, err := z.u32()
	if err != nil {
		return err
	}
	if size == 0 { // end mark
		z.inFrame = false
		if z.contSum {
			if _, err := z.r.Discard(4); err != nil {
				return err
			}
		}
		return nil
	}
	uncompressed := size&0x80000000 != 0
	size &= 0x7FFFFFFF
	if int(size) > z.maxBlock {
		return errLZ4Corrupt
	}
	block := make([]byte, size)
	if _, err := io.ReadFull(z.r, block); err != nil {
		return err
	}
	if z.blockSum {
		if _, err := z.r.Discard(4); err != nil {
			return err
		}
	}

	// Keep at most one window of history before decoding the block.
	if len(z.hist) > lz4Window {
		z.hist = append(z.hist[:0], z.hist[len(z.hist)-lz4Window:]...)
	}
	start := len(z.hist)
	if uncompressed {
		z.hist = append(z.hist, block...)
	} else if z.hist, err = lz4DecodeBlock(block, z.hist); err != nil {
		return err
	}
	z.out = z.hist[start:]
	return nil
}

// lz4DecodeBlock appends the decoded block to dst, which holds the history
// that matches may refer back into.
func lz4DecodeBlock(src, dst []byte) ([]byte, error) {
	for i := 0; i < len(src); {
		token := src[i]
		i++
		lit := int(token >> 4)
		if lit == 15 {
			for {
				if i >= len(src) {
					return nil, errLZ4Corrupt
				}
				b := src[i]
				i++
				lit += int(b)
				if b != 255 {
					break
				}
			}
		}
		if i+lit > len(src) {
			return nil, errLZ4Corrupt
		}
		dst = append(dst, src[i:i+lit]...)
		i += lit
		if i == len(src) {
			break // the last sequence has only literals
		}
		if i+2 > len(src) {
			return nil, errLZ4Corrupt
		}
		offset := int(src[i]) | int(src[i+1])<<8
		i += 2
		if offset == 0 || offset > len(dst) {
			return nil, errLZ4Corrupt
		}
		mlen := int(token & 15)
		if mlen == 15 {
			for {
				if i >= len(src) {
					return nil, errLZ4Corrupt
				}
				b := src[i]
				i++
				mlen += int(b)
				if b != 255 {
					break
				}
			}
		}
		mlen += 4
		pos := len(dst) - offset
		for k := 0; k < mlen; k++ { // byte by byte: matches may overlap
			dst = append(dst, dst[pos+k])
		}
	}
	return dst, nil
}
