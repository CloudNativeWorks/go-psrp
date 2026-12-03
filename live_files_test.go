package psrp

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"testing"
	"time"
)

type failingReader struct {
	r io.Reader
	n int
}

func (f *failingReader) Read(p []byte) (int, error) {
	if f.n <= 0 {
		return 0, errors.New("source broke")
	}
	if len(p) > f.n {
		p = p[:f.n]
	}
	n, err := f.r.Read(p)
	f.n -= n
	return n, err
}

func TestLiveCopyFetch(t *testing.T) {
	cfg := liveConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(ctx)
	const path = `C:\Users\Public\go-psrp-copy-test.bin`
	defer pool.PowerShell().AddScript(`Remove-Item -LiteralPath '` + path + `' -Force -ErrorAction SilentlyContinue`).Invoke(context.WithoutCancel(ctx))

	data := make([]byte, 5<<20+123)
	_, _ = rand.Read(data)
	start := time.Now()
	n, err := pool.CopyFile(ctx, bytes.NewReader(data), path)
	if err != nil || n != int64(len(data)) {
		t.Fatalf("copy: %d %v", n, err)
	}
	up := time.Since(start)
	var back bytes.Buffer
	start = time.Now()
	n, err = pool.FetchFile(ctx, path, &back)
	if err != nil || n != int64(len(data)) || !bytes.Equal(back.Bytes(), data) {
		t.Fatalf("fetch: %d %v", n, err)
	}
	t.Logf("5 MiB: copy %v, fetch %v", up, time.Since(start))

	// A broken source leaves the existing file as it was and no
	// temporary file behind.
	if _, err := pool.CopyFile(ctx, &failingReader{r: bytes.NewReader(make([]byte, 3<<20)), n: 2<<20 + 5}, path); err == nil {
		t.Fatal("a broken source copied")
	}
	back.Reset()
	if _, err := pool.FetchFile(ctx, path, &back); err != nil || !bytes.Equal(back.Bytes(), data) {
		t.Fatalf("the earlier file changed: %v", err)
	}
	res, err := pool.PowerShell().AddScript(`@(Get-ChildItem -Force -LiteralPath C:\Users\Public -Filter '.go-psrp-copy-test.bin.*').Count`).Invoke(ctx)
	if err != nil || res.Output[0] != int32(0) {
		t.Fatalf("temporary files left: %v %v", res.Output, err)
	}

	// Replace with an empty file.
	if n, err := pool.CopyFile(ctx, bytes.NewReader(nil), path); err != nil || n != 0 {
		t.Fatalf("empty: %d %v", n, err)
	}
	back.Reset()
	if n, err := pool.FetchFile(ctx, path, &back); err != nil || n != 0 {
		t.Fatalf("empty fetch: %d %v", n, err)
	}
	if _, err := pool.FetchFile(ctx, `C:\Users\Public\no-such-file.go-psrp`, io.Discard); err == nil {
		t.Fatal("fetched a missing file")
	}
}
