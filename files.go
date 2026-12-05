package psrp

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"strings"
)

// ErrScriptsNotAllowed reports an endpoint that runs no scripts or limits
// them (a JEA endpoint in NoLanguage mode, or ConstrainedLanguage):
// CopyFile and FetchFile run a script and need a FullLanguage endpoint.
var ErrScriptsNotAllowed = errors.New("the endpoint does not allow the script file transfer runs (JEA or ConstrainedLanguage; it needs FullLanguage)")

// languageHint adds ErrScriptsNotAllowed to a refusal of the language mode.
func languageHint(err error) error {
	var pe *PipelineError
	if errors.As(err, &pe) && pe.Record != nil {
		id := pe.Record.FullyQualifiedErrorID
		if id == "ScriptsNotAllowed" || strings.Contains(id, "ConstrainedLanguage") {
			// The script is the client's own: the AddScript advice the
			// pipeline error carries does not apply.
			return fmt.Errorf("%w: %w", ErrScriptsNotAllowed, &PipelineError{Record: pe.Record})
		}
	}
	return err
}

// fileChunk is the size of one piece of a copied file: one input or
// output object, well below the server's MaximumReceivedObjectSizeMB.
const fileChunk = 1 << 20

// copyScript writes the byte[] pieces it receives to a temporary file
// beside the target, checks the SHA-256 the client sends last and only
// then moves the file into place.
const copyScript = `param([string]$Path, [string]$Suffix)
begin {
	$ErrorActionPreference = 'Stop'
	$dest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
	$tmp = Join-Path ([IO.Path]::GetDirectoryName($dest)) ('.' + [IO.Path]::GetFileName($dest) + '.' + $Suffix + '.tmp')
	$fs = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::Delete)
	$sha = [Security.Cryptography.SHA256]::Create()
	$expected = $null
	$size = [long]0
}
process {
	if ($_ -is [byte[]]) {
		$fs.Write($_, 0, $_.Length)
		[void]$sha.TransformBlock($_, 0, $_.Length, $null, 0)
		$size += $_.Length
	} else {
		$expected = [string]$_
	}
}
end {
	$fs.Dispose()
	[void]$sha.TransformFinalBlock([byte[]]@(), 0, 0)
	$got = -join ($sha.Hash | ForEach-Object { $_.ToString('x2') })
	if ($got -ne $expected) {
		Remove-Item -LiteralPath $tmp -Force
		throw "go-psrp: the copy of $dest arrived damaged (SHA-256 $got, sent $expected)"
	}
	Move-Item -LiteralPath $tmp -Destination $dest -Force
	$size
}`

// copyCleanupScript removes the temporary file of a copy that did not
// finish.
const copyCleanupScript = `param([string]$Path, [string]$Suffix)
$dest = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
$tmp = Join-Path ([IO.Path]::GetDirectoryName($dest)) ('.' + [IO.Path]::GetFileName($dest) + '.' + $Suffix + '.tmp')
Remove-Item -LiteralPath $tmp -Force -ErrorAction SilentlyContinue`

// fetchScript sends the file in byte[] pieces, then its SHA-256.
const fetchScript = `param([string]$Path, [int]$Chunk)
$ErrorActionPreference = 'Stop'
$src = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
$fs = [IO.File]::Open($src, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::ReadWrite)
try {
	$sha = [Security.Cryptography.SHA256]::Create()
	$buf = New-Object byte[] $Chunk
	while (($n = $fs.Read($buf, 0, $buf.Length)) -gt 0) {
		$out = New-Object byte[] $n
		[Array]::Copy($buf, $out, $n)
		[void]$sha.TransformBlock($out, 0, $n, $null, 0)
		Write-Output -NoEnumerate $out
	}
	[void]$sha.TransformFinalBlock([byte[]]@(), 0, 0)
	'sha256:' + (-join ($sha.Hash | ForEach-Object { $_.ToString('x2') }))
} finally {
	$fs.Dispose()
}`

// CopyFile copies everything r yields to path on the server and returns
// the number of bytes written. The file is written beside the target
// under a temporary name, checked with SHA-256 and only then moved over
// path, so a broken copy never replaces an existing file. It runs a
// script, so the endpoint must allow scripts (not JEA).
func (p *RunspacePool) CopyFile(ctx context.Context, r io.Reader, path string) (int64, error) {
	var sfx [12]byte
	_, _ = rand.Read(sfx[:])
	suffix := "gopsrp" + hex.EncodeToString(sfx[:])
	pl, err := p.PowerShell().AddScript(copyScript).AddParameter("Path", path).AddParameter("Suffix", suffix).StartWithInput(ctx)
	if err != nil {
		return 0, err
	}
	type result struct {
		res *Result
		err error
	}
	done := make(chan result, 1)
	rctx, cancel := context.WithCancel(ctx)
	defer cancel()
	// The wait is not tied to ctx: a copy whose input was all sent may
	// already be in place, and its result tells. A cancelled copy is
	// stopped below, which ends the wait.
	go func() { res, err := pl.Wait(context.WithoutCancel(rctx)); done <- result{res, err} }()

	sum := sha256.New()
	werr := copyPieces(ctx, pl, r, sum)
	if werr == nil {
		werr = pl.input(ctx, []any{hex.EncodeToString(sum.Sum(nil))}, true)
	}
	if werr != nil {
		_ = pl.Stop(context.WithoutCancel(ctx))
	}
	out := <-done
	if out.err == nil {
		// The script ended normally: every piece and the hash arrived and
		// the file is in place, even when the answer to the last send was
		// lost (werr).
		if n, ok := copiedSize(out.res); ok {
			return n, nil
		}
	}
	if werr != nil || out.err != nil {
		p.cleanupCopy(context.WithoutCancel(ctx), path, suffix)
		if out.err != nil && (werr == nil || !errors.Is(out.err, ErrStopped)) {
			return 0, fmt.Errorf("psrp: copy to %s: %w", path, languageHint(out.err))
		}
		return 0, fmt.Errorf("psrp: copy to %s: %w", path, werr)
	}
	return 0, fmt.Errorf("psrp: copy to %s: unexpected result %v", path, out.res.Output)
}

// copiedSize reads the byte count the copy script ends with.
func copiedSize(res *Result) (int64, bool) {
	if res == nil || len(res.Output) == 0 {
		return 0, false
	}
	switch n := res.Output[len(res.Output)-1].(type) {
	case int64:
		return n, true
	case int32:
		return int64(n), true
	}
	return 0, false
}

func copyPieces(ctx context.Context, pl *Pipeline, r io.Reader, sum hash.Hash) error {
	for {
		buf := make([]byte, fileChunk)
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			sum.Write(buf[:n])
			if werr := pl.Write(ctx, buf[:n]); werr != nil {
				return werr
			}
		}
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("reading the source: %w", err)
		}
	}
}

func (p *RunspacePool) cleanupCopy(ctx context.Context, path, suffix string) {
	ctx, cancel := requestContext(ctx, p.cfg.RequestTimeout)
	defer cancel()
	if _, err := p.PowerShell().AddScript(copyCleanupScript).AddParameter("Path", path).AddParameter("Suffix", suffix).Invoke(ctx); err != nil {
		p.log.Debug("removing the temporary file of a failed copy", "path", path, "err", err)
	}
}

// FetchFile copies path on the server to w and returns the number of
// bytes. The pieces are checked against the file's SHA-256 at the end;
// on a mismatch FetchFile fails (w has already received the data). It
// runs a script, so the endpoint must allow scripts (not JEA).
func (p *RunspacePool) FetchFile(ctx context.Context, path string, w io.Writer) (int64, error) {
	sum := sha256.New()
	var n int64
	var want string
	for ev, err := range p.PowerShell().AddScript(fetchScript).AddParameter("Path", path).AddParameter("Chunk", int32(fileChunk)).Events(ctx) {
		if err != nil {
			return n, fmt.Errorf("psrp: fetch %s: %w", path, languageHint(err))
		}
		switch ev.Stream {
		case StreamOutput:
			switch v := ev.Value.(type) {
			case []byte:
				sum.Write(v)
				if _, err := w.Write(v); err != nil {
					return n, fmt.Errorf("psrp: fetch %s: %w", path, err)
				}
				n += int64(len(v))
			case string:
				want = strings.TrimPrefix(v, "sha256:")
			default:
				return n, fmt.Errorf("psrp: fetch %s: unexpected output %T", path, v)
			}
		case StreamError:
			return n, fmt.Errorf("psrp: fetch %s: %w", path, ev.Value.(*ErrorRecord))
		}
	}
	if got := hex.EncodeToString(sum.Sum(nil)); got != want {
		return n, fmt.Errorf("psrp: fetch %s: the data arrived damaged (SHA-256 %s, the server's %s)", path, got, want)
	}
	return n, nil
}
