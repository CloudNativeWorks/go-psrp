package psrp

import (
	"context"
	"fmt"
	"strings"
	"testing"
	"time"
)

type rawHost struct {
	recordingHost
	state RawUIState
	sets  []string
}

func (h *rawHost) RawUI(context.Context) RawUIState {
	h.note("RawUI")
	return h.state
}

func (h *rawHost) SetRawUI(_ context.Context, field string, s RawUIState) {
	h.mu.Lock()
	h.sets = append(h.sets, field)
	h.state = s
	h.mu.Unlock()
}

func (h *rawHost) ReadKey(_ context.Context, o ReadKeyOptions) (KeyInfo, error) {
	h.note("ReadKey %d", o)
	return KeyInfo{VirtualKeyCode: 0x41, Character: 'a', KeyDown: true}, nil
}

func (h *rawHost) KeyAvailable(context.Context) (bool, error) {
	h.note("KeyAvailable")
	return true, nil
}

func (h *rawHost) FlushInputBuffer(context.Context) { h.note("FlushInputBuffer") }

func TestLiveRawUI(t *testing.T) {
	cfg := liveConfig(t)
	h := &rawHost{state: RawUIState{
		ForegroundColor: ColorGray, BackgroundColor: ColorBlack,
		CursorPosition: Coordinates{3, 4}, CursorSize: 25,
		BufferSize: Size{120, 3000}, WindowSize: Size{120, 50},
		MaxWindowSize: Size{120, 60}, MaxPhysicalWindowSize: Size{200, 80},
		WindowTitle: "go-psrp",
	}}
	cfg.HostUI = h
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
	defer cancel()
	pool, err := Open(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close(ctx)
	run := func(t *testing.T, script string) (string, []string, []string) {
		t.Helper()
		h.mu.Lock()
		h.calls, h.sets = nil, nil
		h.mu.Unlock()
		res, err := pool.PowerShell().AddScript(script).Invoke(ctx)
		if err != nil {
			t.Fatal(err)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		var calls []string
		for _, c := range h.calls {
			if c != "RawUI" {
				calls = append(calls, c)
			}
		}
		return fmt.Sprint(res.Output...), calls, h.sets
	}
	t.Run("read", func(t *testing.T) {
		out, calls, _ := run(t, `$r = $host.UI.RawUI; "$($r.ForegroundColor) $($r.BackgroundColor) $($r.CursorPosition) $($r.CursorSize) $($r.BufferSize) $($r.WindowSize) $($r.MaxWindowSize) $($r.MaxPhysicalWindowSize) $($r.WindowTitle)"`)
		if out != "Gray Black 3,4 25 120,3000 120,50 120,60 200,80 go-psrp" || len(calls) != 0 {
			t.Fatalf("%q %q", out, calls)
		}
	})
	t.Run("set", func(t *testing.T) {
		_, _, sets := run(t, `$host.UI.RawUI.ForegroundColor = 'Red'; $host.UI.RawUI.WindowTitle = 'changed'; $host.UI.RawUI.CursorPosition = New-Object Management.Automation.Host.Coordinates 7, 8; $host.UI.RawUI.WindowSize = New-Object Management.Automation.Host.Size 100, 40`)
		if strings.Join(sets, ",") != "ForegroundColor,WindowTitle,CursorPosition,WindowSize" {
			t.Fatalf("sets %q", sets)
		}
		h.mu.Lock()
		s := h.state
		h.mu.Unlock()
		if s.ForegroundColor != ColorRed || s.WindowTitle != "changed" || s.CursorPosition != (Coordinates{7, 8}) || s.WindowSize != (Size{100, 40}) {
			t.Fatalf("state %+v", s)
		}
		out, _, _ := run(t, `$r = $host.UI.RawUI; "$($r.ForegroundColor) $($r.WindowTitle) $($r.CursorPosition) $($r.WindowSize)"`)
		if out != "Red changed 7,8 100,40" {
			t.Fatalf("read back %q", out)
		}
	})
	t.Run("read-key", func(t *testing.T) {
		out, calls, _ := run(t, `$k = $host.UI.RawUI.ReadKey('NoEcho,IncludeKeyDown'); "$($k.VirtualKeyCode) $($k.Character) $($k.KeyDown)"; $host.UI.RawUI.FlushInputBuffer()`)
		if out != "65 a True" || strings.Join(calls, ",") != "ReadKey 6,FlushInputBuffer" {
			t.Fatalf("%q %q", out, calls)
		}
	})
}
