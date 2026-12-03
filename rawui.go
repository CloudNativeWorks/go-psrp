package psrp

import (
	"context"
	"fmt"

	"github.com/CloudNativeWorks/go-psrp/clixml"
)

// HostRawUI is the console part of a host ($Host.UI.RawUI). When the
// value in Config.HostUI also implements HostRawUI, the server is told
// the host has a console: commands can read and change its colors,
// cursor, window and title, and read single keys (ReadKey, "press any
// key"). Without it those commands fail.
type HostRawUI interface {
	// RawUI returns the console's state. It is sent when the pool opens
	// and with every pipeline; the server answers reads of $Host.UI.RawUI
	// from it without calling back.
	RawUI(ctx context.Context) RawUIState
	// SetRawUI is called after a command set a property; field names it
	// ("ForegroundColor", "CursorPosition", "WindowTitle", ...) and
	// state holds the new value.
	SetRawUI(ctx context.Context, field string, state RawUIState)
	// ReadKey waits for one key press.
	ReadKey(ctx context.Context, options ReadKeyOptions) (KeyInfo, error)
	// FlushInputBuffer drops waiting key presses.
	FlushInputBuffer(ctx context.Context)
}

// ConsoleColor is a System.ConsoleColor value.
type ConsoleColor = int32

// Console colors.
const (
	ColorBlack ConsoleColor = iota
	ColorDarkBlue
	ColorDarkGreen
	ColorDarkCyan
	ColorDarkRed
	ColorDarkMagenta
	ColorDarkYellow
	ColorGray
	ColorDarkGray
	ColorBlue
	ColorGreen
	ColorCyan
	ColorRed
	ColorMagenta
	ColorYellow
	ColorWhite
)

var consoleColorNames = []string{"Black", "DarkBlue", "DarkGreen", "DarkCyan", "DarkRed", "DarkMagenta",
	"DarkYellow", "Gray", "DarkGray", "Blue", "Green", "Cyan", "Red", "Magenta", "Yellow", "White"}

// Coordinates is a position in the screen buffer.
type Coordinates struct{ X, Y int32 }

// Size is a width and height in character cells.
type Size struct{ Width, Height int32 }

// RawUIState is the state of a host console.
type RawUIState struct {
	ForegroundColor, BackgroundColor ConsoleColor
	CursorPosition, WindowPosition   Coordinates
	// CursorSize is the cursor height in percent of a cell (0-100).
	CursorSize                           int32
	BufferSize, WindowSize               Size
	MaxWindowSize, MaxPhysicalWindowSize Size
	WindowTitle                          string
}

// ReadKeyOptions are System.Management.Automation.Host.ReadKeyOptions flags.
type ReadKeyOptions int32

// ReadKey options.
const (
	ReadKeyAllowCtrlC     ReadKeyOptions = 1
	ReadKeyNoEcho         ReadKeyOptions = 2
	ReadKeyIncludeKeyDown ReadKeyOptions = 4
	ReadKeyIncludeKeyUp   ReadKeyOptions = 8
)

// KeyInfo is one key press.
type KeyInfo struct {
	VirtualKeyCode int32
	Character      rune
	// ControlKeyState holds System.Management.Automation.Host.ControlKeyStates flags.
	ControlKeyState int32
	KeyDown         bool
}

// Raw UI host method identifiers (MS-PSRP 2.2.3.17).
const (
	hmGetForegroundColor       = 27
	hmSetForegroundColor       = 28
	hmGetBackgroundColor       = 29
	hmSetBackgroundColor       = 30
	hmGetCursorPosition        = 31
	hmSetCursorPosition        = 32
	hmGetWindowPosition        = 33
	hmSetWindowPosition        = 34
	hmGetCursorSize            = 35
	hmSetCursorSize            = 36
	hmGetBufferSize            = 37
	hmSetBufferSize            = 38
	hmGetWindowSize            = 39
	hmSetWindowSize            = 40
	hmGetWindowTitle           = 41
	hmSetWindowTitle           = 42
	hmGetMaxWindowSize         = 43
	hmGetMaxPhysicalWindowSize = 44
	hmGetKeyAvailable          = 45
	hmReadKey                  = 46
	hmFlushInputBuffer         = 47
	hmSetBufferContents1       = 48
	hmSetBufferContents2       = 49
	hmGetBufferContents        = 50
	hmScrollBufferContents     = 51
)

func init() {
	for id, name := range map[int32]string{
		hmGetForegroundColor: "GetForegroundColor", hmSetForegroundColor: "SetForegroundColor",
		hmGetBackgroundColor: "GetBackgroundColor", hmSetBackgroundColor: "SetBackgroundColor",
		hmGetCursorPosition: "GetCursorPosition", hmSetCursorPosition: "SetCursorPosition",
		hmGetWindowPosition: "GetWindowPosition", hmSetWindowPosition: "SetWindowPosition",
		hmGetCursorSize: "GetCursorSize", hmSetCursorSize: "SetCursorSize",
		hmGetBufferSize: "GetBufferSize", hmSetBufferSize: "SetBufferSize",
		hmGetWindowSize: "GetWindowSize", hmSetWindowSize: "SetWindowSize",
		hmGetWindowTitle: "GetWindowTitle", hmSetWindowTitle: "SetWindowTitle",
		hmGetMaxWindowSize: "GetMaxWindowSize", hmGetMaxPhysicalWindowSize: "GetMaxPhysicalWindowSize",
		hmGetKeyAvailable: "GetKeyAvailable", hmReadKey: "ReadKey", hmFlushInputBuffer: "FlushInputBuffer",
		hmSetBufferContents1: "SetBufferContents1", hmSetBufferContents2: "SetBufferContents2",
		hmGetBufferContents: "GetBufferContents", hmScrollBufferContents: "ScrollBufferContents",
	} {
		hostMethodNames[id] = name
	}
}

// rawUI returns the raw UI of the configured host, if it has one.
func (c *Config) rawUI() HostRawUI {
	r, _ := c.HostUI.(HostRawUI)
	return r
}

// rawState is the console state to declare, nil without a console.
func (p *RunspacePool) rawState(ctx context.Context) *RawUIState {
	r := p.cfg.rawUI()
	if r == nil {
		return nil
	}
	s := r.RawUI(ctx)
	return &s
}

// hostDefaultData is the _hostDefaultData of HostInfo (MS-PSRP 2.2.3.13):
// the console state, keyed by property number.
func hostDefaultData(s RawUIState) *clixml.Object {
	val := func(typ string, v any) *clixml.Object {
		return &clixml.Object{Extended: []clixml.Property{{Name: "T", Value: typ}, {Name: "V", Value: v}}}
	}
	coords := func(c Coordinates) *clixml.Object {
		return val("System.Management.Automation.Host.Coordinates", &clixml.Object{Extended: []clixml.Property{{Name: "x", Value: c.X}, {Name: "y", Value: c.Y}}})
	}
	size := func(z Size) *clixml.Object {
		return val("System.Management.Automation.Host.Size", &clixml.Object{Extended: []clixml.Property{{Name: "width", Value: z.Width}, {Name: "height", Value: z.Height}}})
	}
	entries := []any{
		val("System.ConsoleColor", s.ForegroundColor),
		val("System.ConsoleColor", s.BackgroundColor),
		coords(s.CursorPosition),
		coords(s.WindowPosition),
		val("System.Int32", s.CursorSize),
		size(s.BufferSize),
		size(s.WindowSize),
		size(s.MaxWindowSize),
		size(s.MaxPhysicalWindowSize),
		val("System.String", s.WindowTitle),
	}
	dict := &clixml.Object{IsDict: true, TypeNames: []string{"System.Collections.Hashtable", "System.Object"}}
	for i, e := range entries {
		dict.Dict = append(dict.Dict, clixml.Entry{Key: int32(i), Value: e})
	}
	return &clixml.Object{Extended: []clixml.Property{{Name: "data", Value: dict}}}
}

func consoleColor(c ConsoleColor) *clixml.Object {
	name := fmt.Sprint(c)
	if c >= 0 && int(c) < len(consoleColorNames) {
		name = consoleColorNames[c]
	}
	return clixml.Enum("System.ConsoleColor", name, c)
}

func coordinatesObject(c Coordinates) *clixml.Object {
	return &clixml.Object{
		TypeNames: []string{"System.Management.Automation.Host.Coordinates", "System.ValueType", "System.Object"},
		Extended:  []clixml.Property{{Name: "X", Value: c.X}, {Name: "Y", Value: c.Y}},
	}
}

func sizeObject(s Size) *clixml.Object {
	return &clixml.Object{
		TypeNames: []string{"System.Management.Automation.Host.Size", "System.ValueType", "System.Object"},
		Extended:  []clixml.Property{{Name: "Width", Value: s.Width}, {Name: "Height", Value: s.Height}},
	}
}

func propI32(v any, name string) int32 {
	o, _ := v.(*clixml.Object)
	n, _ := o.Property(name)
	switch x := n.(type) {
	case int32:
		return x
	case *clixml.Object:
		i, _ := x.Value.(int32)
		return i
	}
	return 0
}

func anyI32(v any) int32 {
	switch x := v.(type) {
	case int32:
		return x
	case *clixml.Object:
		n, _ := x.Value.(int32)
		return n
	}
	return 0
}

// runRawUIMethod answers methods 27 to 51.
func (p *RunspacePool) runRawUIMethod(ctx context.Context, mi int32, params []any) (ret any, hasReturn bool, err error) {
	r := p.cfg.rawUI()
	if r == nil {
		return nil, true, fmt.Errorf("the host has no console (%s)", hostMethodNames[mi])
	}
	arg := func(i int) any {
		if i < len(params) {
			return params[i]
		}
		return nil
	}
	set := func(field string, apply func(*RawUIState)) (any, bool, error) {
		s := r.RawUI(ctx)
		apply(&s)
		r.SetRawUI(ctx, field, s)
		return nil, false, nil
	}
	switch mi {
	case hmGetForegroundColor:
		return consoleColor(r.RawUI(ctx).ForegroundColor), true, nil
	case hmGetBackgroundColor:
		return consoleColor(r.RawUI(ctx).BackgroundColor), true, nil
	case hmGetCursorPosition:
		return coordinatesObject(r.RawUI(ctx).CursorPosition), true, nil
	case hmGetWindowPosition:
		return coordinatesObject(r.RawUI(ctx).WindowPosition), true, nil
	case hmGetCursorSize:
		return r.RawUI(ctx).CursorSize, true, nil
	case hmGetBufferSize:
		return sizeObject(r.RawUI(ctx).BufferSize), true, nil
	case hmGetWindowSize:
		return sizeObject(r.RawUI(ctx).WindowSize), true, nil
	case hmGetWindowTitle:
		return r.RawUI(ctx).WindowTitle, true, nil
	case hmGetMaxWindowSize:
		return sizeObject(r.RawUI(ctx).MaxWindowSize), true, nil
	case hmGetMaxPhysicalWindowSize:
		return sizeObject(r.RawUI(ctx).MaxPhysicalWindowSize), true, nil
	case hmSetForegroundColor:
		return set("ForegroundColor", func(s *RawUIState) { s.ForegroundColor = anyI32(arg(0)) })
	case hmSetBackgroundColor:
		return set("BackgroundColor", func(s *RawUIState) { s.BackgroundColor = anyI32(arg(0)) })
	case hmSetCursorPosition:
		return set("CursorPosition", func(s *RawUIState) { s.CursorPosition = Coordinates{propI32(arg(0), "x"), propI32(arg(0), "y")} })
	case hmSetWindowPosition:
		return set("WindowPosition", func(s *RawUIState) { s.WindowPosition = Coordinates{propI32(arg(0), "x"), propI32(arg(0), "y")} })
	case hmSetCursorSize:
		return set("CursorSize", func(s *RawUIState) { s.CursorSize = anyI32(arg(0)) })
	case hmSetBufferSize:
		return set("BufferSize", func(s *RawUIState) { s.BufferSize = Size{propI32(arg(0), "width"), propI32(arg(0), "height")} })
	case hmSetWindowSize:
		return set("WindowSize", func(s *RawUIState) { s.WindowSize = Size{propI32(arg(0), "width"), propI32(arg(0), "height")} })
	case hmSetWindowTitle:
		title, _ := arg(0).(string)
		return set("WindowTitle", func(s *RawUIState) { s.WindowTitle = title })
	case hmGetKeyAvailable:
		return false, true, nil // PowerShell 5.1 answers KeyAvailable itself
	case hmReadKey:
		opts := ReadKeyOptions(anyI32(arg(0)))
		if opts == 0 {
			opts = ReadKeyIncludeKeyDown
		}
		k, err := r.ReadKey(ctx, opts)
		if err != nil {
			return nil, true, err
		}
		return &clixml.Object{
			TypeNames: []string{"System.Management.Automation.Host.KeyInfo", "System.ValueType", "System.Object"},
			Extended: []clixml.Property{
				{Name: "virtualKeyCode", Value: k.VirtualKeyCode},
				{Name: "character", Value: clixml.Char(k.Character)},
				{Name: "controlKeyState", Value: k.ControlKeyState},
				{Name: "keyDown", Value: k.KeyDown},
			},
		}, true, nil
	case hmFlushInputBuffer:
		r.FlushInputBuffer(ctx)
		return nil, false, nil
	case hmSetBufferContents1, hmSetBufferContents2, hmScrollBufferContents:
		return nil, false, nil // the screen buffer is not modelled
	default: // GetBufferContents
		return nil, true, fmt.Errorf("reading the screen buffer is not supported")
	}
}
