package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"unicode"

	psrp "github.com/CloudNativeWorks/go-psrp"
	"github.com/CloudNativeWorks/go-psrp/clixml"
	"golang.org/x/term"
)

// terminalHost answers prompts from the terminal; prompts go to out.
// It is also the console ($Host.UI.RawUI) with the terminal's size.
type terminalHost struct {
	psrp.HostUIBase
	in    io.Reader
	out   io.Writer
	state *psrp.RawUIState
}

func (h *terminalHost) RawUI(context.Context) psrp.RawUIState {
	if h.state == nil {
		w, ht := 120, 50
		if f, ok := h.out.(*os.File); ok {
			if cw, ch, err := term.GetSize(int(f.Fd())); err == nil { //nolint:gosec // a file descriptor fits an int
				w, ht = cw, ch
			}
		}
		size := psrp.Size{Width: int32(w), Height: int32(ht)} //nolint:gosec // terminal sizes are small
		h.state = &psrp.RawUIState{
			ForegroundColor: psrp.ColorGray, BackgroundColor: psrp.ColorBlack, CursorSize: 25,
			BufferSize: psrp.Size{Width: size.Width, Height: 9999}, WindowSize: size,
			MaxWindowSize: size, MaxPhysicalWindowSize: size, WindowTitle: "psrp",
		}
	}
	return *h.state
}

func (h *terminalHost) SetRawUI(_ context.Context, field string, s psrp.RawUIState) {
	h.state = &s
	if field == "WindowTitle" {
		fmt.Fprintf(h.out, "\x1b]0;%s\x07", s.WindowTitle)
	}
}

// ReadKey reads one byte from a terminal in raw mode (one line otherwise).
func (h *terminalHost) ReadKey(_ context.Context, opts psrp.ReadKeyOptions) (psrp.KeyInfo, error) {
	var b [1]byte
	if f, ok := h.in.(*os.File); ok && term.IsTerminal(int(f.Fd())) { //nolint:gosec // as above
		old, err := term.MakeRaw(int(f.Fd())) //nolint:gosec // as above
		if err != nil {
			return psrp.KeyInfo{}, err
		}
		_, err = f.Read(b[:])
		_ = term.Restore(int(f.Fd()), old) //nolint:gosec // as above
		if err != nil {
			return psrp.KeyInfo{}, err
		}
	} else {
		line, err := readLine(h.in)
		if err != nil {
			return psrp.KeyInfo{}, err
		}
		if line != "" {
			b[0] = line[0]
		} else {
			b[0] = '\r'
		}
	}
	if opts&psrp.ReadKeyNoEcho == 0 && b[0] >= ' ' {
		fmt.Fprintf(h.out, "%c", b[0])
	}
	return keyInfo(rune(b[0])), nil
}

// keyInfo maps an ASCII character to a key press: letters and digits use
// their own virtual key code, Enter is 0x0D.
func keyInfo(r rune) psrp.KeyInfo {
	k := psrp.KeyInfo{Character: r, KeyDown: true}
	switch {
	case r == '\r' || r == '\n':
		k.Character, k.VirtualKeyCode = '\r', 0x0D
	case unicode.IsLetter(r) && r < 128:
		k.VirtualKeyCode = unicode.ToUpper(r)
	case r >= '0' && r <= '9', r == ' ':
		k.VirtualKeyCode = r
	}
	return k
}

func (h *terminalHost) FlushInputBuffer(context.Context) {}

func (h *terminalHost) ReadLine(context.Context) (string, error) { return readLine(h.in) }

func (h *terminalHost) ReadLineAsSecureString(context.Context) (clixml.SecureString, error) {
	s, err := readSecret(h.in, h.out, "")
	return clixml.SecureString(s), err
}

func (h *terminalHost) Prompt(_ context.Context, caption, message string, fields []psrp.FieldDescription) (map[string]any, error) {
	if caption != "" {
		fmt.Fprintln(h.out, caption)
	}
	if message != "" {
		fmt.Fprintln(h.out, message)
	}
	out := map[string]any{}
	for _, f := range fields {
		label := f.Name + ": "
		if f.TypeName == "System.Security.SecureString" {
			s, err := readSecret(h.in, h.out, label)
			if err != nil {
				return nil, err
			}
			out[f.Name] = clixml.SecureString(s)
			continue
		}
		fmt.Fprint(h.out, label)
		s, err := readLine(h.in)
		if err != nil {
			return nil, err
		}
		out[f.Name] = s
	}
	return out, nil
}

func (h *terminalHost) PromptForChoice(_ context.Context, caption, message string, choices []psrp.ChoiceDescription, def int) (int, error) {
	if caption != "" {
		fmt.Fprintln(h.out, caption)
	}
	fmt.Fprintln(h.out, message)
	keys := make([]string, len(choices))
	for i, c := range choices {
		keys[i] = hotkey(c.Label, i)
		fmt.Fprintf(h.out, "[%s] %s  ", keys[i], strings.ReplaceAll(c.Label, "&", ""))
	}
	if def >= 0 && def < len(keys) {
		fmt.Fprintf(h.out, "(default %q): ", keys[def])
	}
	for {
		s, err := readLine(h.in)
		if err != nil {
			return 0, err
		}
		s = strings.TrimSpace(s)
		if s == "" && def >= 0 {
			return def, nil
		}
		for i, k := range keys {
			if strings.EqualFold(s, k) {
				return i, nil
			}
		}
		fmt.Fprint(h.out, "? ")
	}
}

// hotkey is the letter after "&" in a choice label, else its number.
func hotkey(label string, i int) string {
	if j := strings.IndexByte(label, '&'); j >= 0 && j+1 < len(label) {
		return strings.ToUpper(label[j+1 : j+2])
	}
	return strconv.Itoa(i)
}

func (h *terminalHost) PromptForCredential(_ context.Context, caption, message, user, _ string) (*psrp.Credential, error) {
	fmt.Fprintln(h.out, caption)
	fmt.Fprintln(h.out, message)
	if user == "" {
		fmt.Fprint(h.out, "User: ")
		var err error
		if user, err = readLine(h.in); err != nil {
			return nil, err
		}
	}
	p, err := readSecret(h.in, h.out, "Password for "+user+": ")
	if err != nil {
		return nil, err
	}
	return &psrp.Credential{UserName: user, Password: clixml.SecureString(p)}, nil
}

func (h *terminalHost) Write(_ context.Context, w psrp.HostWrite) {
	switch w.Kind {
	case psrp.HostWriteText:
		fmt.Fprint(h.out, w.Text)
	case psrp.HostWriteError:
		fmt.Fprintln(h.out, "ERROR:", w.Text)
	case psrp.HostWriteWarning:
		fmt.Fprintln(h.out, "WARNING:", w.Text)
	case psrp.HostWriteVerbose:
		fmt.Fprintln(h.out, "VERBOSE:", w.Text)
	case psrp.HostWriteDebug:
		fmt.Fprintln(h.out, "DEBUG:", w.Text)
	default:
		fmt.Fprintln(h.out, w.Text)
	}
}
