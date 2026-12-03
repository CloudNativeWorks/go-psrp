package main

import (
	"context"
	"fmt"
	"io"
	"strconv"
	"strings"

	psrp "github.com/CloudNativeWorks/go-psrp"
	"github.com/CloudNativeWorks/go-psrp/clixml"
)

// terminalHost answers prompts from the terminal; prompts go to out.
type terminalHost struct {
	psrp.HostUIBase
	in  io.Reader
	out io.Writer
}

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
