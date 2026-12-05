package psrp

import (
	"context"
	"errors"
	"fmt"

	"github.com/CloudNativeWorks/go-psrp/clixml"
	"github.com/CloudNativeWorks/go-psrp/internal/psrpmsg"
)

// HostUI answers the calls a command makes to its host: Read-Host,
// confirmation and choice prompts, Get-Credential, and text written with
// $Host.UI. Set Config.HostUI to one; without it the server is told there
// is no host and such commands fail instead of waiting.
//
// Embed HostUIBase to implement only the methods you need. The methods are
// called from the goroutine that runs the pipeline; ctx ends with the
// pipeline's context.
type HostUI interface {
	// ReadLine answers Read-Host.
	ReadLine(ctx context.Context) (string, error)
	// ReadLineAsSecureString answers Read-Host -AsSecureString.
	ReadLineAsSecureString(ctx context.Context) (clixml.SecureString, error)
	// Prompt asks for the values of several fields (mandatory parameters
	// left out, Read-Host -Prompt). The result maps field names to values.
	Prompt(ctx context.Context, caption, message string, fields []FieldDescription) (map[string]any, error)
	// PromptForChoice answers $Host.UI.PromptForChoice and the
	// confirmation of commands run with -Confirm. It returns the index of
	// the chosen item.
	PromptForChoice(ctx context.Context, caption, message string, choices []ChoiceDescription, defaultChoice int) (int, error)
	// PromptForCredential answers Get-Credential.
	PromptForCredential(ctx context.Context, caption, message, userName, targetName string) (*Credential, error)
	// Write receives text written to the host: $Host.UI.Write* calls, and
	// also, because the server's runtime echoes them to its host, the
	// warning, verbose and debug messages and Write-Host text the command
	// writes (which arrive on their streams as well).
	Write(ctx context.Context, w HostWrite)
	// WriteProgress receives progress sent to the host.
	WriteProgress(ctx context.Context, sourceID int64, r *ProgressRecord)
}

// HostWriteKind says which host method wrote the text.
type HostWriteKind int

// Kinds of host output.
const (
	HostWriteText    HostWriteKind = iota // Write, no line end
	HostWriteLine                         // WriteLine
	HostWriteError                        // WriteErrorLine
	HostWriteDebug                        // WriteDebugLine
	HostWriteVerbose                      // WriteVerboseLine
	HostWriteWarning                      // WriteWarningLine
)

// HostWrite is text written to the host.
type HostWrite struct {
	Kind HostWriteKind
	Text string
	// Foreground and Background are System.ConsoleColor values, -1 when
	// the command did not choose a color.
	Foreground, Background int32
}

// FieldDescription describes one field of a Prompt.
type FieldDescription struct {
	Name        string
	Label       string
	HelpMessage string
	// TypeName is the full .NET type the value should have, e.g.
	// "System.Security.SecureString".
	TypeName    string
	IsMandatory bool
	Raw         *clixml.Object
}

// ChoiceDescription is one item of a PromptForChoice, e.g. "&Yes".
type ChoiceDescription struct {
	Label       string
	HelpMessage string
}

// Credential is a user name and password returned to Get-Credential.
type Credential struct {
	UserName string
	Password clixml.SecureString
}

// ErrHostNotSupported is what HostUIBase answers; the command sees a
// HostException.
var ErrHostNotSupported = errors.New("the host does not support this call")

// HostUIBase implements HostUI by refusing every interactive call and
// dropping host output. Embed it and override what you need.
type HostUIBase struct{}

func (HostUIBase) ReadLine(context.Context) (string, error) { return "", ErrHostNotSupported }
func (HostUIBase) ReadLineAsSecureString(context.Context) (clixml.SecureString, error) {
	return "", ErrHostNotSupported
}
func (HostUIBase) Prompt(context.Context, string, string, []FieldDescription) (map[string]any, error) {
	return nil, ErrHostNotSupported
}
func (HostUIBase) PromptForChoice(context.Context, string, string, []ChoiceDescription, int) (int, error) {
	return 0, ErrHostNotSupported
}
func (HostUIBase) PromptForCredential(context.Context, string, string, string, string) (*Credential, error) {
	return nil, ErrHostNotSupported
}
func (HostUIBase) Write(context.Context, HostWrite)                      {}
func (HostUIBase) WriteProgress(context.Context, int64, *ProgressRecord) {}

// Remote host method identifiers (MS-PSRP 2.2.3.17).
const (
	hmGetName                = 1
	hmGetVersion             = 2
	hmGetInstanceID          = 3
	hmGetCurrentCulture      = 4
	hmGetCurrentUICulture    = 5
	hmSetShouldExit          = 6
	hmEnterNestedPrompt      = 7
	hmExitNestedPrompt       = 8
	hmNotifyBeginApplication = 9
	hmNotifyEndApplication   = 10
	hmReadLine               = 11
	hmReadLineAsSecureString = 12
	hmWrite1                 = 13
	hmWrite2                 = 14
	hmWriteLine1             = 15
	hmWriteLine2             = 16
	hmWriteLine3             = 17
	hmWriteErrorLine         = 18
	hmWriteDebugLine         = 19
	hmWriteProgress          = 20
	hmWriteVerboseLine       = 21
	hmWriteWarningLine       = 22
	hmPrompt                 = 23
	hmPromptForCredential1   = 24
	hmPromptForCredential2   = 25
	hmPromptForChoice        = 26
)

var hostMethodNames = map[int32]string{
	hmGetName: "GetName", hmGetVersion: "GetVersion", hmGetInstanceID: "GetInstanceId",
	hmGetCurrentCulture: "GetCurrentCulture", hmGetCurrentUICulture: "GetCurrentUICulture",
	hmSetShouldExit: "SetShouldExit", hmEnterNestedPrompt: "EnterNestedPrompt", hmExitNestedPrompt: "ExitNestedPrompt",
	hmNotifyBeginApplication: "NotifyBeginApplication", hmNotifyEndApplication: "NotifyEndApplication",
	hmReadLine: "ReadLine", hmReadLineAsSecureString: "ReadLineAsSecureString",
	hmWrite1: "Write1", hmWrite2: "Write2", hmWriteLine1: "WriteLine1", hmWriteLine2: "WriteLine2", hmWriteLine3: "WriteLine3",
	hmWriteErrorLine: "WriteErrorLine", hmWriteDebugLine: "WriteDebugLine", hmWriteProgress: "WriteProgress",
	hmWriteVerboseLine: "WriteVerboseLine", hmWriteWarningLine: "WriteWarningLine", hmPrompt: "Prompt",
	hmPromptForCredential1: "PromptForCredential1", hmPromptForCredential2: "PromptForCredential2",
	hmPromptForChoice: "PromptForChoice",
}

// hostRefusal is what the command is told about a host call the HostUI
// does not implement (it shows that text to the user).
func hostRefusal(mi int32, hasHost bool) error {
	var err error
	if hasHost {
		err = fmt.Errorf("%w: the command called %s, which the Config.HostUI does not implement", ErrHostNotSupported, uiMethodName(mi))
	} else {
		err = fmt.Errorf("%w: the command called %s and no Config.HostUI is set", ErrHostNotSupported, uiMethodName(mi))
	}
	if mi == hmPrompt {
		err = fmt.Errorf("%w (PowerShell also asks this way for a mandatory parameter the command was not given)", err)
	}
	return err
}

// uiMethodName is the HostUI (or HostRawUI) method a host call reaches.
func uiMethodName(mi int32) string {
	switch mi {
	case hmPromptForCredential1, hmPromptForCredential2:
		return "PromptForCredential"
	}
	if n, ok := hostMethodNames[mi]; ok {
		return n
	}
	return fmt.Sprintf("host method %d", mi)
}

// hostCall answers one RUNSPACEPOOL_HOST_CALL or PIPELINE_HOST_CALL.
// Calls whose method returns nothing get no answer.
func (p *RunspacePool) hostCall(ctx context.Context, m *psrpmsg.Message, cmdID string) error {
	v, err := p.unmarshal(m.Data)
	if err != nil {
		return err
	}
	call, _ := v.(*clixml.Object)
	if call == nil {
		return errors.New("psrp: host call without a body")
	}
	ci, _ := call.Property("ci")
	mi := hostMethodID(call)
	var params []any
	if mp := call.Object("mp"); mp != nil {
		params = mp.Items
	}
	p.log.Debug("host call", "method", hostMethodNames[mi], "id", mi)
	ret, hasReturn, callErr := p.runHostMethod(ctx, mi, params)
	if errors.Is(callErr, ErrHostNotSupported) {
		callErr = hostRefusal(mi, p.cfg.HostUI != nil)
	}
	if !hasReturn && callErr == nil {
		return nil
	}
	if callErr == nil && containsSecure(ret) {
		if err := p.ExchangeKeys(ctx); err != nil {
			return err
		}
	}
	resp := &clixml.Object{Extended: []clixml.Property{
		{Name: "mr", Value: ret},
		{Name: "ci", Value: ci},
		{Name: "mi", Value: clixml.Enum("System.Management.Automation.Remoting.RemoteHostMethodId", hostMethodNames[mi], mi)},
	}}
	if callErr != nil {
		resp.Extended[0].Value = nil
		resp.Extended = append(resp.Extended, clixml.Property{Name: "me", Value: hostErrorRecord(callErr)})
	}
	data, err := p.marshal(resp)
	if err != nil {
		return err
	}
	typ := psrpmsg.RunspacePoolHostResp
	if cmdID != "" {
		typ = psrpmsg.PipelineHostResponse
	}
	p.mu.Lock()
	blobs := p.frag.Pack(p.message(typ, clixml.GUID(m.PID), data))
	p.mu.Unlock()
	for _, b := range blobs {
		if err := p.send(ctx, cmdID, "pr", b); err != nil {
			return fmt.Errorf("psrp: answer host call: %w", err)
		}
	}
	return nil
}

func hostMethodID(call *clixml.Object) int32 {
	v, _ := call.Property("mi")
	switch x := v.(type) {
	case int32:
		return x
	case *clixml.Object:
		n, _ := x.Value.(int32)
		return n
	}
	return 0
}

// runHostMethod calls the Host. hasReturn is false for void methods.
func (p *RunspacePool) runHostMethod(ctx context.Context, mi int32, params []any) (ret any, hasReturn bool, err error) {
	h := p.cfg.HostUI
	if h == nil {
		h = HostUIBase{} // the server was told there is no host
	}
	str := func(i int) string {
		if i < len(params) {
			if s, ok := params[i].(string); ok {
				return s
			}
		}
		return ""
	}
	i32 := func(i int) int32 {
		if i < len(params) {
			switch x := params[i].(type) {
			case int32:
				return x
			case *clixml.Object:
				n, _ := x.Value.(int32)
				return n
			}
		}
		return -1
	}
	switch mi {
	case hmGetName:
		return "go-psrp", true, nil
	case hmGetVersion:
		return clixml.Version("1.0"), true, nil
	case hmGetInstanceID:
		return p.id, true, nil
	case hmSetShouldExit, hmEnterNestedPrompt, hmExitNestedPrompt, hmNotifyBeginApplication, hmNotifyEndApplication:
		return nil, false, nil
	case hmReadLine:
		s, err := h.ReadLine(ctx)
		return s, true, err
	case hmReadLineAsSecureString:
		s, err := h.ReadLineAsSecureString(ctx)
		return s, true, err
	case hmWrite1:
		h.Write(ctx, HostWrite{Kind: HostWriteText, Text: str(0), Foreground: -1, Background: -1})
	case hmWrite2:
		h.Write(ctx, HostWrite{Kind: HostWriteText, Text: str(2), Foreground: i32(0), Background: i32(1)})
	case hmWriteLine1:
		h.Write(ctx, HostWrite{Kind: HostWriteLine, Foreground: -1, Background: -1})
	case hmWriteLine2:
		h.Write(ctx, HostWrite{Kind: HostWriteLine, Text: str(0), Foreground: -1, Background: -1})
	case hmWriteLine3:
		h.Write(ctx, HostWrite{Kind: HostWriteLine, Text: str(2), Foreground: i32(0), Background: i32(1)})
	case hmWriteErrorLine:
		h.Write(ctx, HostWrite{Kind: HostWriteError, Text: str(0), Foreground: -1, Background: -1})
	case hmWriteDebugLine:
		h.Write(ctx, HostWrite{Kind: HostWriteDebug, Text: str(0), Foreground: -1, Background: -1})
	case hmWriteVerboseLine:
		h.Write(ctx, HostWrite{Kind: HostWriteVerbose, Text: str(0), Foreground: -1, Background: -1})
	case hmWriteWarningLine:
		h.Write(ctx, HostWrite{Kind: HostWriteWarning, Text: str(0), Foreground: -1, Background: -1})
	case hmWriteProgress:
		var src int64
		if len(params) > 0 {
			src, _ = params[0].(int64)
		}
		var rec *clixml.Object
		if len(params) > 1 {
			rec, _ = params[1].(*clixml.Object)
		}
		h.WriteProgress(ctx, src, newProgressRecord(rec))
	case hmPrompt:
		var fields []FieldDescription
		if len(params) > 2 {
			for _, it := range listItems(params[2]) {
				if o, ok := it.(*clixml.Object); ok {
					fields = append(fields, newFieldDescription(o))
				}
			}
		}
		res, err := h.Prompt(ctx, str(0), str(1), fields)
		if err != nil {
			return nil, true, err
		}
		dict := &clixml.Object{IsDict: true, TypeNames: []string{"System.Collections.Hashtable", "System.Object"}}
		for _, f := range fields {
			if v, ok := res[f.Name]; ok {
				dict.Dict = append(dict.Dict, clixml.Entry{Key: f.Name, Value: v})
			}
		}
		return dict, true, nil
	case hmPromptForCredential1, hmPromptForCredential2:
		c, err := h.PromptForCredential(ctx, str(0), str(1), str(2), str(3))
		if err != nil {
			return nil, true, err
		}
		if c == nil {
			return nil, true, nil
		}
		return &clixml.Object{
			TypeNames: []string{"System.Management.Automation.PSCredential", "System.Object"},
			Adapted:   []clixml.Property{{Name: "UserName", Value: c.UserName}, {Name: "Password", Value: c.Password}},
		}, true, nil
	case hmPromptForChoice:
		var choices []ChoiceDescription
		if len(params) > 2 {
			for _, it := range listItems(params[2]) {
				if o, ok := it.(*clixml.Object); ok {
					choices = append(choices, ChoiceDescription{Label: lookupString(o, "label"), HelpMessage: lookupString(o, "helpMessage")})
				}
			}
		}
		n, err := h.PromptForChoice(ctx, str(0), str(1), choices, int(i32(3)))
		return int32(n), true, err
	default:
		if mi >= hmGetForegroundColor && mi <= hmScrollBufferContents {
			return p.runRawUIMethod(ctx, mi, params)
		}
		return nil, true, fmt.Errorf("host method %d is not supported", mi)
	}
	return nil, false, nil
}

func listItems(v any) []any {
	if o, ok := v.(*clixml.Object); ok {
		return o.Items
	}
	if s, ok := v.([]any); ok {
		return s
	}
	return nil
}

func lookupString(o *clixml.Object, name string) string {
	if v, ok := o.Property(name); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	if v, ok := o.Lookup(name); ok {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

func newFieldDescription(o *clixml.Object) FieldDescription {
	f := FieldDescription{Raw: o, Name: lookupString(o, "name"), Label: lookupString(o, "label"),
		HelpMessage: lookupString(o, "helpMessage"), TypeName: lookupString(o, "parameterTypeFullName")}
	if v, ok := o.Property("isMandatory"); ok {
		f.IsMandatory = v == true
	}
	return f
}

// hostErrorRecord is the ErrorRecord a failed host call answers with.
func hostErrorRecord(err error) *clixml.Object {
	msg := err.Error()
	return &clixml.Object{
		TypeNames:   []string{"System.Management.Automation.ErrorRecord", "System.Object"},
		ToString:    msg,
		HasToString: true,
		Extended: []clixml.Property{
			{Name: "Exception", Value: &clixml.Object{
				TypeNames:   []string{"System.Management.Automation.Host.HostException", "System.Exception", "System.Object"},
				ToString:    msg,
				HasToString: true,
				Adapted:     []clixml.Property{{Name: "Message", Value: msg}},
			}},
			{Name: "TargetObject", Value: nil},
			{Name: "FullyQualifiedErrorId", Value: "HostCallFailed"},
			{Name: "InvocationInfo", Value: nil},
			{Name: "ErrorCategory_Category", Value: int32(0)},
			{Name: "ErrorCategory_Activity", Value: ""},
			{Name: "ErrorCategory_Reason", Value: "HostException"},
			{Name: "ErrorCategory_TargetName", Value: ""},
			{Name: "ErrorCategory_TargetType", Value: ""},
			{Name: "ErrorCategory_Message", Value: msg},
			{Name: "SerializeExtendedInfo", Value: false},
		},
	}
}
