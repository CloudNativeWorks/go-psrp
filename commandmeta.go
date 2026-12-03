package psrp

import (
	"context"
	"fmt"
	"strings"

	"github.com/CloudNativeWorks/go-psrp/clixml"
	"github.com/CloudNativeWorks/go-psrp/internal/psrpmsg"
)

// CommandType is a set of command kinds
// (System.Management.Automation.CommandTypes).
type CommandType int32

// Command kinds; combine them with |.
const (
	CommandAlias          CommandType = 1
	CommandFunction       CommandType = 2
	CommandFilter         CommandType = 4
	CommandCmdlet         CommandType = 8
	CommandExternalScript CommandType = 16
	CommandApplication    CommandType = 32
	CommandScript         CommandType = 64
	CommandWorkflow       CommandType = 128
	CommandConfiguration  CommandType = 256
	CommandAll            CommandType = 511

	// CommandDefault is what Get-Command lists without -CommandType.
	CommandDefault = CommandAlias | CommandFunction | CommandFilter | CommandCmdlet
)

var commandTypeNames = []struct {
	t    CommandType
	name string
}{
	{CommandAlias, "Alias"}, {CommandFunction, "Function"}, {CommandFilter, "Filter"},
	{CommandCmdlet, "Cmdlet"}, {CommandExternalScript, "ExternalScript"},
	{CommandApplication, "Application"}, {CommandScript, "Script"}, {CommandWorkflow, "Workflow"},
	{CommandConfiguration, "Configuration"},
}

// String is the .NET rendering, e.g. "Alias, Function, Filter, Cmdlet".
func (t CommandType) String() string {
	if t == CommandAll {
		return "All"
	}
	var parts []string
	for _, n := range commandTypeNames {
		if t&n.t != 0 {
			parts = append(parts, n.name)
		}
	}
	if len(parts) == 0 {
		return fmt.Sprint(int32(t))
	}
	return strings.Join(parts, ", ")
}

// CommandQuery selects the commands GetCommandMetadata describes.
type CommandQuery struct {
	// Names are command names, wildcards allowed; empty means "*". On a
	// full endpoint a wildcard matches commands of modules already loaded
	// in the session, while an exact name also finds a command whose
	// module is not loaded yet.
	Names []string
	// Types restricts the kinds of commands; zero means CommandDefault.
	Types CommandType
	// Modules restricts the result to these modules (Get-Command -Module).
	Modules []string
}

// CommandMetadata describes a command the session offers.
type CommandMetadata struct {
	Name        string
	CommandType string
	// ResolvedCommandName is the command an alias points to.
	ResolvedCommandName string
	// Namespace is the module (or snap-in) the command comes from.
	Namespace string
	HelpURI   string
	// OutputTypes are the declared output type names.
	OutputTypes []string
	// Parameters maps each parameter name to its type name.
	Parameters map[string]string
	// Raw is the whole deserialized object.
	Raw *clixml.Object
}

// GetCommandMetadata asks the session which commands it offers, the way
// implicit remoting (Import-PSSession) does, in the order the server
// lists them. It works on JEA endpoints, where it lists exactly what the
// role capabilities expose, with each parameter and its type.
func (p *RunspacePool) GetCommandMetadata(ctx context.Context, q CommandQuery) ([]*CommandMetadata, error) {
	ps := &PowerShell{pool: p, special: &specialStart{typ: psrpmsg.GetCommandMetadata, obj: commandMetadataRequest(q)}}
	res, err := ps.Invoke(ctx)
	if err != nil {
		return nil, err
	}
	out := make([]*CommandMetadata, 0, len(res.Output))
	for i, v := range res.Output {
		o, ok := v.(*clixml.Object)
		if !ok {
			continue
		}
		if i == 0 && o.IsType("Selected.Microsoft.PowerShell.Commands.GenericMeasureInfo") {
			continue // the count that comes first
		}
		out = append(out, newCommandMetadata(o))
	}
	return out, nil
}

// commandMetadataRequest is the GET_COMMAND_METADATA message (MS-PSRP 2.2.2.14).
func commandMetadataRequest(q CommandQuery) *clixml.Object {
	names := q.Names
	if len(names) == 0 {
		names = []string{"*"}
	}
	types := q.Types
	if types == 0 {
		types = CommandDefault
	}
	var ns any
	if len(q.Modules) > 0 {
		ns = stringArray(q.Modules)
	}
	return &clixml.Object{Extended: []clixml.Property{
		{Name: "Name", Value: stringArray(names)},
		{Name: "CommandType", Value: int32(types)}, // a plain I32, as PowerShell sends it
		{Name: "Namespace", Value: ns},
		{Name: "ArgumentList", Value: nil},
	}}
}

func stringArray(s []string) *clixml.Object {
	items := make([]any, len(s))
	for i, v := range s {
		items[i] = v
	}
	return &clixml.Object{TypeNames: []string{"System.String[]", "System.Array", "System.Object"}, Kind: clixml.List, Items: items}
}

func newCommandMetadata(o *clixml.Object) *CommandMetadata {
	m := &CommandMetadata{Raw: o, Name: o.String("Name"), Namespace: o.String("Namespace"), HelpURI: o.String("HelpUri"),
		ResolvedCommandName: o.String("ResolvedCommandName")}
	if ct, ok := o.Property("CommandType"); ok {
		if e, ok := ct.(*clixml.Object); ok && e.HasToString {
			m.CommandType = e.ToString
		} else {
			m.CommandType = fmt.Sprint(ct)
		}
	}
	if ot := o.Object("OutputType"); ot != nil {
		for _, it := range ot.Items {
			switch x := it.(type) {
			case string:
				m.OutputTypes = append(m.OutputTypes, x)
			case *clixml.Object:
				if s := x.String("Name"); s != "" {
					m.OutputTypes = append(m.OutputTypes, s)
				} else if x.HasToString {
					m.OutputTypes = append(m.OutputTypes, x.ToString)
				}
			}
		}
	}
	if params := o.Object("Parameters"); params != nil {
		m.Parameters = make(map[string]string, len(params.Dict))
		for _, e := range params.Dict {
			name, _ := e.Key.(string)
			pt := ""
			if po, ok := e.Value.(*clixml.Object); ok {
				if t, ok := po.Property("ParameterType"); ok {
					switch x := t.(type) {
					case string:
						pt = x
					case *clixml.Object:
						pt = x.ToString
					}
				}
			}
			m.Parameters[name] = pt
		}
	}
	return m
}
