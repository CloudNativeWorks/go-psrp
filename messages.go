package psrp

import (
	"maps"
	"slices"

	"github.com/CloudNativeWorks/go-psrp/clixml"
)

// The client side messages, shaped like PowerShell's own (MS-PSRP 2.2.2).

func sessionCapability() *clixml.Object {
	return &clixml.Object{Extended: []clixml.Property{
		{Name: "protocolversion", Value: clixml.Version("2.3")},
		{Name: "PSVersion", Value: clixml.Version("2.0")},
		{Name: "SerializationVersion", Value: clixml.Version("1.1.0.1")},
	}}
}

// hostInfo declares the client's host. Without one the server never
// calls back for Read-Host or prompts, it fails them instead. With one it
// has a user interface but no raw console (window size, cursor).
func hostInfo(host bool, raw *RawUIState) *clixml.Object {
	o := &clixml.Object{}
	if host && raw != nil {
		o.Extended = append(o.Extended, clixml.Property{Name: "_hostDefaultData", Value: hostDefaultData(*raw)})
	}
	o.Extended = append(o.Extended,
		clixml.Property{Name: "_isHostNull", Value: !host},
		clixml.Property{Name: "_isHostUINull", Value: !host},
		clixml.Property{Name: "_isHostRawUINull", Value: !host || raw == nil},
		clixml.Property{Name: "_useRunspaceHost", Value: !host},
	)
	return o
}

func apartmentState(a ApartmentState) *clixml.Object {
	switch a {
	case ApartmentSTA:
		return clixml.Enum("System.Management.Automation.Runspaces.ApartmentState", "STA", 0)
	case ApartmentMTA:
		return clixml.Enum("System.Management.Automation.Runspaces.ApartmentState", "MTA", 1)
	}
	return clixml.Enum("System.Management.Automation.Runspaces.ApartmentState", "UNKNOWN", 2)
}

func threadOptions(t ThreadOptions) *clixml.Object {
	const typ = "System.Management.Automation.Runspaces.PSThreadOptions"
	switch t {
	case ThreadUseNewThread:
		return clixml.Enum(typ, "UseNewThread", 1)
	case ThreadReuseThread:
		return clixml.Enum(typ, "ReuseThread", 2)
	case ThreadUseCurrentThread:
		return clixml.Enum(typ, "UseCurrentThread", 3)
	}
	return clixml.Enum(typ, "Default", 0)
}

// primitiveDictionary is a PSPrimitiveDictionary (ApplicationArguments).
func primitiveDictionary(m map[string]any) any {
	if m == nil {
		return nil
	}
	o := &clixml.Object{TypeNames: []string{"System.Management.Automation.PSPrimitiveDictionary", "System.Collections.Hashtable", "System.Object"}, IsDict: true}
	for _, k := range slices.Sorted(maps.Keys(m)) {
		o.Dict = append(o.Dict, clixml.Entry{Key: k, Value: m[k]})
	}
	return o
}

// poolThreads is the thread option sent: an STA pool needs threads of its
// own (measured: with the default the server runs pipelines on its MTA
// thread and refuses an STA pipeline), so the default becomes
// ReuseThread there.
func poolThreads(cfg *Config) ThreadOptions {
	if cfg.ApartmentState == ApartmentSTA && cfg.ThreadOptions == ThreadDefault {
		return ThreadReuseThread
	}
	return cfg.ThreadOptions
}

func initRunspacePool(cfg *Config, host bool, raw *RawUIState) *clixml.Object {
	return &clixml.Object{Extended: []clixml.Property{
		{Name: "MinRunspaces", Value: int32(cfg.MinRunspaces)},
		{Name: "MaxRunspaces", Value: int32(cfg.MaxRunspaces)},
		{Name: "PSThreadOptions", Value: threadOptions(poolThreads(cfg))},
		{Name: "ApartmentState", Value: apartmentState(cfg.ApartmentState)},
		{Name: "HostInfo", Value: hostInfo(host, raw)},
		{Name: "ApplicationArguments", Value: primitiveDictionary(cfg.ApplicationArguments)},
	}}
}

const psObjectList = "System.Collections.Generic.List`1[[System.Management.Automation.PSObject, System.Management.Automation, Version=1.0.0.0, Culture=neutral, PublicKeyToken=31bf3856ad364e35]]"

func resultTypes(text string, v int32) *clixml.Object {
	return clixml.Enum("System.Management.Automation.Runspaces.PipelineResultTypes", text, v)
}

func (c *command) object() *clixml.Object {
	args := &clixml.Object{TypeNames: []string{psObjectList, "System.Object"}, Kind: clixml.List}
	for _, a := range c.args {
		var name any
		if a.name != "" {
			name = a.name
		}
		args.Items = append(args.Items, &clixml.Object{Extended: []clixml.Property{
			{Name: "N", Value: name},
			{Name: "V", Value: a.value},
		}})
	}
	var localScope any
	if c.useLocalScope != nil {
		localScope = *c.useLocalScope
	}
	// A new object for each field: a shared one would be sent as a
	// reference, which PowerShell's own client does not do here.
	none := func() *clixml.Object { return resultTypes("None", 0) }
	to := func(s Stream) *clixml.Object {
		if c.merge[s] {
			return resultTypes("Output", 1)
		}
		return none()
	}
	// MergeMyResult/MergeToResult are the protocol 2.0 form of MergeError.
	mergeMy, mergeTo := none(), none()
	if c.merge[StreamError] {
		mergeMy, mergeTo = resultTypes("Error", 2), resultTypes("Output", 1)
	}
	return &clixml.Object{Extended: []clixml.Property{
		{Name: "Cmd", Value: c.text},
		{Name: "IsScript", Value: c.isScript},
		{Name: "UseLocalScope", Value: localScope},
		{Name: "MergeMyResult", Value: mergeMy},
		{Name: "MergeToResult", Value: mergeTo},
		{Name: "MergePreviousResults", Value: none()},
		{Name: "Args", Value: args},
		{Name: "MergeError", Value: to(StreamError)},
		{Name: "MergeWarning", Value: to(StreamWarning)},
		{Name: "MergeVerbose", Value: to(StreamVerbose)},
		{Name: "MergeDebug", Value: to(StreamDebug)},
		{Name: "MergeInformation", Value: to(StreamInformation)},
	}}
}

func cmdList(cmds []*command) *clixml.Object {
	list := &clixml.Object{TypeNames: []string{psObjectList, "System.Object"}, Kind: clixml.List}
	for _, c := range cmds {
		list.Items = append(list.Items, c.object())
	}
	return list
}

// statements splits the commands at AddStatement.
func statements(cmds []*command) [][]*command {
	var out [][]*command
	start := 0
	for i, c := range cmds {
		if c.endOfStatement || i == len(cmds)-1 {
			out = append(out, cmds[start:i+1])
			start = i + 1
		}
	}
	return out
}

func createPipeline(cmds []*command, noInput, addToHistory bool, apartment ApartmentState, host bool, raw *RawUIState) *clixml.Object {
	stmts := statements(cmds)
	list := cmdList(nil)
	if len(stmts) > 0 {
		list = cmdList(stmts[0])
	}
	// More than one statement: ExtraCmds holds every statement (the first
	// one too), as PowerShell's own client sends them.
	var extra any
	if len(stmts) > 1 {
		e := &clixml.Object{TypeNames: []string{psObjectList, "System.Object"}, Kind: clixml.List}
		for _, st := range stmts {
			e.Items = append(e.Items, &clixml.Object{Extended: []clixml.Property{{Name: "Cmds", Value: cmdList(st)}}})
		}
		extra = e
	}
	return &clixml.Object{Extended: []clixml.Property{
		{Name: "NoInput", Value: noInput},
		{Name: "ApartmentState", Value: apartmentState(apartment)},
		{Name: "RemoteStreamOptions", Value: clixml.Enum("System.Management.Automation.Runspaces.RemoteStreamOptions", "AddInvocationInfo", 15)},
		{Name: "AddToHistory", Value: addToHistory},
		{Name: "HostInfo", Value: hostInfo(host, raw)},
		{Name: "PowerShell", Value: &clixml.Object{Extended: []clixml.Property{
			{Name: "IsNested", Value: false},
			{Name: "ExtraCmds", Value: extra},
			{Name: "Cmds", Value: list},
			{Name: "History", Value: nil},
			{Name: "RedirectShellErrorOutputPipe", Value: false},
		}}},
		{Name: "IsNested", Value: false},
	}}
}
