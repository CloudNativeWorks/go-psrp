package psrp

import "github.com/CloudNativeWorks/go-psrp/clixml"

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

func apartmentState() *clixml.Object {
	return clixml.Enum("System.Management.Automation.Runspaces.ApartmentState", "UNKNOWN", 2)
}

func initRunspacePool(minRunspaces, maxRunspaces int32, host bool, raw *RawUIState) *clixml.Object {
	return &clixml.Object{Extended: []clixml.Property{
		{Name: "MinRunspaces", Value: minRunspaces},
		{Name: "MaxRunspaces", Value: maxRunspaces},
		{Name: "PSThreadOptions", Value: clixml.Enum("System.Management.Automation.Runspaces.PSThreadOptions", "Default", 0)},
		{Name: "ApartmentState", Value: apartmentState()},
		{Name: "HostInfo", Value: hostInfo(host, raw)},
		{Name: "ApplicationArguments", Value: nil},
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
	mergeMy, mergeTo := resultTypes("None", 0), resultTypes("None", 0)
	mergeErr := resultTypes("None", 0)
	if c.mergeErrorToOutput {
		mergeMy, mergeTo = resultTypes("Error", 2), resultTypes("Output", 1)
		mergeErr = resultTypes("Output", 1)
	}
	return &clixml.Object{Extended: []clixml.Property{
		{Name: "Cmd", Value: c.text},
		{Name: "IsScript", Value: c.isScript},
		{Name: "UseLocalScope", Value: localScope},
		{Name: "MergeMyResult", Value: mergeMy},
		{Name: "MergeToResult", Value: mergeTo},
		{Name: "MergePreviousResults", Value: resultTypes("None", 0)},
		{Name: "Args", Value: args},
		{Name: "MergeError", Value: mergeErr},
		{Name: "MergeWarning", Value: resultTypes("None", 0)},
		{Name: "MergeVerbose", Value: resultTypes("None", 0)},
		{Name: "MergeDebug", Value: resultTypes("None", 0)},
		{Name: "MergeInformation", Value: resultTypes("None", 0)},
	}}
}

func createPipeline(cmds []*command, noInput, addToHistory, host bool, raw *RawUIState) *clixml.Object {
	list := &clixml.Object{TypeNames: []string{psObjectList, "System.Object"}, Kind: clixml.List}
	for _, c := range cmds {
		list.Items = append(list.Items, c.object())
	}
	return &clixml.Object{Extended: []clixml.Property{
		{Name: "NoInput", Value: noInput},
		{Name: "ApartmentState", Value: apartmentState()},
		{Name: "RemoteStreamOptions", Value: clixml.Enum("System.Management.Automation.Runspaces.RemoteStreamOptions", "AddInvocationInfo", 15)},
		{Name: "AddToHistory", Value: addToHistory},
		{Name: "HostInfo", Value: hostInfo(host, raw)},
		{Name: "PowerShell", Value: &clixml.Object{Extended: []clixml.Property{
			{Name: "IsNested", Value: false},
			{Name: "ExtraCmds", Value: nil},
			{Name: "Cmds", Value: list},
			{Name: "History", Value: nil},
			{Name: "RedirectShellErrorOutputPipe", Value: false},
		}}},
		{Name: "IsNested", Value: false},
	}}
}
