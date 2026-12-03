package psrp

import (
	"strings"
	"time"

	"github.com/CloudNativeWorks/go-psrp/clixml"
)

// ErrorRecord is a PowerShell error (System.Management.Automation.ErrorRecord).
type ErrorRecord struct {
	// Message is what PowerShell prints for the error.
	Message string
	// FullyQualifiedErrorID identifies the error, e.g. "PathNotFound,Microsoft.PowerShell.Commands.GetItemCommand".
	FullyQualifiedErrorID string
	// Category is the error category name, e.g. "ObjectNotFound".
	Category string
	// ExceptionType is the .NET type of the exception, most derived first.
	ExceptionType string
	// ExceptionMessage is the message of the exception.
	ExceptionMessage string
	// ScriptStackTrace is set when the error came from a script.
	ScriptStackTrace string
	// TargetObject is the object the error was about, if any.
	TargetObject any
	// Raw is the whole deserialized record.
	Raw *clixml.Object
}

func (e *ErrorRecord) Error() string {
	if e.Message != "" {
		return e.Message
	}
	if e.ExceptionMessage != "" {
		return e.ExceptionMessage
	}
	return e.FullyQualifiedErrorID
}

func newErrorRecord(o *clixml.Object) *ErrorRecord {
	if o == nil {
		return &ErrorRecord{Message: "unknown error"}
	}
	e := &ErrorRecord{Raw: o, Message: o.ToString}
	e.FullyQualifiedErrorID = o.String("FullyQualifiedErrorId")
	e.ScriptStackTrace = o.String("ErrorDetails_ScriptStackTrace")
	if msg := o.String("ErrorDetails_Message"); msg != "" {
		e.Message = msg
	}
	if ex := o.Object("Exception"); ex != nil {
		if len(ex.TypeNames) > 0 {
			e.ExceptionType = strings.TrimPrefix(ex.TypeNames[0], "Deserialized.")
		}
		e.ExceptionMessage = ex.String("Message")
		if e.Message == "" {
			e.Message = e.ExceptionMessage
		}
	}
	e.TargetObject, _ = o.Property("TargetObject")
	if c, ok := o.Property("ErrorCategory_Category"); ok {
		if n, ok := c.(int32); ok && n >= 0 && int(n) < len(errorCategories) {
			e.Category = errorCategories[n]
		}
	}
	return e
}

// errorCategories is System.Management.Automation.ErrorCategory.
var errorCategories = []string{
	"NotSpecified", "OpenError", "CloseError", "DeviceError", "DeadlockDetected", "InvalidArgument",
	"InvalidData", "InvalidOperation", "InvalidResult", "InvalidType", "MetadataError", "NotImplemented",
	"NotInstalled", "ObjectNotFound", "OperationStopped", "OperationTimeout", "SyntaxError", "ParserError",
	"PermissionDenied", "ResourceBusy", "ResourceExists", "ResourceUnavailable", "ReadError", "WriteError",
	"FromStdErr", "SecurityError", "ProtocolError", "ConnectionError", "AuthenticationError",
	"LimitsExceeded", "QuotaExceeded", "NotEnabled",
}

// InformationalRecord is a warning, verbose or debug message.
type InformationalRecord struct {
	Message string
	Raw     *clixml.Object
}

func newInformationalRecord(v any) *InformationalRecord {
	o, _ := v.(*clixml.Object)
	if o == nil {
		s, _ := v.(string)
		return &InformationalRecord{Message: s}
	}
	msg := o.String("InformationalRecord_Message")
	if msg == "" {
		msg = o.ToString
	}
	return &InformationalRecord{Message: msg, Raw: o}
}

// InformationRecord is a record of the information stream (Write-Information,
// Write-Host).
type InformationRecord struct {
	MessageData   any
	Source        string
	Tags          []string
	TimeGenerated time.Time
	Raw           *clixml.Object
}

// Text returns the message as text.
func (r *InformationRecord) Text() string {
	switch v := r.MessageData.(type) {
	case string:
		return v
	case *clixml.Object:
		if m := v.String("Message"); m != "" { // HostInformationMessage
			return m
		}
		return v.ToString
	}
	return ""
}

func newInformationRecord(o *clixml.Object) *InformationRecord {
	r := &InformationRecord{Raw: o}
	if o == nil {
		return r
	}
	r.MessageData, _ = o.Property("MessageData")
	r.Source = o.String("Source")
	if t, ok := o.Property("TimeGenerated"); ok {
		r.TimeGenerated, _ = t.(time.Time)
	}
	if tags := o.Object("Tags"); tags != nil {
		for _, t := range tags.Items {
			if s, ok := t.(string); ok {
				r.Tags = append(r.Tags, s)
			}
		}
	}
	return r
}

// ProgressRecord is a Write-Progress update.
type ProgressRecord struct {
	Activity          string
	StatusDescription string
	CurrentOperation  string
	ActivityID        int32
	ParentActivityID  int32
	PercentComplete   int32
	SecondsRemaining  int32
	Completed         bool
	Raw               *clixml.Object
}

func newProgressRecord(o *clixml.Object) *ProgressRecord {
	r := &ProgressRecord{Raw: o}
	if o == nil {
		return r
	}
	r.Activity = o.String("Activity")
	r.StatusDescription = o.String("StatusDescription")
	r.CurrentOperation = o.String("CurrentOperation")
	i32 := func(name string) int32 {
		v, _ := o.Property(name)
		n, _ := v.(int32)
		return n
	}
	r.ActivityID, r.ParentActivityID = i32("ActivityId"), i32("ParentActivityId")
	r.PercentComplete, r.SecondsRemaining = i32("PercentComplete"), i32("SecondsRemaining")
	if t := o.Object("Type"); t != nil {
		r.Completed = t.Value == int32(1)
	}
	return r
}
