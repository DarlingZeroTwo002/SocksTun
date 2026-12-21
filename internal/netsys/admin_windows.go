//go:build windows

package netsys

import (
	"os"
	"strings"

	"golang.org/x/sys/windows"
)

const (
	mbOK              = 0x00000000
	mbYesNo           = 0x00000004
	idYes             = 6
	mbIconError       = 0x00000010
	mbIconWarning     = 0x00000030
	mbIconInformation = 0x00000040
)

// IsElevated reports whether the current process has an elevated token.
func IsElevated() bool {
	return windows.GetCurrentProcessToken().IsElevated()
}

// RelaunchElevated asks Windows to launch this executable with the "runas"
// verb (UAC). The caller must exit after a nil return.
func RelaunchElevated(args []string) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	parts := make([]string, len(args))
	for i, a := range args {
		parts[i] = windows.EscapeArg(a)
	}
	var argsPtr *uint16
	if s := strings.Join(parts, " "); s != "" {
		argsPtr = windows.StringToUTF16Ptr(s)
	}
	cwd, _ := os.Getwd()
	return windows.ShellExecute(
		0,
		windows.StringToUTF16Ptr("runas"),
		windows.StringToUTF16Ptr(exe),
		argsPtr,
		windows.StringToUTF16Ptr(cwd),
		windows.SW_SHOWNORMAL,
	)
}

// ShowMessage displays a native message box. It is safe to call before the
// Walk UI is initialized.
func ShowMessage(title, text string, warning bool) {
	flags := uint32(mbOK | mbIconInformation)
	if warning {
		flags = mbOK | mbIconWarning
	}
	_, _ = windows.MessageBox(0, windows.StringToUTF16Ptr(text), windows.StringToUTF16Ptr(title), flags)
}

// ShowError displays a native error message box.
func ShowError(title, text string) {
	_, _ = windows.MessageBox(0, windows.StringToUTF16Ptr(text), windows.StringToUTF16Ptr(title), mbOK|mbIconError)
}

// AskYesNo displays a native Yes/No dialog. It returns true only for Yes.
func AskYesNo(title, text string) bool {
	ret, _ := windows.MessageBox(0, windows.StringToUTF16Ptr(text), windows.StringToUTF16Ptr(title), mbYesNo|mbIconWarning)
	return ret == idYes
}
