//go:build windows

package ui

import (
	"strconv"
	"strings"

	"github.com/lxn/walk"
	decl "github.com/lxn/walk/declarative"

	"sockstun/internal/core"
)

// PromptForProxyPort asks for a local SOCKS5 port and validates it with a real
// RFC 1928 greeting before accepting. The second return value is false when
// the user cancels.
func PromptForProxyPort(initial int) (int, bool) {
	var dlg *walk.Dialog
	var edit *walk.LineEdit
	var okButton *walk.PushButton
	var cancelButton *walk.PushButton
	chosen := 0
	accepted := false
	initialText := ""
	if initial > 0 && initial <= 65535 {
		initialText = strconv.Itoa(initial)
	}

	accept := func() {
		raw := strings.TrimSpace(edit.Text())
		p, err := strconv.Atoi(raw)
		if err != nil || p < 1 || p > 65535 {
			walk.MsgBox(dlg, "SocksTun · 端口无效", "请输入 1-65535 范围内的端口号，例如 10808。", walk.MsgBoxOK|walk.MsgBoxIconWarning)
			return
		}
		if err := core.ValidateManualPort(p); err != nil {
			walk.MsgBox(dlg, "SocksTun · 不是可用 SOCKS5 端口", err.Error()+"\n\n请确认本地代理已启动，并填写它的本地 SOCKS5 端口。", walk.MsgBoxOK|walk.MsgBoxIconWarning)
			return
		}
		chosen, accepted = p, true
		dlg.Accept()
	}

	_, err := (decl.Dialog{
		AssignTo: &dlg,
		Title:    "SocksTun · 手动指定本地 SOCKS5 端口",
		MinSize:  decl.Size{Width: 520, Height: 190},
		Layout: decl.VBox{
			Margins: decl.Margins{Left: 14, Top: 14, Right: 14, Bottom: 12},
			Spacing: 9,
		},
		Children: []decl.Widget{
			decl.Label{
				Text:    "没有从系统代理或常见端口自动找到可用的本地 SOCKS5 服务。\n请输入本地 SOCKS5 端口号，验证通过后会保存到程序同目录的 config.json。",
				MinSize: decl.Size{Width: 480, Height: 46},
			},
			decl.LineEdit{
				AssignTo:  &edit,
				Text:      initialText,
				MaxLength: 5,
			},
			decl.Composite{
				Layout: decl.HBox{MarginsZero: true, Spacing: 8},
				Children: []decl.Widget{
					decl.PushButton{AssignTo: &okButton, Text: "验证并记住此端口", OnClicked: accept},
					decl.PushButton{AssignTo: &cancelButton, Text: "退出", OnClicked: func() { dlg.Cancel() }},
				},
			},
		},
		DefaultButton: &okButton,
		CancelButton:  &cancelButton,
	}).Run(nil)
	if err != nil || !accepted || chosen == 0 {
		return 0, false
	}
	return chosen, true
}
