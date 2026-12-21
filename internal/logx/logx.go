// Package logx provides a small thread-safe logger shared by the tray UI,
// the controller and the crash watchdog.
package logx

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	maxMemoryLines = 1200
	maxFileBytes   = 4 << 20
)

// Logger writes timestamped lines to a file and keeps a bounded in-memory copy
// for the live log window.
type Logger struct {
	mu      sync.Mutex
	file    *os.File
	path    string
	lines   []string
	echoOut bool
}

// New opens (or rotates) the log file.
func New(path string, echoStdout bool) (*Logger, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if st, err := os.Stat(path); err == nil && st.Size() > maxFileBytes {
		old := path + ".old"
		_ = os.Remove(old)
		_ = os.Rename(path, old)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Logger{file: f, path: path, echoOut: echoStdout}, nil
}

// Path returns the on-disk log path.
func (l *Logger) Path() string { return l.path }

func (l *Logger) write(level, msg string) {
	msg = strings.TrimRight(msg, "\r\n")
	line := fmt.Sprintf("%s [%s] %s", time.Now().Format("2006-01-02 15:04:05.000"), level, msg)
	l.mu.Lock()
	defer l.mu.Unlock()
	l.lines = append(l.lines, line)
	if len(l.lines) > maxMemoryLines {
		copy(l.lines, l.lines[len(l.lines)-maxMemoryLines:])
		l.lines = l.lines[:maxMemoryLines]
	}
	if l.file != nil {
		_, _ = l.file.WriteString(line + "\r\n")
	}
	if l.echoOut {
		fmt.Println(line)
	}
}

func (l *Logger) Infof(format string, args ...any)  { l.write("INFO", fmt.Sprintf(format, args...)) }
func (l *Logger) Warnf(format string, args ...any)  { l.write("WARN", fmt.Sprintf(format, args...)) }
func (l *Logger) Errorf(format string, args ...any) { l.write("ERROR", fmt.Sprintf(format, args...)) }

// Snapshot returns up to the last n lines.
func (l *Logger) Snapshot(n int) []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	if n <= 0 || n > len(l.lines) {
		n = len(l.lines)
	}
	out := make([]string, n)
	copy(out, l.lines[len(l.lines)-n:])
	return out
}

// Close closes the log file.
func (l *Logger) Close() {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.file != nil {
		_ = l.file.Sync()
		_ = l.file.Close()
		l.file = nil
	}
}
