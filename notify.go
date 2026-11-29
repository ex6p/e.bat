package main

import (
	"os/exec"
	"sync"
)

// notifyOn toggles desktop notifications (default on).
var notifyOn = true

var (
	notifyOnce    sync.Once
	notifyHasSend bool
)

// notifyAvailable reports whether notify-send exists (checked once).
func notifyAvailable() bool {
	notifyOnce.Do(func() { notifyHasSend = installed("notify-send") })
	return notifyHasSend
}

// desktopNotify sends a system desktop notification via notify-send.
// Non-blocking: it never stalls the shell.
func desktopNotify(title, body string) {
	if !notifyOn || !notifyAvailable() {
		return
	}
	go func() {
		args := []string{"-a", "e.bat", title}
		if body != "" {
			args = append(args, body)
		}
		_ = exec.Command("notify-send", args...).Run()
	}()
}

func cmdNotify(args []string) {
	if len(args) < 1 {
		if notifyOn {
			info("notifications ON (notify-send: %v)", notifyAvailable())
		} else {
			info("notifications OFF")
		}
		return
	}
	switch args[0] {
	case "on", "start":
		notifyOn = true
		info("notifications ON.")
	case "off", "stop":
		notifyOn = false
		info("notifications OFF.")
	case "test":
		desktopNotify("e.bat", "test notification")
		info("test sent (notify-send: %v)", notifyAvailable())
	default:
		warn("usage: notify on|off|test")
	}
}