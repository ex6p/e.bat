//go:build linux

package main

import (
	"fmt"
	"os"
	"syscall"
	"unsafe"
)

const (
	tiocSPTLCK = 0x40045431 // lock/unlock pty
	tiocGPTN   = 0x80045430 // get pty number
	tiocSWINSZ = 0x5414     // set window size
)

type winsize struct {
	Row    uint16
	Col    uint16
	Xpixel uint16
	Ypixel uint16
}

func ioctlPtr(fd, req uintptr, arg uintptr) error {
	_, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, req, arg)
	if e != 0 {
		return e
	}
	return nil
}

// openPty allocates a pseudo-terminal pair (master, slave) using /dev/ptmx.
func openPty() (master, slave *os.File, err error) {
	m, err := os.OpenFile("/dev/ptmx", os.O_RDWR, 0)
	if err != nil {
		return nil, nil, err
	}
	var unlock int32
	if err := ioctlPtr(m.Fd(), tiocSPTLCK, uintptr(unsafe.Pointer(&unlock))); err != nil {
		m.Close()
		return nil, nil, err
	}
	var ptn uint32
	if err := ioctlPtr(m.Fd(), tiocGPTN, uintptr(unsafe.Pointer(&ptn))); err != nil {
		m.Close()
		return nil, nil, err
	}
	s, err := os.OpenFile(fmt.Sprintf("/dev/pts/%d", ptn), os.O_RDWR|syscall.O_NOCTTY, 0)
	if err != nil {
		m.Close()
		return nil, nil, err
	}
	return m, s, nil
}

func setWinsize(f *os.File, rows, cols uint16) {
	ws := winsize{Row: rows, Col: cols}
	ioctlPtr(f.Fd(), tiocSWINSZ, uintptr(unsafe.Pointer(&ws)))
}
