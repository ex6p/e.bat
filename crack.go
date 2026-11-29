package main

import (
	"compress/gzip"
	"io"
	"os"
	"strings"
)

// detectHash guesses the hash type from the string. Returns a human name, the
// john --format value ("" if unknown) and the hashcat -m value ("" if unknown).
func detectHash(h string) (name, johnFmt, hashcatMode string) {
	n := len(h)
	allHex := true
	for i := 0; i < n; i++ {
		c := h[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')) {
			allHex = false
			break
		}
	}
	switch {
	case strings.HasPrefix(h, "$2a$") || strings.HasPrefix(h, "$2b$") || strings.HasPrefix(h, "$2y$"):
		return "bcrypt", "bcrypt", "3200"
	case strings.HasPrefix(h, "$6$"):
		return "sha512crypt", "sha512crypt", "1800"
	case strings.HasPrefix(h, "$5$"):
		return "sha256crypt", "sha256crypt", "7400"
	case strings.HasPrefix(h, "$1$"):
		return "md5crypt", "md5crypt", "500"
	}
	if allHex {
		switch n {
		case 32:
			return "md5/ntlm", "raw-md5", "0"
		case 40:
			return "sha1", "raw-sha1", "100"
		case 64:
			return "sha256", "raw-sha256", "1400"
		case 128:
			return "sha512", "raw-sha512", "1700"
		}
	}
	return "unknown", "", ""
}

// maybeGunzip decompresses a .gz wordlist to a temp file (hashcat/john want
// plain text). Returns the path to use and a cleanup func.
func maybeGunzip(path string) (string, func(), error) {
	if !strings.HasSuffix(path, ".gz") {
		return path, func() {}, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return "", func() {}, err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return "", func() {}, err
	}
	defer gz.Close()
	tmp, err := os.CreateTemp(workTmp(), "ebt-wl-*.txt")
	if err != nil {
		return "", func() {}, err
	}
	if _, err := io.Copy(tmp, gz); err != nil {
		tmp.Close()
		os.Remove(tmp.Name())
		return "", func() {}, err
	}
	tmp.Close()
	return tmp.Name(), func() { os.Remove(tmp.Name()) }, nil
}

func cmdCrack(args []string) {
	os.MkdirAll(workTmp(), 0o755)
	var wl, mode, hash string
	show := false
	for i := 0; i < len(args); i++ {
		switch args[i] {
		case "-w":
			if i+1 < len(args) {
				wl = expand(args[i+1])
				i++
			}
		case "-m":
			if i+1 < len(args) {
				mode = args[i+1]
				i++
			}
		case "--show", "-s":
			show = true
		default:
			hash = args[i]
		}
	}
	if wl == "" || strings.HasPrefix(wl, "$") {
		warn("usage: crack -w <wordlist> <hash>   (e.g. crack -w $wordlist <hash>)")
		return
	}
	if hash == "" {
		warn("no hash given: crack -w <wordlist> <hash>")
		return
	}
	if _, err := os.Stat(wl); err != nil {
		warn("wordlist not found: %s", wl)
		return
	}

	name, johnFmt, hcMode := detectHash(hash)
	if mode == "" {
		mode = hcMode
	}

	wlPath, cleanup, err := maybeGunzip(wl)
	if err != nil {
		errp("crack: %v", err)
		return
	}

	// john needs the hash in a file.
	hf, err := os.CreateTemp(workTmp(), "ebt-hash-*.txt")
	if err != nil {
		errp("crack: %v", err)
		cleanup()
		return
	}
	hf.WriteString(hash + "\n")
	hf.Close()

	var tool string
	var parts []string
	extraClean := func() {}
	if installed("john") {
		tool = "john"
		// fresh one-shot pot so john always cracks and prints the password
		pot, _ := os.CreateTemp(workTmp(), "ebt-pot-*.pot")
		potPath := pot.Name()
		pot.Close()
		os.Remove(potPath)
		extraClean = func() { os.Remove(potPath) }
		parts = []string{"john", "--pot=" + potPath, "--wordlist=" + wlPath}
		if johnFmt != "" {
			parts = append(parts, "--format="+johnFmt)
		}
		parts = append(parts, hf.Name())
	} else if installed("hashcat") {
		tool = "hashcat"
		if mode == "" {
			warn("unknown hash type; specify -m <hashcat-mode>")
			cleanup()
			os.Remove(hf.Name())
			return
		}
		parts = []string{"hashcat", "-m", mode, "-a", "0", hf.Name(), wlPath}
	} else {
		warn("neither john nor hashcat installed")
		cleanup()
		os.Remove(hf.Name())
		return
	}

	done := func() { cleanup(); extraClean(); os.Remove(hf.Name()) }

	cmdStr := strings.Join(parts, " ")
	if show {
		info("type=%s | tool=%s", name, tool)
		info("%s", cmdStr)
		done()
		return
	}
	logLine("$ (crack) %s", cmdStr)
	j := runBg(cmdStr)
	if j != nil {
		go func() {
			<-j.done
			done()
		}()
	} else {
		done()
	}
}
