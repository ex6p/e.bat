package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io/fs"
	"math"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// argOrStdin returns joined args, or reads stdin if no args.
func argOrStdin(args []string) string {
	if len(args) > 0 {
		return strings.Join(args, " ")
	}
	data, _ := os.ReadFile("/dev/stdin")
	return strings.TrimRight(string(data), "\n")
}

func cmdB64(args []string) {
	if len(args) >= 1 && (args[0] == "-d" || args[0] == "decode") {
		in := strings.TrimSpace(strings.Join(args[1:], " "))
		if in == "" {
			in = argOrStdin(nil)
		}
		if b, err := base64.StdEncoding.DecodeString(in); err == nil {
			fmt.Println(string(b))
		} else {
			errp("b64 decode: %v", err)
		}
		return
	}
	fmt.Println(base64.StdEncoding.EncodeToString([]byte(argOrStdin(args))))
}

func cmdHex(args []string) {
	if len(args) >= 1 && (args[0] == "-d" || args[0] == "decode") {
		in := strings.TrimSpace(strings.Join(args[1:], " "))
		if in == "" {
			in = argOrStdin(nil)
		}
		if b, err := hex.DecodeString(in); err == nil {
			fmt.Println(string(b))
		} else {
			errp("hex decode: %v", err)
		}
		return
	}
	fmt.Println(hex.EncodeToString([]byte(argOrStdin(args))))
}

func cmdRot13(args []string) {
	in := argOrStdin(args)
	out := make([]rune, 0, len(in))
	for _, r := range in {
		switch {
		case r >= 'a' && r <= 'z':
			out = append(out, 'a'+(r-'a'+13)%26)
		case r >= 'A' && r <= 'Z':
			out = append(out, 'A'+(r-'A'+13)%26)
		default:
			out = append(out, r)
		}
	}
	fmt.Println(string(out))
}

func cmdXor(args []string) {
	if len(args) < 2 {
		warn("usage: xor <key> <text>")
		return
	}
	key := args[0]
	text := strings.Join(args[1:], " ")
	b := []byte(text)
	for i := range b {
		b[i] ^= key[i%len(key)]
	}
	fmt.Printf("hex: %s\n", hex.EncodeToString(b))
	fmt.Printf("raw: %s\n", string(b))
}

func cmdURL(args []string) {
	if len(args) >= 1 && (args[0] == "-d" || args[0] == "decode") {
		in := strings.TrimSpace(strings.Join(args[1:], " "))
		if in == "" {
			in = argOrStdin(nil)
		}
		if s, err := url.QueryUnescape(in); err == nil {
			fmt.Println(s)
		} else {
			errp("url decode: %v", err)
		}
		return
	}
	fmt.Println(url.QueryEscape(argOrStdin(args)))
}

// hashFileOrString hashes a file if the arg is a readable file, else the joined args.
func hashFileOrString(args []string, kind string) {
	in := strings.Join(args, " ")
	var data []byte
	if st, err := os.Stat(in); err == nil && !st.IsDir() {
		data, _ = os.ReadFile(in)
	} else {
		data = []byte(in)
	}
	switch kind {
	case "md5":
		fmt.Printf("%x\n", md5.Sum(data))
	case "sha1":
		fmt.Printf("%x\n", sha1.Sum(data))
	case "sha256":
		fmt.Printf("%x\n", sha256.Sum256(data))
	}
}

func cmdEntropy(args []string) {
	if len(args) < 1 {
		warn("usage: entropy <file>")
		return
	}
	data, err := os.ReadFile(args[0])
	if err != nil {
		errp("entropy: %v", err)
		return
	}
	var freq [256]int
	for _, b := range data {
		freq[b]++
	}
	n := float64(len(data))
	if n == 0 {
		fmt.Println("0.0")
		return
	}
	var h float64
	for _, c := range freq {
		if c == 0 {
			continue
		}
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	fmt.Printf("entropy: %.4f bits/byte (%s)\n", h, args[0])
}

func cmdFindFlag(args []string) {
	if len(args) < 1 {
		warn("usage: findflag <regex> [path]")
		return
	}
	re, err := regexp.Compile(args[0])
	if err != nil {
		errp("findflag: bad regex: %v", err)
		return
	}
	root := "."
	if len(args) >= 2 {
		root = args[1]
	}
	found := 0
	filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		st, err := d.Info()
		if err != nil || st.Size() > 8<<20 { // skip huge files
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		for i, line := range strings.Split(string(data), "\n") {
			if re.MatchString(line) {
				fmt.Printf("%s%s:%d:%s %s%s\n", cCyan, p, i+1, cReset, cDim, strings.TrimSpace(line)+cReset)
				found++
			}
		}
		return nil
	})
	if found == 0 {
		fmt.Println(cDim + "no matches" + cReset)
	}
}
