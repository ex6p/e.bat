package main

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// ---------------------------------------------------------------------------
// e.wget — native wget-like downloader (stdlib only).
// The system wget is never touched.
// ---------------------------------------------------------------------------

type wgetOpts struct {
	out       string
	dir       string
	ua        string
	input     string
	quiet     bool
	cont      bool
	noCheck   bool
	spider    bool
	recursive bool
	level     int
	timeout   int
	tries     int
}

func wgetUsage() {
	fmt.Println(`e.wget — native wget-like downloader (stdlib only)

  e.wget <url> [flags]
  e.wget -i <urls.txt> [flags]
flags:
  -O <file>        output file ('-' = stdout)
  -P <dir>         output directory
  -i <file>        read URLs from file
  -c               continue partial download
  -q               quiet
  -U <ua>          User-Agent
  -T <sec>         timeout (default 30)
  -t <n>           retries (default 3)
  --no-check-certificate
  --spider         check only (no download)
  -r -l <n>        recursive (same host, depth n)`)
}

func cmdEWget(args []string) {
	o := wgetOpts{timeout: 30, tries: 3, level: 2}
	var urls []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		next := func() string {
			if i+1 < len(args) {
				i++
				return args[i]
			}
			return ""
		}
		switch {
		case a == "-O":
			o.out = next()
		case a == "-P":
			o.dir = next()
		case a == "-i":
			o.input = next()
		case a == "-U":
			o.ua = next()
		case a == "-c":
			o.cont = true
		case a == "-q":
			o.quiet = true
		case a == "-T":
			o.timeout, _ = strconv.Atoi(next())
		case a == "-t":
			o.tries, _ = strconv.Atoi(next())
		case a == "--no-check-certificate":
			o.noCheck = true
		case a == "--spider":
			o.spider = true
		case a == "-r":
			o.recursive = true
		case a == "-l":
			o.level, _ = strconv.Atoi(next())
		case strings.HasPrefix(a, "-"):
		default:
			urls = append(urls, a)
		}
	}

	if o.input != "" {
		if b, err := os.ReadFile(o.input); err == nil {
			for _, l := range strings.Split(string(b), "\n") {
				if l = strings.TrimSpace(l); l != "" && !strings.HasPrefix(l, "#") {
					urls = append(urls, l)
				}
			}
		} else {
			errp("e.wget: %v", err)
			return
		}
	}
	if len(urls) == 0 {
		wgetUsage()
		return
	}

	client := &http.Client{
		Timeout: time.Duration(o.timeout) * time.Second,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 10 {
				return fmt.Errorf("too many redirects")
			}
			return nil
		},
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: o.noCheck}},
	}

	seen := map[string]bool{}
	for _, u := range urls {
		wgetOne(client, o, u, 0, seen)
	}
}

func wgetOne(client *http.Client, o wgetOpts, rawurl string, depth int, seen map[string]bool) {
	if seen[rawurl] {
		return
	}
	seen[rawurl] = true

	req, err := http.NewRequest("GET", rawurl, nil)
	if err != nil {
		errp("e.wget: %s: %v", rawurl, err)
		return
	}
	if o.ua != "" {
		req.Header.Set("User-Agent", o.ua)
	}

	var size int64 = -1
	var status int
	var resp *http.Response

	for attempt := 0; attempt <= o.tries; attempt++ {
		if o.cont {
			if fi, err := os.Stat(wgetTarget(o, rawurl)); err == nil && fi.Size() > 0 {
				req.Header.Set("Range", fmt.Sprintf("bytes=%d-", fi.Size()))
			}
		}
		resp, err = client.Do(req)
		if err == nil {
			break
		}
		if attempt == o.tries {
			errp("e.wget: %s: %v", rawurl, err)
			return
		}
		time.Sleep(time.Second)
	}
	defer resp.Body.Close()
	status = resp.StatusCode
	size = resp.ContentLength

	if o.spider {
		if !o.quiet {
			fmt.Printf("%s -> %d (%d bytes)\n", rawurl, status, size)
		}
		return
	}
	if status >= 400 {
		errp("e.wget: %s: HTTP %d", rawurl, status)
		return
	}

	outPath := wgetTarget(o, rawurl)
	if o.out == "-" {
		io.Copy(os.Stdout, resp.Body)
		return
	}
	if err := os.MkdirAll(filepath.Dir(outPath), 0o755); err != nil {
		errp("e.wget: %v", err)
		return
	}

	var f *os.File
	if o.cont && size > 0 {
		if fi, err := os.Stat(outPath); err == nil && fi.Size() > 0 {
			f, err = os.OpenFile(outPath, os.O_APPEND|os.O_WRONLY, 0o644)
		}
	}
	if f == nil {
		f, err = os.Create(outPath)
		if err != nil {
			errp("e.wget: %v", err)
			return
		}
	}
	defer f.Close()

	if !o.quiet {
		fmt.Printf("%s -> %s (%d bytes)\n", rawurl, outPath, size)
	}
	written, _ := io.Copy(f, resp.Body)
	if !o.quiet {
		fmt.Printf("  saved %d bytes\n", written)
	}

	if o.recursive && depth < o.level {
		if b, err := os.ReadFile(outPath); err == nil {
			ct := resp.Header.Get("Content-Type")
			if strings.Contains(ct, "html") || strings.Contains(string(b), "<html") {
				base, _ := url.Parse(rawurl)
				for _, link := range extractLinks(string(b)) {
					ref, err := url.Parse(link)
					if err != nil {
						continue
					}
					abs := base.ResolveReference(ref)
					if abs.Host != base.Host {
						continue
					}
					wgetOne(client, o, abs.String(), depth+1, seen)
				}
			}
		}
	}
}

func wgetTarget(o wgetOpts, rawurl string) string {
	name := "index.html"
	if u, err := url.Parse(rawurl); err == nil {
		if p := strings.TrimPrefix(u.Path, "/"); p != "" {
			name = filepath.Base(p)
		}
	}
	if o.out != "" && o.out != "-" {
		if fi, err := os.Stat(o.out); err == nil && fi.IsDir() {
			return filepath.Join(o.out, name)
		}
		return filepath.Join(o.dir, o.out)
	}
	return filepath.Join(o.dir, name)
}

var linkRe = regexp.MustCompile(`(?i)(?:href|src)\s*=\s*"([^"]+)"`)

func extractLinks(html string) []string {
	var out []string
	for _, m := range linkRe.FindAllStringSubmatch(html, -1) {
		out = append(out, m[1])
	}
	return out
}
