package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/sha1"
	"crypto/tls"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

const gofuzzyLogo = `       *        .        *
   ___    ___  *   ___    ___
  | . |  | . ||___|  _|  |   \
  |   |  |   ||   |_|    |   |
  |___|  |___||___|___|  |___|
      .        *        .`

// ---------------------------------------------------------------------------
// e.gofuzzy — native GoFuzzy (shellrausch/gofuzzy) core, adapted to e.bat.
// Web directory/file finder + HTTP request fuzzer. FUZZ anywhere in the
// request (URL, header, body, method, extension) is replaced by a payload.
// stdlib only; the original gofuzzy binary is never touched.
// ---------------------------------------------------------------------------

type gofuzzyOpts struct {
	ctx         context.Context
	cancel      context.CancelFunc
	urlRaw      string
	wordlist    string
	requestFile string
	rawReq      []byte
	baseHost    string
	method      string
	hideCodes   map[int]bool
	hideLines   map[int]bool
	hideLength  map[int]bool
	hideWords   map[int]bool
	hideHeader  map[int]bool
	matchCodes  map[int]bool
	matchSize   int
	matchWords  int
	matchLines  int
	matchRe     string
	filterSize  int
	filterWords int
	filterLines int
	filterRe    string
	autoCal     bool
	calSizeMin  int
	calSizeMax  int
	calWordMin  int
	calWordMax  int
	calLineMin  int
	calLineMax  int
	calStatus   int
	calHash     string
	calTokens   map[string]bool
	calBody     string
	seen        map[string]int
	seenMu      *sync.Mutex
	cacheDir    string
	rate        int
	replay      string
	exts        []string
	header      string
	ua          string
	cookie      string
	data        string
	outFile     string
	outFormat   string
	threads     int
	timeout     int
	sleep       int
	follow      bool
	progress    bool
	show404     bool
	silent      bool
}

type gfRequest struct {
	url     string
	data    string
	method  string
	payload string
	ext     string
	retries uint8
	header  map[string]string
}

type gfResult struct {
	ContentLength int
	NumWords      int
	StatusCode    int
	NumLines      int
	HeaderSize    int
	Payload       string
	Body          string `json:"-"`
}

func gofuzzyUsage() {
	fmt.Println(`e.gofuzzy — web dir/file finder + HTTP fuzzer (GoFuzzy core, stdlib)

  e.gofuzzy -u <host/url> -w <wordlist> [flags]
  FUZZ anywhere (URL, header, body, method, ext) is replaced by a payload.
flags:
  -m <method>      HTTP method (GET/POST/FUZZ)
  -d <data>        body (FUZZ allowed)
  -H <header>      header "K: V" (repeat/comma)
  -a <ua>          User-Agent
  -c <cookie>      Cookie
  -x <ext,...>     extensions (.php,.bak)
  -hc <codes>      hide codes (404 default)
  -hl <lines> -hh <chars> -hw <words> -hr <headerlen>
  -mc <codes> -ms <size> -mw <words> -ml <lines> -mr <regex>  (match)
  -fs <size> -fw <words> -fl <lines> -fr <regex>              (filter)
  -ac              auto-calibrate (filter baseline)
  -rate <n>        requests/sec (0 = unlimited)
  -replay-proxy <url>
  -t <threads>     concurrency (default 50)
  -to <ms>         timeout ms (default 10000)
  -s <ms>          sleep per request
  -f               follow redirects
  -404             show 404
  -o <file> -of txt|csv|json
  -p               progress
  -q               quiet (no header)
  -request <file>  fuzz FUZZ inside a raw HTTP request file (overrides -u/-m/-d/-H)`)
}

func cmdEGofuzzy(args []string) {
	quiet := false
	for _, a := range args {
		if a == "-q" {
			quiet = true
		}
	}
	if !quiet {
		fmt.Print(cGreen + gofuzzyLogo + cReset + "\n")
		fmt.Printf("%se.gofuzzy %s — fast web content fuzzer (FUZZ anywhere)%s\n", cDim, emapVersion, cReset)
		fmt.Printf("%s-mc/-ms/-mw/-ml/-mr match · -fs/-fw/-fl/-fr filter · -ac auto-calibrate · -t threads · -rate req/s%s\n\n", cDim, cReset)
	}
	o := gofuzzyOpts{method: "GET", threads: 50, timeout: 10000, progress: true}
	o.ctx, o.cancel = context.WithCancel(context.Background())
	o.seenMu = &sync.Mutex{}
	defer o.cancel()
	if fi, err := os.Stdin.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
		exec.Command("stty", "isig").Run()
		defer exec.Command("stty", "-isig").Run()
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, os.Interrupt)
		defer signal.Stop(sig)
		go func() {
			select {
			case <-sig:
				o.cancel()
			case <-o.ctx.Done():
			}
		}()
	}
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
		case a == "-u":
			o.urlRaw = next()
		case a == "-w":
			o.wordlist = next()
		case a == "-m":
			o.method = strings.ToUpper(next())
		case a == "-d":
			o.data = next()
		case a == "-H":
			o.header = next()
		case a == "-a":
			o.ua = next()
		case a == "-c":
			o.cookie = next()
		case a == "-x":
			o.exts = strings.Split(next(), ",")
		case a == "-hc":
			o.hideCodes = parseIntSet(next())
		case a == "-hl":
			o.hideLines = parseIntSet(next())
		case a == "-hh":
			o.hideLength = parseIntSet(next())
		case a == "-hw":
			o.hideWords = parseIntSet(next())
		case a == "-hr":
			o.hideHeader = parseIntSet(next())
		case a == "-mc":
			o.matchCodes = parseIntSet(next())
		case a == "-ms":
			o.matchSize, _ = strconv.Atoi(next())
		case a == "-mw":
			o.matchWords, _ = strconv.Atoi(next())
		case a == "-ml":
			o.matchLines, _ = strconv.Atoi(next())
		case a == "-mr":
			o.matchRe = next()
		case a == "-fs":
			o.filterSize, _ = strconv.Atoi(next())
		case a == "-fw":
			o.filterWords, _ = strconv.Atoi(next())
		case a == "-fl":
			o.filterLines, _ = strconv.Atoi(next())
		case a == "-fr":
			o.filterRe = next()
		case a == "-ac":
			o.autoCal = true
		case a == "-rate":
			o.rate, _ = strconv.Atoi(next())
		case a == "-replay-proxy":
			o.replay = next()
		case a == "-q":
			o.silent = true
		case a == "-t":
			o.threads, _ = strconv.Atoi(next())
		case a == "-to":
			o.timeout, _ = strconv.Atoi(next())
		case a == "-s":
			o.sleep, _ = strconv.Atoi(next())
		case a == "-f":
			o.follow = true
		case a == "-404":
			o.show404 = true
		case a == "-p":
			o.progress = true
		case a == "-o":
			o.outFile = next()
		case a == "-of":
			o.outFormat = strings.ToLower(next())
		case a == "-request":
			o.requestFile = next()
		case strings.HasPrefix(a, "-"):
		default:
			if o.urlRaw == "" {
				o.urlRaw = a
			}
		}
	}

	if o.wordlist == "" || (o.urlRaw == "" && o.requestFile == "") {
		gofuzzyUsage()
		return
	}
	if _, err := os.Stat(o.wordlist); err != nil {
		errp("e.gofuzzy: wordlist not found: %s", o.wordlist)
		return
	}
	if o.requestFile != "" {
		raw, err := os.ReadFile(o.requestFile)
		if err != nil {
			errp("e.gofuzzy: request file: %v", err)
			return
		}
		o.rawReq = raw
	}
	if o.threads < 1 {
		o.threads = 50
	}
	if o.hideCodes == nil {
		o.hideCodes = map[int]bool{}
	}
	if !o.show404 {
		o.hideCodes[404] = true
	}
	if len(o.exts) == 0 || (len(o.exts) == 1 && o.exts[0] == "") {
		o.exts = []string{""}
	}

	var base *url.URL
	var err error
	if o.urlRaw != "" {
		base, err = normalizeGofuzzyURL(o.urlRaw)
		if err != nil {
			errp("e.gofuzzy: %v", err)
			return
		}
		o.baseHost = base.Host
	}

	fuzzPresent := o.rawReq != nil ||
		strings.Contains(baseURLPath(base), "FUZZ") ||
		strings.Contains(o.header, "FUZZ") ||
		strings.Contains(o.data, "FUZZ") ||
		strings.Contains(o.method, "FUZZ") ||
		strings.Contains(o.ua, "FUZZ") ||
		strings.Contains(o.cookie, "FUZZ") ||
		strings.Contains(strings.Join(o.exts, ","), "FUZZ")

	client := &http.Client{
		Timeout: time.Duration(o.timeout) * time.Millisecond,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if !o.follow {
				return http.ErrUseLastResponse
			}
			return nil
		},
		Transport: &http.Transport{
			TLSClientConfig:     &tls.Config{InsecureSkipVerify: true},
			MaxIdleConns:        o.threads * 2,
			MaxIdleConnsPerHost: o.threads,
			MaxConnsPerHost:     o.threads,
			IdleConnTimeout:     90 * time.Second,
		},
	}

	header := splitGofuzzyHeaders(o.header)

	var matchRe, filterRe *regexp.Regexp
	if o.matchRe != "" {
		matchRe, _ = regexp.Compile(o.matchRe)
	}
	if o.filterRe != "" {
		filterRe, _ = regexp.Compile(o.filterRe)
	}

	baseStr := ""
	if base != nil {
		baseStr = strings.TrimSuffix(base.String(), "/")
	}

	// auto-calibration: several baseline requests, filter by min/max range
	if o.autoCal {
		var sizes, words, lines []int
		for i := 0; i < 3; i++ {
			payload := "eBatCal" + strconv.FormatInt(time.Now().UnixNano()%1000000, 10) + strconv.Itoa(i)
			var r *gfResult
			if o.rawReq != nil {
				r, _ = invokeRawGofuzzy(client, o, payload)
			} else if baseStr != "" {
				r, _ = invokeGofuzzy(client, o, &gfRequest{method: o.method, url: baseStr, header: header, data: o.data, ext: "", payload: payload}, false)
			}
			if r != nil {
				sizes = append(sizes, r.ContentLength)
				words = append(words, r.NumWords)
				lines = append(lines, r.NumLines)
				if o.calStatus == 0 {
					o.calStatus = r.StatusCode
				}
				if o.calHash == "" {
					o.calHash, o.calTokens = htmlFingerprint(r.Body)
					o.calBody = r.Body
				}
			}
		}
		if len(sizes) > 0 {
			o.calSizeMin, o.calSizeMax = minInt(sizes), maxInt(sizes)
			o.calWordMin, o.calWordMax = minInt(words), maxInt(words)
			o.calLineMin, o.calLineMax = minInt(lines), maxInt(lines)
			if !o.silent {
				fmt.Printf("%sauto-calibrate: status=%d size=%d..%d words=%d..%d lines=%d..%d (filtered)%s\n", cDim, o.calStatus,
					o.calSizeMin, o.calSizeMax, o.calWordMin, o.calWordMax, o.calLineMin, o.calLineMax, cReset)
			}
		}
	}

	if o.autoCal {
		home, _ := os.UserHomeDir()
		host := o.baseHost
		if host == "" {
			host = baseStr
		}
		host = strings.NewReplacer(":", "_", "/", "_", " ", "_").Replace(host)
		o.cacheDir = filepath.Join(home, ".e.bat", "gofuzzy", host)
		os.MkdirAll(o.cacheDir, 0o755)
		o.seen = loadSeen(o.cacheDir)
		if o.calHash != "" {
			os.WriteFile(filepath.Join(o.cacheDir, "baseline.html"), []byte(o.calBody), 0o644)
			o.seen[o.calHash] = 1
		}
		defer saveSeen(o.cacheDir, o.seen)
	}

	var rateLimiter <-chan time.Time
	if o.rate > 0 {
		t := time.NewTicker(time.Second / time.Duration(o.rate))
		defer t.Stop()
		rateLimiter = t.C
	}

	// producer
	queue := make(chan *gfRequest, o.threads*o.threads)
	var wg sync.WaitGroup
	var done, matched, filtered int64
	var mu sync.Mutex
	var results []gfResult

	fh, err := os.Open(o.wordlist)
	if err != nil {
		errp("e.gofuzzy: %v", err)
		return
	}
	go func() {
		defer fh.Close()
		defer close(queue)
		sc := bufio.NewScanner(fh)
		for sc.Scan() {
			for _, ext := range o.exts {
				req := &gfRequest{method: o.method, url: baseStr, header: header, data: o.data, ext: ext, payload: sc.Text()}
				select {
				case queue <- req:
				case <-o.ctx.Done():
					return
				}
			}
		}
	}()

	// progress (only on a terminal)
	progStop := make(chan struct{})
	if o.progress && !o.silent {
		if fi, err := os.Stdout.Stat(); err == nil && fi.Mode()&os.ModeCharDevice != 0 {
			go func() {
				t := time.NewTicker(75 * time.Millisecond)
				defer t.Stop()
				for {
					select {
					case <-progStop:
						return
					case <-o.ctx.Done():
						return
					case <-t.C:
						fmt.Fprintf(os.Stderr, "\r%sdone=%d matched=%d%s", cDim, atomic.LoadInt64(&done), atomic.LoadInt64(&matched), cReset)
					}
				}
			}()
		}
	}

	for i := 0; i < o.threads; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for r := range queue {
				select {
				case <-o.ctx.Done():
					return
				default:
				}
				if rateLimiter != nil {
					select {
					case <-rateLimiter:
					case <-o.ctx.Done():
						return
					}
				}
				var res *gfResult
				var err error
				if o.rawReq != nil {
					res, err = invokeRawGofuzzy(client, o, r.payload)
				} else {
					res, err = invokeGofuzzy(client, o, r, fuzzPresent)
				}
				atomic.AddInt64(&done, 1)
				if err != nil {
					if os.Getenv("E_DEBUG") != "" {
						errp("e.gofuzzy req: %v", err)
					}
					continue
				}
				if !gofuzzyFilter(o, res, matchRe, filterRe) {
					atomic.AddInt64(&filtered, 1)
					continue
				}
				atomic.AddInt64(&matched, 1)
				mu.Lock()
				results = append(results, *res)
				mu.Unlock()
				if o.progress && progressActive() {
					fmt.Print("\r\033[K")
				}
				printGofuzzyResult(res, o.silent)
				if o.sleep > 0 {
					time.Sleep(time.Duration(o.sleep) * time.Millisecond)
				}
			}
		}()
	}

	if !o.silent {
		fmt.Printf("%s%-8s %-8s %-8s %-8s %-6s %s%s\n", cDim, "CHARS", "WORDS", "LINES", "HEADER", "CODE", "PAYLOAD", cReset)
	}

	wg.Wait()
	close(progStop)
	fmt.Fprintln(os.Stderr)
	if o.ctx.Err() != nil {
		fmt.Printf("%sinterrupted%s\n", cYellow, cReset)
	}
	fmt.Printf("%sdone: %d matched / %d requests (%d filtered)%s\n", cDim, atomic.LoadInt64(&matched), atomic.LoadInt64(&done), atomic.LoadInt64(&filtered), cReset)
	writeGofuzzyOutput(o, results)
}

func normalizeGofuzzyURL(raw string) (*url.URL, error) {
	if !strings.Contains(raw, "://") {
		raw = "http://" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	return u, nil
}

func parseIntSet(s string) map[int]bool {
	m := map[int]bool{}
	for _, p := range strings.Split(s, ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(p)); err == nil {
			m[n] = true
		}
	}
	return m
}

func splitGofuzzyHeaders(s string) map[string]string {
	m := map[string]string{}
	for _, part := range strings.Split(s, ",") {
		if i := strings.IndexByte(part, ':'); i > 0 {
			m[strings.TrimSpace(part[:i])] = strings.TrimSpace(part[i+1:])
		}
	}
	return m
}

func invokeGofuzzy(client *http.Client, o gofuzzyOpts, r *gfRequest, fuzzPresent bool) (*gfResult, error) {
	var req *http.Request
	var err error
	u := r.url
	if !fuzzPresent {
		r.payload = strings.TrimPrefix(r.payload, "/")
		u = r.url + "/" + r.payload + r.ext
	}
	req, err = http.NewRequest(r.method, u, strings.NewReader(r.data))
	if err != nil {
		return nil, err
	}
	if o.ua != "" {
		req.Header.Set("User-Agent", o.ua)
	}
	if o.cookie != "" {
		req.Header.Set("Cookie", o.cookie)
	}
	for h, v := range r.header {
		req.Header.Set(h, v)
	}
	if fuzzPresent {
		req, err = replaceGofuzzyKeyword(o, req, r)
		if err != nil {
			return nil, err
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	cl := len(b)
	return &gfResult{
		ContentLength: cl,
		NumLines:      bytes.Count(b, []byte{'\n'}),
		NumWords:      len(bytes.Fields(b)),
		HeaderSize:    gofuzzyHeaderSize(resp.Header),
		StatusCode:    resp.StatusCode,
		Payload:       r.payload,
		Body:          string(b),
	}, nil
}

func replaceGofuzzyKeyword(o gofuzzyOpts, req *http.Request, r *gfRequest) (*http.Request, error) {
	reqBytes, _ := httputil.DumpRequest(req, true)
	fuzz := []byte("FUZZ")
	payload := []byte(r.payload)
	replaced := bytes.Replace(reqBytes, fuzz, payload, -1)
	replaced = bytes.Replace(replaced, []byte("Fuzz"), payload, -1)
	reqCopy, err := http.ReadRequest(bufio.NewReader(bytes.NewBuffer(replaced)))
	if err != nil {
		return nil, err
	}
	ext := strings.Replace(r.ext, "FUZZ", r.payload, -1)
	u := strings.Replace(req.URL.String()+ext, "FUZZ", r.payload, -1)
	body := strings.Replace(r.data, "FUZZ", r.payload, -1)
	nreq, err := http.NewRequest(reqCopy.Method, u, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	nreq.Header = reqCopy.Header
	return nreq, nil
}

func baseURLPath(u *url.URL) string {
	if u == nil {
		return ""
	}
	return u.Path + "?" + u.RawQuery
}

func invokeRawGofuzzy(client *http.Client, o gofuzzyOpts, payload string) (*gfResult, error) {
	b := bytes.Replace(o.rawReq, []byte("FUZZ"), []byte(payload), -1)
	b = bytes.Replace(b, []byte("Fuzz"), []byte(payload), -1)
	if !bytes.Contains(b, []byte("\n\n")) && !bytes.Contains(b, []byte("\r\n\r\n")) {
		b = append(b, '\n', '\n')
	}
	req, err := http.ReadRequest(bufio.NewReader(bytes.NewBuffer(b)))
	if err != nil {
		return nil, err
	}
	if req.URL.Host == "" {
		host := req.Host
		if host == "" {
			host = o.baseHost
		}
		if host == "" {
			return nil, fmt.Errorf("no host in request (use -u)")
		}
		req.URL.Scheme = "http"
		req.URL.Host = host
	}
	var body []byte
	if req.Body != nil {
		body, _ = io.ReadAll(req.Body)
		req.Body.Close()
	}
	nreq, err := http.NewRequest(req.Method, req.URL.String(), bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	nreq.Header = req.Header
	nreq.Host = req.Host
	resp, err := client.Do(nreq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	data, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return &gfResult{
		ContentLength: len(data),
		NumLines:      bytes.Count(data, []byte{'\n'}),
		NumWords:      len(bytes.Fields(data)),
		HeaderSize:    gofuzzyHeaderSize(resp.Header),
		StatusCode:    resp.StatusCode,
		Payload:       payload,
		Body:          string(data),
	}, nil
}

func gofuzzyHeaderSize(h http.Header) int {
	n := 0
	for k, v := range h {
		n += len(k) + len(strings.Join(v, ""))
	}
	return n
}

func gofuzzyFilter(o gofuzzyOpts, r *gfResult, matchRe, filterRe *regexp.Regexp) bool {
	if o.hideCodes[r.StatusCode] ||
		o.hideLength[r.ContentLength] ||
		o.hideWords[r.NumWords] ||
		o.hideLines[r.NumLines] ||
		o.hideHeader[r.HeaderSize] {
		return false
	}
	if o.autoCal {
		h, tok := htmlFingerprint(r.Body)
		if h == o.calHash || jaccard(tok, o.calTokens) >= 0.85 {
			return false
		}
		if o.seen != nil {
			o.seenMu.Lock()
			c := o.seen[h]
			o.seen[h] = c + 1
			o.seenMu.Unlock()
			if c >= 2 {
				return false
			}
		}
		if (o.calStatus == 0 || r.StatusCode == o.calStatus) &&
			r.ContentLength >= o.calSizeMin && r.ContentLength <= o.calSizeMax {
			return false
		}
	}
	if o.filterSize > 0 && r.ContentLength == o.filterSize {
		return false
	}
	if o.filterWords > 0 && r.NumWords == o.filterWords {
		return false
	}
	if o.filterLines > 0 && r.NumLines == o.filterLines {
		return false
	}
	if filterRe != nil && filterRe.MatchString(r.Body) {
		return false
	}
	if len(o.matchCodes) > 0 && !o.matchCodes[r.StatusCode] {
		return false
	}
	if o.matchSize > 0 && r.ContentLength != o.matchSize {
		return false
	}
	if o.matchWords > 0 && r.NumWords != o.matchWords {
		return false
	}
	if o.matchLines > 0 && r.NumLines != o.matchLines {
		return false
	}
	if matchRe != nil && !matchRe.MatchString(r.Body) {
		return false
	}
	return true
}

func printGofuzzyResult(r *gfResult, silent bool) {
	color := ""
	switch {
	case r.StatusCode >= 200 && r.StatusCode < 300:
		color = cGreen
	case r.StatusCode >= 300 && r.StatusCode < 400:
		color = cCyan
	case r.StatusCode >= 400 && r.StatusCode < 500:
		color = cYellow
	case r.StatusCode >= 500:
		color = cRed
	}
	fmt.Printf("%-8d %-8d %-8d %-8d %s%-6d%s %s\n", r.ContentLength, r.NumWords, r.NumLines, r.HeaderSize, color, r.StatusCode, cReset, r.Payload)
}

func writeGofuzzyOutput(o gofuzzyOpts, results []gfResult) {
	if o.outFile == "" {
		return
	}
	switch o.outFormat {
	case "csv":
		var b strings.Builder
		w := csv.NewWriter(&b)
		w.Write([]string{"chars", "words", "lines", "header", "code", "payload"})
		for _, r := range results {
			w.Write([]string{strconv.Itoa(r.ContentLength), strconv.Itoa(r.NumWords), strconv.Itoa(r.NumLines), strconv.Itoa(r.HeaderSize), strconv.Itoa(r.StatusCode), r.Payload})
		}
		w.Flush()
		os.WriteFile(o.outFile, []byte(b.String()), 0o644)
	case "json":
		b, _ := json.MarshalIndent(results, "", "  ")
		os.WriteFile(o.outFile, b, 0o644)
	default:
		var b strings.Builder
		for _, r := range results {
			b.WriteString(fmt.Sprintf("%d %d %d %d %d %s\n", r.ContentLength, r.NumWords, r.NumLines, r.HeaderSize, r.StatusCode, r.Payload))
		}
		os.WriteFile(o.outFile, []byte(b.String()), 0o644)
	}
	fmt.Printf("%ssaved: %s%s\n", cDim, o.outFile, cReset)
}

func minInt(v []int) int {
	m := v[0]
	for _, x := range v {
		if x < m {
			m = x
		}
	}
	return m
}

func maxInt(v []int) int {
	m := v[0]
	for _, x := range v {
		if x > m {
			m = x
		}
	}
	return m
}

func progressActive() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

var htmlTagRe = regexp.MustCompile(`(?s)<[^>]*>`)
var htmlWSRe = regexp.MustCompile(`\s+`)

func htmlFingerprint(body string) (string, map[string]bool) {
	if len(body) > 262144 {
		body = body[:262144]
	}
	s := htmlTagRe.ReplaceAllString(body, " ")
	s = htmlWSRe.ReplaceAllString(strings.ToLower(s), " ")
	s = strings.TrimSpace(s)
	tok := map[string]bool{}
	for _, w := range strings.Fields(s) {
		tok[w] = true
	}
	return fmt.Sprintf("%x", sha1.Sum([]byte(s))), tok
}

func jaccard(a, b map[string]bool) float64 {
	if len(a) == 0 || len(b) == 0 {
		return 0
	}
	inter := 0
	for k := range a {
		if b[k] {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

func loadSeen(dir string) map[string]int {
	m := map[string]int{}
	b, err := os.ReadFile(filepath.Join(dir, "index.txt"))
	if err != nil {
		return m
	}
	for _, l := range strings.Split(string(b), "\n") {
		f := strings.Fields(l)
		if len(f) == 2 {
			if n, err := strconv.Atoi(f[1]); err == nil {
				m[f[0]] = n
			}
		}
	}
	return m
}

func saveSeen(dir string, m map[string]int) {
	var b strings.Builder
	for k, v := range m {
		fmt.Fprintf(&b, "%s %d\n", k, v)
	}
	os.WriteFile(filepath.Join(dir, "index.txt"), []byte(b.String()), 0o644)
}
