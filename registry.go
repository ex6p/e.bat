package main

// Param — an option of a module (Metasploit-style), stored in vars.
type Param struct {
	Name     string
	Flag     string // CLI flag (e.g. "-u"); empty -> positional value
	Desc     string
	Default  string
	Required bool
	Bool     bool // flag without a value (e.g. "--dbs")
}

// Tool — a known tool/module.
type Tool struct {
	Name     string
	Cmd      string
	Aliases  []string // alternative binary names (for detection)
	Pkg      string   // package name for install (defaults to Cmd)
	Fixed    []string // fixed args inserted right after Cmd (e.g. subcommands)
	Desc     string
	Params   []Param // module options (set/show options/run)
	Template string  // optional full command template with {param}; overrides builder
}

// Category — a group of tools.
type Category struct {
	Name  string
	Tools []Tool
}

// Registry — the whole tool set. Add tools here; they show up in `tools`/`search`/`use`.
// Any binary can also be run directly by typing its command line.
var Registry = []Category{
	{
		Name: "Information Gathering",
		Tools: []Tool{
			{Name: "nmap", Cmd: "nmap", Desc: "Port and host scanner",
				Params: []Param{
					{Name: "rhosts", Desc: "Target IP/network", Required: true},
					{Name: "ports", Flag: "-p", Desc: "Port range", Default: "1-1000"},
					{Name: "output", Flag: "-oA", Desc: "Output base name"},
				}},
			{Name: "masscan", Cmd: "masscan", Desc: "Fast port scanner"},
			{Name: "rustscan", Cmd: "rustscan", Desc: "Fast port scanner (Rust)"},
			{Name: "whatweb", Cmd: "whatweb", Desc: "Web technology detection",
				Params:   []Param{{Name: "url", Desc: "Target URL", Required: true}},
				Template: "whatweb {url}"},
			{Name: "sublist3r", Cmd: "sublist3r", Desc: "Subdomain enumeration"},
			{Name: "theharvester", Cmd: "theharvester", Desc: "OSINT emails/subdomains"},
			{Name: "dnsrecon", Cmd: "dnsrecon", Desc: "DNS enumeration"},
			{Name: "whois", Cmd: "whois", Desc: "WHOIS lookup",
				Params:   []Param{{Name: "domain", Desc: "Domain", Required: true}},
				Template: "whois {domain}"},
			{Name: "dig", Cmd: "dig", Desc: "DNS queries",
				Params:   []Param{{Name: "domain", Desc: "Domain", Required: true}},
				Template: "dig {domain}"},
			{Name: "amass", Cmd: "amass", Desc: "OWASP subdomain enumeration",
				Params:   []Param{{Name: "domain", Desc: "Domain", Required: true}},
				Template: "amass enum -d {domain}"},
			{Name: "subfinder", Cmd: "subfinder", Desc: "Passive subdomain finder",
				Params:   []Param{{Name: "domain", Desc: "Domain", Required: true}},
				Template: "subfinder -d {domain}"},
			{Name: "fierce", Cmd: "fierce", Desc: "DNS reconnaissance",
				Params:   []Param{{Name: "domain", Desc: "Domain", Required: true}},
				Template: "fierce -dns {domain}"},
			{Name: "dnsmap", Cmd: "dnsmap", Desc: "DNS brute force",
				Params:   []Param{{Name: "domain", Desc: "Domain", Required: true}},
				Template: "dnsmap {domain}"},
			{Name: "enum4linux", Cmd: "enum4linux", Desc: "SMB/NetBIOS enumeration",
				Params:   []Param{{Name: "target", Desc: "Target host", Required: true}},
				Template: "enum4linux -a {target}"},
			{Name: "snmpwalk", Cmd: "snmpwalk", Desc: "SNMP enumeration",
				Params:   []Param{{Name: "target", Desc: "Target host", Required: true}},
				Template: "snmpwalk -v2c -c public {target}"},
		},
	},
	{
		Name: "Web",
		Tools: []Tool{
			{Name: "sqlmap", Cmd: "sqlmap", Desc: "Automated SQL injection",
				Params: []Param{
					{Name: "url", Flag: "-u", Desc: "Target URL with parameter", Required: true},
					{Name: "dbs", Flag: "--dbs", Desc: "Enumerate databases", Default: "1", Bool: true},
				}},
			{Name: "nikto", Cmd: "nikto", Desc: "Web server scanner",
				Params: []Param{{Name: "host", Flag: "-h", Desc: "Target host", Required: true}}},
			{Name: "wpscan", Cmd: "wpscan", Desc: "WordPress scanner",
				Params: []Param{{Name: "url", Flag: "--url", Desc: "Target URL", Required: true}}},
			{Name: "gobuster", Cmd: "gobuster", Fixed: []string{"dir"}, Desc: "Path/DNS/vhost brute force",
				Params: []Param{
					{Name: "url", Flag: "-u", Desc: "Target URL", Required: true},
					{Name: "wordlist", Flag: "-w", Desc: "Wordlist path", Required: true},
				}},
			{Name: "ffuf", Cmd: "ffuf", Desc: "Web endpoint fuzzing"},
			{Name: "wfuzz", Cmd: "wfuzz", Desc: "Web fuzzing"},
			{Name: "dirb", Cmd: "dirb", Desc: "Directory brute force"},
			{Name: "nuclei", Cmd: "nuclei", Desc: "Template-based vuln scanner"},
			{Name: "dirsearch", Cmd: "dirsearch", Desc: "Directory brute force",
				Params: []Param{
					{Name: "url", Flag: "-u", Desc: "Target URL", Required: true},
					{Name: "wordlist", Flag: "-w", Desc: "Wordlist path", Required: true},
				}},
			{Name: "feroxbuster", Cmd: "feroxbuster", Desc: "Recursive content discovery",
				Params: []Param{
					{Name: "url", Flag: "-u", Desc: "Target URL", Required: true},
					{Name: "wordlist", Flag: "-w", Desc: "Wordlist path", Required: true},
				}},
			{Name: "katana", Cmd: "katana", Desc: "Web crawler",
				Params: []Param{{Name: "url", Flag: "-u", Desc: "Target URL", Required: true}}},
			{Name: "httpx", Cmd: "httpx", Desc: "HTTP prober",
				Params: []Param{{Name: "url", Flag: "-u", Desc: "Target URL", Required: true}}},
			{Name: "commix", Cmd: "commix", Desc: "Command injection finder",
				Params: []Param{{Name: "url", Flag: "--url", Desc: "Target URL", Required: true}}},
			{Name: "joomscan", Cmd: "joomscan", Desc: "Joomla scanner",
				Params: []Param{{Name: "url", Flag: "-u", Desc: "Target URL", Required: true}}},
			{Name: "droopescan", Cmd: "droopescan", Desc: "Drupal scanner",
				Params:   []Param{{Name: "url", Flag: "-u", Desc: "Target URL", Required: true}},
				Template: "droopescan scan drupal -u {url}"},
		},
	},
	{
		Name: "Cracking",
		Tools: []Tool{
			{Name: "john", Cmd: "john", Desc: "John the Ripper"},
			{Name: "hashcat", Cmd: "hashcat", Fixed: []string{"-m", "0"}, Desc: "GPU hash cracker",
				Params: []Param{
					{Name: "hash", Desc: "Hash file", Required: true},
					{Name: "wordlist", Desc: "Wordlist path", Required: true},
				}},
			{Name: "hydra", Cmd: "hydra", Desc: "Online login brute force",
				Params: []Param{
					{Name: "user", Flag: "-l", Desc: "Username or user list", Required: true},
					{Name: "pass", Flag: "-P", Desc: "Password or pass list", Required: true},
					{Name: "proto", Desc: "Protocol (ssh, ftp...)", Default: "ssh"},
					{Name: "target", Desc: "host or host:port", Required: true},
				},
				Template: "hydra -l {user} -P {pass} {proto}://{target}"},
			{Name: "medusa", Cmd: "medusa", Desc: "Parallel brute force"},
			{Name: "crunch", Cmd: "crunch", Desc: "Wordlist generator"},
			{Name: "hashid", Cmd: "hashid", Desc: "Hash type identification"},
			{Name: "cewl", Cmd: "cewl", Desc: "Custom wordlist from site",
				Params:   []Param{{Name: "url", Desc: "Target URL", Required: true}},
				Template: "cewl {url}"},
			{Name: "cupp", Cmd: "cupp", Desc: "User password profiler"},
			{Name: "princeprocessor", Cmd: "princeprocessor", Desc: "PRINCE wordlist expansion"},
		},
	},
	{
		Name: "Forensics",
		Tools: []Tool{
			{Name: "binwalk", Cmd: "binwalk", Desc: "Firmware/file analysis",
				Params: []Param{{Name: "file", Desc: "Input file", Required: true}}},
			{Name: "exiftool", Cmd: "exiftool", Desc: "File metadata",
				Params: []Param{{Name: "file", Desc: "Input file", Required: true}}},
			{Name: "foremost", Cmd: "foremost", Desc: "File carving"},
			{Name: "scalpel", Cmd: "scalpel", Desc: "File carving"},
			{Name: "extundelete", Cmd: "extundelete", Desc: "Undelete files"},
			{Name: "volatility", Cmd: "volatility", Desc: "Memory dump analysis"},
			{Name: "strings", Cmd: "strings", Desc: "Extract printable strings"},
			{Name: "testdisk", Cmd: "testdisk", Desc: "Partition recovery"},
			{Name: "photorec", Cmd: "photorec", Desc: "File carving"},
			{Name: "bulk_extractor", Cmd: "bulk_extractor", Desc: "Bulk feature extraction",
				Params:   []Param{{Name: "file", Desc: "Input image/file", Required: true}},
				Template: "bulk_extractor {file}"},
			{Name: "hashdeep", Cmd: "hashdeep", Desc: "Recursive hashing",
				Params:   []Param{{Name: "dir", Desc: "Directory", Required: true}},
				Template: "hashdeep -r {dir}"},
		},
	},
	{
		Name: "Steganography",
		Tools: []Tool{
			{Name: "steghide", Cmd: "steghide", Fixed: []string{"extract"}, Desc: "Hide/extract in images",
				Params: []Param{
					{Name: "file", Flag: "-sf", Desc: "Image file", Required: true},
					{Name: "pass", Flag: "-p", Desc: "Passphrase"},
					{Name: "extract", Flag: "-xf", Desc: "Output file for extracted data"},
				}},
			{Name: "zsteg", Cmd: "zsteg", Desc: "PNG/BMP stego detection"},
			{Name: "stegcracker", Cmd: "stegcracker", Desc: "Steghide passphrase brute force"},
			{Name: "outguess", Cmd: "outguess", Desc: "JPEG stego"},
			{Name: "stegsolve", Cmd: "stegsolve", Desc: "Stego solver (GUI)"},
		},
	},
	{
		Name: "Reversing",
		Tools: []Tool{
			{Name: "gdb", Cmd: "gdb", Desc: "GNU debugger",
				Params: []Param{{Name: "bin", Desc: "Binary to debug", Required: true}}},
			{Name: "radare2", Cmd: "radare2", Aliases: []string{"r2"}, Desc: "Reverse engineering framework"},
			{Name: "r2", Cmd: "r2", Aliases: []string{"radare2"}, Desc: "radare2 alias"},
			{Name: "objdump", Cmd: "objdump", Desc: "Disassembler"},
			{Name: "readelf", Cmd: "readelf", Desc: "ELF header info"},
			{Name: "nm", Cmd: "nm", Desc: "List symbols"},
			{Name: "ltrace", Cmd: "ltrace", Desc: "Library call tracer"},
			{Name: "strace", Cmd: "strace", Desc: "Syscall tracer"},
			{Name: "ghidra", Cmd: "ghidra", Aliases: []string{"analyzeHeadless"}, Desc: "Reverse engineering (GUI)"},
			{Name: "checksec", Cmd: "checksec", Aliases: []string{"checksec.py"}, Desc: "ELF hardening check",
				Params: []Param{{Name: "bin", Flag: "--file", Desc: "Binary", Required: true}}},
			{Name: "ropper", Cmd: "ropper", Desc: "ROP gadget finder",
				Params: []Param{{Name: "bin", Flag: "-f", Desc: "Binary", Required: true}}},
			{Name: "one_gadget", Cmd: "one_gadget", Aliases: []string{"one-gadget"}, Desc: "Find execve gadgets",
				Params:   []Param{{Name: "bin", Desc: "libc binary", Required: true}},
				Template: "one_gadget {bin}"},
		},
	},
	{
		Name: "Network",
		Tools: []Tool{
			{Name: "nc", Cmd: "nc", Desc: "Netcat",
				Params: []Param{
					{Name: "host", Desc: "Target host", Required: true},
					{Name: "port", Desc: "Target port", Required: true},
				}},
			{Name: "ncat", Cmd: "ncat", Desc: "Nmap netcat"},
			{Name: "socat", Cmd: "socat", Desc: "Socket relay"},
			{Name: "tcpdump", Cmd: "tcpdump", Desc: "Packet capture"},
			{Name: "wireshark", Cmd: "wireshark", Desc: "Traffic analyzer (GUI)"},
			{Name: "responder", Cmd: "responder", Desc: "LLMNR/NBT-NS poisoning"},
			{Name: "bettercap", Cmd: "bettercap", Desc: "MITM framework"},
			{Name: "arpspoof", Cmd: "arpspoof", Desc: "ARP spoofing",
				Params: []Param{
					{Name: "iface", Flag: "-i", Desc: "Interface", Required: true},
					{Name: "target", Desc: "Target host", Required: true},
				},
				Template: "arpspoof -i {iface} {target}"},
			{Name: "ettercap", Cmd: "ettercap", Desc: "MITM suite",
				Params:   []Param{{Name: "iface", Flag: "-i", Desc: "Interface", Required: true}},
				Template: "ettercap -T -q -i {iface}"},
			{Name: "mitmproxy", Cmd: "mitmproxy", Desc: "Interactive MITM proxy"},
		},
	},
	{
		Name: "Active Directory",
		Tools: []Tool{
			{Name: "ldapsearch", Cmd: "ldapsearch", Desc: "LDAP queries",
				Params: []Param{
					{Name: "target", Flag: "-H", Desc: "ldap://host", Required: true},
					{Name: "base", Flag: "-b", Desc: "Base DN", Required: true},
				},
				Template: "ldapsearch -x -H {target} -b {base}"},
			{Name: "rpcclient", Cmd: "rpcclient", Desc: "MSRPC client",
				Params:   []Param{{Name: "target", Desc: "Target host", Required: true}},
				Template: "rpcclient -U \"\" {target}"},
			{Name: "smbclient", Cmd: "smbclient", Desc: "SMB client",
				Params:   []Param{{Name: "target", Desc: "//host/share", Required: true}},
				Template: "smbclient -L {target}"},
			{Name: "kerbrute", Cmd: "kerbrute", Desc: "Kerberos user enum",
				Params: []Param{
					{Name: "domain", Flag: "-d", Desc: "Domain", Required: true},
					{Name: "dc", Flag: "--dc", Desc: "DC host", Required: true},
					{Name: "users", Desc: "User list", Required: true},
				},
				Template: "kerbrute userenum -d {domain} --dc {dc} {users}"},
			{Name: "secretsdump", Cmd: "secretsdump.py", Aliases: []string{"secretsdump"}, Desc: "Dump SAM/LSASS secrets",
				Params:   []Param{{Name: "target", Desc: "user@host", Required: true}},
				Template: "secretsdump.py {target}"},
			{Name: "bloodhound", Cmd: "bloodhound-python", Aliases: []string{"bloodhound.py"}, Desc: "BloodHound collector",
				Params: []Param{
					{Name: "user", Flag: "-u", Desc: "Username", Required: true},
					{Name: "pass", Flag: "-p", Desc: "Password", Required: true},
					{Name: "domain", Flag: "-d", Desc: "Domain", Required: true},
					{Name: "dc", Flag: "-ns", Desc: "DC nameserver", Required: true},
				},
				Template: "bloodhound-python -u {user} -p {pass} -d {domain} -ns {dc}"},
		},
	},
	{
		Name: "Wireless",
		Tools: []Tool{
			{Name: "aircrack-ng", Cmd: "aircrack-ng", Desc: "WEP/WPA cracking",
				Params:   []Param{{Name: "cap", Desc: "Capture file", Required: true}},
				Template: "aircrack-ng {cap}"},
			{Name: "airodump-ng", Cmd: "airodump-ng", Desc: "Wireless capture",
				Params:   []Param{{Name: "iface", Desc: "Interface", Required: true}},
				Template: "airodump-ng {iface}"},
			{Name: "reaver", Cmd: "reaver", Desc: "WPS brute force",
				Params: []Param{
					{Name: "iface", Flag: "-i", Desc: "Interface", Required: true},
					{Name: "bssid", Flag: "-b", Desc: "BSSID", Required: true},
				},
				Template: "reaver -i {iface} -b {bssid}"},
			{Name: "wifite", Cmd: "wifite", Desc: "Automated wireless cracking"},
			{Name: "kismet", Cmd: "kismet", Desc: "Wireless detection (GUI)"},
		},
	},
	{
		Name: "Cloud",
		Tools: []Tool{
			{Name: "aws", Cmd: "aws", Desc: "AWS CLI"},
			{Name: "az", Cmd: "az", Desc: "Azure CLI"},
			{Name: "gcloud", Cmd: "gcloud", Desc: "GCP CLI"},
			{Name: "s3scanner", Cmd: "s3scanner", Desc: "S3 bucket scanner",
				Params:   []Param{{Name: "bucket", Desc: "Bucket name", Required: true}},
				Template: "s3scanner scan {bucket}"},
			{Name: "cloud_enum", Cmd: "cloud_enum", Desc: "Cloud asset enumeration",
				Params:   []Param{{Name: "keyword", Flag: "-k", Desc: "Keyword", Required: true}},
				Template: "cloud_enum -k {keyword}"},
		},
	},
	{
		Name: "Tunneling",
		Tools: []Tool{
			{Name: "chisel", Cmd: "chisel", Desc: "Fast TCP/UDP tunnel"},
			{Name: "sshuttle", Cmd: "sshuttle", Desc: "SSH VPN",
				Params: []Param{
					{Name: "host", Flag: "-r", Desc: "user@host", Required: true},
					{Name: "cidr", Desc: "CIDR to route", Required: true},
				},
				Template: "sshuttle -r {host} {cidr}"},
			{Name: "ligolo", Cmd: "ligolo", Desc: "Reverse tunnel"},
			{Name: "frpc", Cmd: "frpc", Desc: "FRP client"},
		},
	},
	{
		Name: "OSINT",
		Tools: []Tool{
			{Name: "sherlock", Cmd: "sherlock", Desc: "Username OSINT",
				Params:   []Param{{Name: "user", Desc: "Username", Required: true}},
				Template: "sherlock {user}"},
			{Name: "maigret", Cmd: "maigret", Desc: "Username OSINT (deep)",
				Params:   []Param{{Name: "user", Desc: "Username", Required: true}},
				Template: "maigret {user}"},
			{Name: "shodan", Cmd: "shodan", Desc: "Shodan CLI",
				Params:   []Param{{Name: "ip", Desc: "IP or query", Required: true}},
				Template: "shodan host {ip}"},
		},
	},
	{
		Name: "Mobile",
		Tools: []Tool{
			{Name: "adb", Cmd: "adb", Desc: "Android debug bridge"},
			{Name: "apktool", Cmd: "apktool", Desc: "APK reverse engineering",
				Params:   []Param{{Name: "apk", Flag: "d", Desc: "APK file", Required: true}},
				Template: "apktool d {apk}"},
			{Name: "jadx", Cmd: "jadx", Desc: "APK decompiler",
				Params:   []Param{{Name: "apk", Desc: "APK file", Required: true}},
				Template: "jadx {apk}"},
			{Name: "frida", Cmd: "frida", Desc: "Dynamic instrumentation",
				Params:   []Param{{Name: "app", Flag: "-U", Desc: "App/package", Required: true}},
				Template: "frida -U {app}"},
			{Name: "objection", Cmd: "objection", Desc: "Runtime mobile explore",
				Params:   []Param{{Name: "app", Flag: "-g", Desc: "App/package", Required: true}},
				Template: "objection -g {app} explore"},
		},
	},
}
