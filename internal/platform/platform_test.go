package platform

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
	"time"

	"networkdoctor/internal/model"
)

func fixture(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestParseTestparmRealOutput(t *testing.T) {
	g, shares := parseTestparm(fixture(t, "testparm.txt"))
	if g["server min protocol"] != "SMB2" || len(shares) != 2 {
		t.Fatalf("%v %v", g, shares)
	}
	docs, pub := shares[0], shares[1]
	if docs.P["valid users"] != "alice" || isYes(docs.P["read only"], true) {
		t.Fatalf("docs: %v", docs.P)
	}
	if !isYes(pub.P["guest ok"], false) || !isYes(pub.P["read only"], true) {
		t.Fatalf("public: %v", pub.P)
	}
	s := buildShare(pub)
	if !s.OpenToEveryone || s.EveryoneCanWrite {
		t.Fatalf("%+v", s)
	}
	_, a := parseTestparm("[x]\n writeable = yes\n public = yes\n")
	if isYes(a[0].P["read only"], true) || !isYes(a[0].P["guest ok"], false) {
		t.Fatalf("aliases: %v", a[0].P)
	}
}

func TestSambaShareLevels(t *testing.T) {
	p := map[string]string{"valid users": "alice @staff", "read only": "yes", "write list": "bob"}
	cases := []struct {
		user   string
		groups []string
		want   int
	}{{"alice", nil, 1}, {"carol", []string{"staff"}, 1}, {"carol", nil, 0}}
	for _, c := range cases {
		if got := sambaShareLevel(p, c.user, c.groups); got != c.want {
			t.Errorf("%s: got %d want %d", c.user, got, c.want)
		}
	}
	if sambaShareLevel(map[string]string{"read only": "no"}, "x", nil) != 2 || sambaShareLevel(map[string]string{"invalid users": "x"}, "x", nil) != 0 {
		t.Error("levels")
	}
	if sambaShareLevel(map[string]string{"valid users": "bob", "write list": "bob"}, "bob", nil) != 2 {
		t.Error("write list")
	}
	if posixLevel(0o750, true, true, false) != 2 || posixLevel(0o750, true, false, true) != 1 || posixLevel(0o750, true, false, false) != 0 || posixLevel(0o644, true, true, false) != 0 {
		t.Error("posix")
	}
	if !hostsAllowMatches("127.0.0.1 192.168.1.", "192.168.1.9") || hostsAllowMatches("10.0.0.0/8", "192.168.1.9") || !hostsAllowMatches("192.168.1.0/24", "192.168.1.9") {
		t.Error("hosts allow")
	}
}

func TestParseSmbstatusRealOutput(t *testing.T) {
	lookup := func(uid int) string { return "uid" }
	sess, files, pids, err := parseSmbstatus([]byte(fixture(t, "smbstatus_open.json")), time.Now(), map[string]string{"127.0.0.1": "a2:00:00:00:00:01"}, lookup)
	if err != nil || len(sess) != 1 {
		t.Fatalf("%v %v", err, sess)
	}
	s := sess[0]
	if s.User != "alice" || s.Client != "127.0.0.1" || s.Protocol != "SMB3_11" || s.Signed != "full" || s.Encrypted != "no" || s.Opens != 1 || s.Device != "" {
		t.Fatalf("%+v", s)
	}
	if s.Kind != "Phone/tablet-like (private MAC)" {
		t.Fatalf("kind %q", s.Kind)
	}
	if len(files) != 1 || files[0].Path != "/srv/share1/a.txt" || files[0].User != "alice" || files[0].Client != "127.0.0.1" {
		t.Fatalf("%+v", files)
	}
	if pids[s.ID] == "" {
		t.Fatal("pid map")
	}
	if _, _, _, err := parseSmbstatus([]byte("not json"), time.Now(), nil, nil); err == nil {
		t.Fatal("bad json must error")
	}
}

func TestParseSambaAuthLogRealOutput(t *testing.T) {
	ev := parseSambaAuthLog(fixture(t, "samba_auth.log"), time.Time{}, time.UTC)
	if len(ev) != 3 {
		t.Fatalf("%+v", ev)
	}
	if ev[0].Result != "FAILED" || ev[0].Reason != "wrong password" || ev[0].User != `WORKGROUP\alice` || ev[0].From != "127.0.0.1" || ev[0].Device != "VM" || ev[0].Auth != "NTLMv2" {
		t.Fatalf("%+v", ev[0])
	}
	if ev[1].Reason != "username does not exist" || ev[2].Result != "Success" {
		t.Fatalf("%+v %+v", ev[1], ev[2])
	}
	if ev[0].Time.Year() != 2026 || ev[0].Time.Hour() != 14 {
		t.Fatalf("time %v", ev[0].Time)
	}
	if got := parseSambaAuthLog(fixture(t, "samba_auth.log"), time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), time.UTC); len(got) != 0 {
		t.Fatal("since filter")
	}
}

func TestProcParsers(t *testing.T) {
	if !parseListening(fixture(t, "proc_net_tcp.txt"), 445) || parseListening(fixture(t, "proc_net_tcp.txt"), 8080) {
		t.Fatal("listening")
	}
	gw := parseRouteGateways(fixture(t, "proc_net_route.txt"))
	if gw["eth0"] != "192.0.2.1" {
		t.Fatalf("%v", gw)
	}
	arp := parseARP("IP address       HW type     Flags       HW address            Mask     Device\n192.168.1.6      0x1         0x2         a2:11:22:33:44:55     *        wlan0\n")
	if arp["192.168.1.6"] != "a2:11:22:33:44:55" {
		t.Fatalf("%v", arp)
	}
}

func TestFirewallParsers(t *testing.T) {
	ufw := "Status: active\n\nTo                         Action      From\n--                         ------      ----\n22/tcp                     ALLOW       Anywhere\nSamba                      ALLOW       192.168.1.0/24\nSamba (v6)                 ALLOW       Anywhere (v6)\n"
	if a, ok := parseUfwStatus(ufw); !a || !ok {
		t.Fatal("ufw with samba")
	}
	if a, ok := parseUfwStatus("Status: active\n22/tcp ALLOW Anywhere\n"); !a || ok {
		t.Fatal("ufw without samba")
	}
	if a, _ := parseUfwStatus("Status: inactive\n"); a {
		t.Fatal("ufw inactive")
	}
	z := parseFirewalldZones("public\n  interfaces: eth0 wlan0\ndocker\n  interfaces: docker0\n")
	if z["wlan0"] != "public" || z["docker0"] != "docker" {
		t.Fatalf("%v", z)
	}
	if !firewalldZoneAllows("ssh samba dhcpv6-client", "") || !firewalldZoneAllows("ssh", "445/tcp") || firewalldZoneAllows("ssh", "80/tcp") {
		t.Fatal("firewalld")
	}
	if v := parseIptablesInput("-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 445 -j ACCEPT\n"); v == nil || !*v {
		t.Fatal("iptables accept 445")
	}
	if v := parseIptablesInput("-P INPUT DROP\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\n"); v == nil || *v {
		t.Fatal("iptables drop")
	}
	if parseIptablesInput("-P INPUT DROP\n-A INPUT -j ufw-before-input\n") != nil {
		t.Fatal("custom chains are unknown")
	}
	if v := parseIptablesInput("-P INPUT ACCEPT\n"); v == nil || !*v {
		t.Fatal("iptables open policy")
	}
	nftDrop := "table inet filter {\n\tchain input {\n\t\ttype filter hook input priority filter; policy drop;\n\t\ttcp dport 22 accept\n\t}\n}\n"
	if v := parseNftRuleset(nftDrop); v == nil || *v {
		t.Fatal("nft drop")
	}
	if v := parseNftRuleset(strings.Replace(nftDrop, "dport 22", "dport { 139, 445 }", 1)); v == nil || !*v {
		// set syntax: accepted by regex only when 445 is on the dport line
		t.Fatal("nft accept set")
	}
}

func TestSELinuxAndPdbedit(t *testing.T) {
	if !parseSELinuxShareLabelOK("system_u:object_r:samba_share_t:s0 /srv/x") || parseSELinuxShareLabelOK("unconfined_u:object_r:var_t:s0 /srv/x") {
		t.Fatal("selinux label")
	}
	if !parseSebool("samba_export_all_rw --> on") || parseSebool("samba_export_all_rw --> off") {
		t.Fatal("sebool")
	}
	if u := parsePdbedit("alice:1001:\nbob:1002:Bob B\n"); len(u) != 2 || u[1] != "bob" {
		t.Fatalf("%v", u)
	}
}

// ---------- packet capture ----------

func frame(src, dst [4]byte, sport, dport int, flags byte) []byte {
	b := make([]byte, 14+20+20)
	b[12], b[13] = 0x08, 0x00
	ip := b[14:]
	ip[0] = 0x45
	ip[9] = 6
	copy(ip[12:16], src[:])
	copy(ip[16:20], dst[:])
	tcp := ip[20:]
	tcp[0], tcp[1] = byte(sport>>8), byte(sport)
	tcp[2], tcp[3] = byte(dport>>8), byte(dport)
	tcp[13] = flags
	return b
}

func TestCaptureFramesAndTcpdumpLines(t *testing.T) {
	a := newTraceAgg("test")
	phone, pc := [4]byte{192, 168, 1, 6}, [4]byte{192, 168, 1, 5}
	feed := func(b []byte) {
		p, ok := parseFrame(b)
		if !ok {
			t.Fatal("frame not parsed")
		}
		a.feedPacket(p)
	}
	feed(frame(phone, pc, 51234, 445, 0x02)) // SYN
	feed(frame(phone, pc, 51234, 445, 0x02)) // SYN retransmit
	feed(frame(pc, phone, 445, 51234, 0x12)) // SYN-ACK
	feed(frame(phone, pc, 51234, 445, 0x10)) // plain ACK: ignored
	feed(frame(phone, pc, 51234, 80, 0x02))  // other port: ignored
	if _, ok := parseFrame([]byte{1, 2, 3}); ok {
		t.Fatal("short frame")
	}
	r := a.Snapshot()
	if len(r.Sources) != 1 || r.Sources[0].IP != "192.168.1.6" || r.Sources[0].Attempts != 2 || r.Sources[0].Answered != 1 {
		t.Fatalf("%+v", r.Sources)
	}
	b := newTraceAgg("t2")
	b.feedTcpdumpLine("12:00:01.1 IP 10.0.0.9.50000 > 10.0.0.1.445: Flags [S], seq 1, win 64240")
	b.feedTcpdumpLine("12:00:01.2 IP 10.0.0.1.445 > 10.0.0.9.50000: Flags [S.], seq 2, ack 2")
	b.feedTcpdumpLine("12:00:01.3 IP 10.0.0.9.50000 > 10.0.0.1.445: Flags [.], ack 3")
	b.feedTcpdumpLine("garbage")
	if r := b.Snapshot(); len(r.Sources) != 1 || r.Sources[0].Attempts != 1 || r.Sources[0].Answered != 1 {
		t.Fatalf("%+v", r.Sources)
	}
}

// ---------- Windows mapping ----------

const winJSON = `{
 "isAdmin": true,
 "networks": [{"name":"Wi-Fi","ipv4":"192.168.1.5","prefix":24,"gateway":"192.168.1.1","hasGateway":true,"category":"Public","profile":"MSG_TE-Data 2","virtual":false},
              {"name":"VMware Network Adapter VMnet1","ipv4":"192.168.115.1","prefix":24,"gateway":"","hasGateway":false,"category":"","profile":"","virtual":true}],
 "serverRunning": true, "listening": true,
 "shares": [{"name":"Users","path":"C:\\Users","exists":true,
   "shareAces":[{"name":"Everyone","sid":"S-1-1-0","type":"Allow","right":"Full"}],
   "ntfsAces":[{"name":"Everyone","sid":"S-1-1-0","type":"Allow","mask":1245631,"inheritOnly":false}]}],
 "smb": {"smb2": true, "smb1": true, "sign": false, "enc": false},
 "fwRules": [{"name":"FPS-SMB-In-TCP","enabled":true,"profile":"Public","action":"Allow"},{"name":"x","enabled":false,"profile":"Domain","action":"Allow"}],
 "fwProducts": ["Windows Defender Firewall","AVG Antivirus"],
 "wfpDeny": [{"provider":"AVG","name":"\"Windows Networking In Public\" rule, result=Deny"}],
 "audit": false,
 "blocked": [{"time":"2026-11-21T10:00:00.0000000Z","source":"192.168.1.6"}],
 "logons": [{"time":"2026-11-21T10:01:00.0000000Z","result":"FAILED","user":"PC\\mike","from":"192.168.1.6","device":"ANDROID","auth":"NTLM","reason":"wrong password"}],
 "accounts": [{"name":"Guest","enabled":true,"passwordRequired":false,"sid":"S-1-5-21-1-2-3-501"},{"name":"mike","enabled":true,"passwordRequired":true,"sid":"S-1-5-21-1-2-3-1001"}],
 "policy": {"forceGuest": 0, "limitBlank": 1, "ntlm": null},
 "errors": []
}`

func TestMapWindowsFacts(t *testing.T) {
	var wf winFacts
	if err := json.Unmarshal([]byte(winJSON), &wf); err != nil {
		t.Fatal(err)
	}
	f := mapWinFacts(wf, "192.168.1.6")
	if !f.Privileged || f.OS != "windows" || len(f.Networks) != 2 {
		t.Fatalf("%+v", f)
	}
	n := f.Networks[0]
	if !n.Primary || n.SMBAllowed == nil || !*n.SMBAllowed || n.Category != "Public" {
		t.Fatalf("%+v", n)
	}
	if f.Networks[1].Primary || f.Networks[1].SMBAllowed != nil {
		t.Fatalf("virtual: %+v", f.Networks[1])
	}
	if len(f.SecuritySoftware) != 1 || f.SecuritySoftware[0] != "AVG Antivirus" || len(f.ThirdPartyDeny) != 1 {
		t.Fatalf("%v %v", f.SecuritySoftware, f.ThirdPartyDeny)
	}
	if f.BlockLogging == nil || *f.BlockLogging || len(f.Blocked) != 1 || f.Blocked[0].Time.Year() != 2026 || !f.GuestEnabled || !f.SharesKnown {
		t.Fatalf("%+v", f)
	}
	s := f.Shares[0]
	if !s.ProfilesRoot || !s.OpenToEveryone || !s.EveryoneCanWrite || len(s.Perms) < 2 {
		t.Fatalf("%+v", s)
	}
	ids := map[string]bool{}
	for _, p := range f.PlatformFindings {
		ids[p.ID] = true
	}
	if !ids["smb1"] || ids["smb2"] || ids["ntlm"] {
		t.Fatalf("platform findings: %v", ids)
	}
	if f.Logons[0].Reason != "wrong password" {
		t.Fatalf("%+v", f.Logons)
	}
}

func TestWindowsAccessMath(t *testing.T) {
	tok := tokenSet([]string{"s-1-1-0", "S-1-5-21-1-2-3-1001"})
	ntfs := []winACE{{SID: "S-1-1-0", Type: "Allow", Mask: 1179817}, {SID: "S-1-5-21-1-2-3-1001", Type: "Allow", Mask: 1245631}}
	if winNtfsLevel(tok, ntfs) != 2 {
		t.Fatal("modify")
	}
	ntfs = append(ntfs, winACE{SID: "S-1-5-21-1-2-3-1001", Type: "Deny", Mask: 342})
	if winNtfsLevel(tok, ntfs) != 1 {
		t.Fatal("deny write")
	}
	if winNtfsLevel(tok, []winACE{{SID: "S-1-1-0", Type: "Allow", Mask: 2032127, InheritOnly: true}}) != 0 {
		t.Fatal("inherit only")
	}
	if winLevelFromMask(0xA0000000) != 1 || winLevelFromMask(268435456) != 3 || winLevelFromMask(2032127) != 3 {
		t.Fatal("masks")
	}
	if winShareLevel(tok, []winACE{{SID: "S-1-1-0", Type: "Allow", Right: "Read"}, {SID: "S-1-5-21-1-2-3-1001", Type: "Allow", Right: "Change"}}) != 2 ||
		winShareLevel(tok, []winACE{{SID: "S-1-1-0", Type: "Allow", Right: "Full"}, {SID: "S-1-1-0", Type: "Deny", Right: "Full"}}) != 0 {
		t.Fatal("share levels")
	}
}

// ---------- macOS ----------

const sharingList = "List of Share Points\n\nname:\t\tPublic\npath:\t\t/Users/me/Public\nafp:\t\t{\n\tname:\t\tPublic\n\tshared:\t\t0\n\tguest access:\t0\n}\nsmb:\t\t{\n\tname:\t\tPublic\n\tshared:\t\t1\n\tguest access:\t1\n\tdirectory mask:\t0755\n}\n\nname:\t\tPrivate\npath:\t\t/Users/me/Private\nafp:\t\t{\n\tshared:\t\t1\n}\nsmb:\t\t{\n\tshared:\t\t0\n\tguest access:\t0\n}\n"

func TestParseMacSharing(t *testing.T) {
	s := parseSharingList(sharingList)
	if len(s) != 1 || s[0].Name != "Public" || s[0].Path != "/Users/me/Public" || !s[0].Guest {
		t.Fatalf("%+v", s)
	}
	ips := parseLsofClients("smbd 1 root 5u IPv4 0 0t0 TCP 192.168.1.5:445->192.168.1.6:51234 (ESTABLISHED)\nsmbd 1 root 6u IPv4 0 0t0 TCP 192.168.1.5:445->192.168.1.6:51235 (ESTABLISHED)\n")
	if len(ips) != 1 || ips[0] != "192.168.1.6" {
		t.Fatalf("%v", ips)
	}
}

var _ = model.Bool

// Windows PowerShell 5.1 writes a one-item list as a bare object and an empty list as null.
func TestWindowsOneItemListsAndNulls(t *testing.T) {
	js := `{"isAdmin":true,
	 "networks": {"name":"Ethernet","ipv4":"10.0.0.5","prefix":24,"gateway":"10.0.0.1","hasGateway":true,"category":"Private","profile":"Home","virtual":false},
	 "serverRunning": true, "listening": true,
	 "shares": {"name":"Docs","path":"D:\\Docs","exists":true,"shareAces":{"name":"mike","sid":"S-1-5-21-1-2-3-1001","type":"Allow","right":"Change"},"ntfsAces":null},
	 "fwRules": {"name":"FPS-SMB-In-TCP","enabled":true,"profile":"Private, Domain","action":"Allow"},
	 "fwProducts": "Windows Defender Firewall", "wfpDeny": null, "audit": null,
	 "blocked": null, "logons": {"time":"2026-11-21T10:01:00Z","result":"Success","user":"PC\\mike","from":"10.0.0.9","device":"","auth":"NTLM","reason":""},
	 "accounts": null, "policy": {}, "errors": "firewall products: boom"}`
	var wf winFacts
	if err := json.Unmarshal([]byte(js), &wf); err != nil {
		t.Fatal(err)
	}
	f := mapWinFacts(wf, "")
	if len(f.Networks) != 1 || len(f.Shares) != 1 || len(f.Logons) != 1 || len(f.Errors) != 1 || f.Networks[0].SMBAllowed == nil || !*f.Networks[0].SMBAllowed {
		t.Fatalf("%+v", f)
	}
	if len(f.Shares[0].Perms) != 1 || f.Shares[0].OpenToEveryone {
		t.Fatalf("%+v", f.Shares[0])
	}
}
