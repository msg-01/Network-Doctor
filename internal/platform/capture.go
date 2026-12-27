package platform

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"networkdoctor/internal/model"
)

var errNoCapture = errors.New("packet capture is not available on this system")

// traceAgg counts, per remote address, how many SMB connection requests (SYN to port 445)
// arrived and how many this machine answered (SYN-ACK from port 445). That is enough to say
// whether a device's request reached us and was accepted - whatever firewall is in between.
type traceAgg struct {
	mu      sync.Mutex
	started time.Time
	method  string
	note    string
	running bool
	src     map[string]*model.TraceSource
	own     map[string]bool // this machine's own addresses: its outgoing requests are not "a device reaching us"
}

func ownAddresses() map[string]bool {
	own := map[string]bool{}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ip, _, err := net.ParseCIDR(a.String()); err == nil && !ip.IsLoopback() { // loopback stays visible (tests, local clients)
				own[ip.String()] = true
			}
		}
	}
	return own
}

// ownAddressesFn is a variable so a test can let its own outgoing requests count (it has no second machine to send from).
var ownAddressesFn = ownAddresses

func newTraceAgg(method string) *traceAgg {
	return &traceAgg{started: time.Now(), method: method, running: true, src: map[string]*model.TraceSource{}, own: ownAddressesFn()}
}

func (a *traceAgg) get(ip string) *model.TraceSource {
	s := a.src[ip]
	if s == nil {
		s = &model.TraceSource{IP: ip, First: time.Now()}
		a.src[ip] = s
	}
	s.Last = time.Now()
	return s
}

func (a *traceAgg) syn(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.own[ip] {
		a.get(ip).Attempts++
	}
}

func (a *traceAgg) synack(ip string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if !a.own[ip] {
		a.get(ip).Answered++
	}
}

func (a *traceAgg) Snapshot() model.TraceResult {
	a.mu.Lock()
	defer a.mu.Unlock()
	r := model.TraceResult{Method: a.method, Running: a.running, Started: a.started, Note: a.note}
	for _, s := range a.src {
		r.Sources = append(r.Sources, *s)
	}
	sort.Slice(r.Sources, func(i, j int) bool { return r.Sources[i].Attempts > r.Sources[j].Attempts })
	return r
}

// ---------- raw frame parsing (Linux AF_PACKET) ----------

type packet struct {
	src, dst         string
	srcPort, dstPort int
	flags            byte
}

// parseFrame reads an Ethernet frame carrying IPv4/IPv6 + TCP.
func parseFrame(b []byte) (packet, bool) {
	if len(b) < 14 {
		return packet{}, false
	}
	et := int(b[12])<<8 | int(b[13])
	off := 14
	if et == 0x8100 && len(b) >= 18 { // VLAN tag
		et = int(b[16])<<8 | int(b[17])
		off = 18
	}
	var p packet
	switch et {
	case 0x0800:
		if len(b) < off+20 || b[off]>>4 != 4 || b[off+9] != 6 {
			return packet{}, false
		}
		ihl := int(b[off]&0x0f) * 4
		p.src = net.IP(b[off+12 : off+16]).String()
		p.dst = net.IP(b[off+16 : off+20]).String()
		off += ihl
	case 0x86dd:
		if len(b) < off+40 || b[off+6] != 6 {
			return packet{}, false
		}
		p.src = net.IP(b[off+8 : off+24]).String()
		p.dst = net.IP(b[off+24 : off+40]).String()
		off += 40
	default:
		return packet{}, false
	}
	if len(b) < off+14 {
		return packet{}, false
	}
	p.srcPort = int(b[off])<<8 | int(b[off+1])
	p.dstPort = int(b[off+2])<<8 | int(b[off+3])
	p.flags = b[off+13]
	return p, true
}

func (a *traceAgg) feedPacket(p packet) {
	const syn, ack = 0x02, 0x10
	switch {
	case p.dstPort == 445 && p.flags&syn != 0 && p.flags&ack == 0:
		a.syn(p.src)
	case p.srcPort == 445 && p.flags&syn != 0 && p.flags&ack != 0:
		a.synack(p.dst)
	}
}

// ---------- tcpdump (macOS, and Linux fallback) ----------

var tcpdumpRe = regexp.MustCompile(`IP6? (\S+)\.(\d+) > (\S+)\.(\d+): Flags \[([A-Za-z.]+)\]`)

// feedTcpdumpLine understands one line of "tcpdump -nn" output.
func (a *traceAgg) feedTcpdumpLine(line string) {
	m := tcpdumpRe.FindStringSubmatch(line)
	if m == nil {
		return
	}
	flags := strings.NewReplacer("E", "", "W", "").Replace(m[5]) // iPhones and Macs add the ECN bits (E, W) to their SYN
	switch {
	case m[4] == "445" && flags == "S":
		a.syn(m[1])
	case m[2] == "445" && flags == "S.":
		a.synack(m[3])
	}
}

type captureTrace struct {
	agg    *traceAgg
	stop   func()
	once   sync.Once
	doneCh chan struct{}
}

func (c *captureTrace) Snapshot() model.TraceResult { return c.agg.Snapshot() }

func (c *captureTrace) Stop() model.TraceResult {
	c.once.Do(func() {
		c.stop()
		if c.doneCh != nil {
			select {
			case <-c.doneCh:
			case <-time.After(2 * time.Second):
			}
		}
		c.agg.mu.Lock()
		c.agg.running = false
		c.agg.mu.Unlock()
	})
	return c.agg.Snapshot()
}

func startTcpdumpTrace(ctx context.Context, bin string, iface string) (Trace, error) {
	cctx, cancel := context.WithCancel(ctx)
	cmd := exec.CommandContext(cctx, bin, "-l", "-nn", "-i", iface, "tcp port 445 and tcp[tcpflags] & tcp-syn != 0")
	out, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return nil, err
	}
	if err := cmd.Start(); err != nil {
		cancel()
		return nil, fmt.Errorf("tcpdump: %w", err)
	}
	agg := newTraceAgg("packet capture (tcpdump)")
	done := make(chan struct{})
	go func() {
		defer close(done)
		sc := bufio.NewScanner(out)
		for sc.Scan() {
			agg.feedTcpdumpLine(sc.Text())
		}
		_ = cmd.Wait()
	}()
	return &captureTrace{agg: agg, stop: cancel, doneCh: done}, nil
}
