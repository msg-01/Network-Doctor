//go:build linux

package platform

import (
	"sync"
	"syscall"
)

func htons(i uint16) uint16 { return (i<<8)&0xff00 | i>>8 }

// startPacketCapture listens on every interface with an AF_PACKET socket (no libpcap, no tcpdump needed).
func startPacketCapture() (Trace, error) {
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, int(htons(syscall.ETH_P_ALL)))
	if err != nil {
		return nil, err
	}
	tv := syscall.NsecToTimeval(300 * 1e6)
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
	agg := newTraceAgg("packet capture (built in)")
	stopCh := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer syscall.Close(fd)
		buf := make([]byte, 65536)
		for {
			select {
			case <-stopCh:
				return
			default:
			}
			n, _, err := syscall.Recvfrom(fd, buf, 0)
			if err != nil {
				if err == syscall.EAGAIN || err == syscall.EINTR || err == syscall.EWOULDBLOCK {
					continue
				}
				return
			}
			if p, ok := parseFrame(buf[:n]); ok {
				agg.feedPacket(p)
			}
		}
	}()
	var once sync.Once
	return &captureTrace{agg: agg, doneCh: done, stop: func() { once.Do(func() { close(stopCh) }) }}, nil
}
