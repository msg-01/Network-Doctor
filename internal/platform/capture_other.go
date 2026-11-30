//go:build !linux

package platform

func startPacketCapture() (Trace, error) { return nil, errNoCapture }
