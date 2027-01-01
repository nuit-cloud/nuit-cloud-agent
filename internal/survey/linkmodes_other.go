//go:build !linux

package survey

func supportedLinkModes(string) []uint32 { return nil }
