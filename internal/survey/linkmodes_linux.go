package survey

import (
	"encoding/binary"
	"runtime"
	"syscall"
	"unsafe"
)

const (
	siocEthtool          = 0x8946
	ethtoolGLinkSettings = 0x4c
	// struct ethtool_link_settings up to link_mode_masks, and where its link_mode_masks_nwords is.
	linkSettingsSize = 48
	nwordsAt         = 15
	// the kernel answers with at most this many words for each of the three masks (it counts them in a signed byte)
	maxMaskWords = 127
)

// ifreq is struct ifreq with ifr_data: the name, then a union of 24 bytes (16 on a 32-bit machine) that starts with the pointer.
type ifreq struct {
	name [syscall.IFNAMSIZ]byte
	data unsafe.Pointer
	_    [24 - unsafe.Sizeof(uintptr(0))]byte
}

// supportedLinkModes asks the port's driver which link modes it supports, as `ethtool <name>` does (ETHTOOL_GLINKSETTINGS). It only reads. nil: it does not say.
func supportedLinkModes(name string) []uint32 {
	if len(name) == 0 || len(name) >= syscall.IFNAMSIZ {
		return nil
	}
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil
	}
	defer syscall.Close(fd)
	ask := func(words int) ([]byte, bool) {
		buf := make([]byte, linkSettingsSize+3*4*words)
		binary.NativeEndian.PutUint32(buf, ethtoolGLinkSettings)
		buf[nwordsAt] = byte(words)
		req := ifreq{data: unsafe.Pointer(&buf[0])}
		copy(req.name[:], name)
		_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), siocEthtool, uintptr(unsafe.Pointer(&req)))
		runtime.KeepAlive(buf)
		return buf, errno == 0
	}
	// asked with no room, the kernel answers how many words it wants, as a negative number
	first, ok := ask(0)
	if !ok {
		return nil
	}
	words := -int(int8(first[nwordsAt]))
	if words <= 0 || words > maxMaskWords {
		return nil
	}
	full, ok := ask(words)
	if !ok || int(int8(full[nwordsAt])) != words {
		return nil
	}
	supported := make([]uint32, words)
	for i := range supported {
		supported[i] = binary.NativeEndian.Uint32(full[linkSettingsSize+4*i:])
	}
	return supported
}
