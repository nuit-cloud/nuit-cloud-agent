package survey

// linkModeMbps is the speed of each link mode in the kernel's order (enum ethtool_link_mode_bit_indices, include/uapi/linux/ethtool.h; generated from
// it); 0 is a bit that says something else, such as the kind of connector or flow control.
var linkModeMbps = [...]int{
	10, 10, 100, 100, 1000, 1000, 0, 0, 0, 0, 0, 0, 10000, 0, 0, 2500, // 0
	0, 1000, 10000, 10000, 0, 20000, 20000, 40000, 40000, 40000, 40000, 56000, 56000, 56000, 56000, 25000, // 16
	25000, 25000, 50000, 50000, 100000, 100000, 100000, 100000, 50000, 1000, 10000, 10000, 10000, 10000, 10000, 2500, // 32
	5000, 0, 0, 0, 50000, 50000, 50000, 50000, 50000, 100000, 100000, 100000, 100000, 100000, 200000, 200000, // 48
	200000, 200000, 200000, 100, 1000, 400000, 400000, 400000, 400000, 400000, 0, 100000, 100000, 100000, 100000, 100000, // 64
	200000, 200000, 200000, 200000, 200000, 400000, 400000, 400000, 400000, 400000, 100, 100, 10, 800000, 800000, 800000, // 80
	800000, 800000, 800000, 10, 10, 10, 10, 200000, 200000, 200000, 200000, 200000, 200000, 400000, 400000, 400000, // 96
	400000, 400000, 400000, 800000, 800000, 800000, 800000, 800000, 800000, 1600000, 1600000, 1600000, 1600000, // 112
}

// maxSpeed is the highest speed among the link modes a port supports, or 0 when that is not certain: no mode with a speed is set, or one this agent
// does not know is, which could be a faster one.
func maxSpeed(supported []uint32) int {
	highest := 0
	for word, bits := range supported {
		for bit := 0; bit < 32; bit++ {
			if bits&(1<<bit) == 0 {
				continue
			}
			mode := word*32 + bit
			if mode >= len(linkModeMbps) {
				return 0
			}
			highest = max(highest, linkModeMbps[mode])
		}
	}
	return highest
}
