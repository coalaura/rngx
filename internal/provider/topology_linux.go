package provider

import (
	"strconv"
	"strings"
)

func topology() cacheSizes {
	sizes := defaultSizes()

	for index := range 12 {
		path := "/sys/devices/system/cpu/cpu0/cache/index" + strconv.Itoa(index) + "/"

		kind := attribute(path + "type")
		if kind != "Data" && kind != "Unified" {
			continue
		}

		line, _ := strconv.Atoi(attribute(path + "coherency_line_size"))
		if line >= 32 && line <= 256 && line&(line-1) == 0 {
			sizes.line = line
		}

		size, err := strconv.Atoi(strings.TrimSuffix(attribute(path+"size"), "K"))
		if err != nil || size < 4 || size > 512<<10 {
			continue
		}

		switch attribute(path + "level") {
		case "1":
			sizes.first = size << 10
		case "2":
			sizes.second = size << 10
		case "3", "4":
			sizes.last = size << 10
		}
	}

	return sizes
}
