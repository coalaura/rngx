package provider

import (
	"io/fs"
	"maps"
	"strings"
	"testing"
	"testing/fstest"
)

type deniedHost struct {
	fs.FS
	path string
}

func (root deniedHost) Open(path string) (fs.File, error) {
	if path == root.path {
		return nil, fs.ErrPermission
	}

	return root.FS.Open(path)
}

func TestLinuxProvenance(t *testing.T) {
	native := fstest.MapFS{
		dmiPath + "sys_vendor":   {Data: []byte("Dell Inc.\n")},
		dmiPath + "board_vendor": {Data: []byte("Dell Inc.\n")},
		dmiPath + "product_name": {Data: []byte("Notebook\n")},
		dmiPath + "bios_vendor":  {Data: []byte("Firmware\n")},
		clockPath:                {Data: []byte("tsc\n")},
		"proc/cpuinfo":           {Data: []byte("flags\t: fpu rdseed\n")},
	}

	if linuxHost(native, false) != "" || linuxHost(native, true) != uncertainHost {
		t.Fatal("wrong native profile")
	}

	unknown := maps.Clone(native)
	unknown[clockPath] = &fstest.MapFile{Data: []byte("other")}

	if linuxHost(unknown, false) != uncertainHost {
		t.Fatal("unrecognized clock qualified")
	}

	for path := range native {
		root := maps.Clone(native)
		delete(root, path)

		if linuxHost(root, false) != uncertainHost {
			t.Fatal("qualified incomplete evidence", path)
		}
	}

	denied := []string{clockPath, "sys/hypervisor/type", dmiPath + "bios_vendor", "proc/cpuinfo", treePath + "hypervisor"}

	for _, path := range denied {
		if linuxHost(deniedHost{FS: native, path: path}, false) != uncertainHost {
			t.Fatal("qualified inaccessible evidence", path)
		}
	}

	guests := map[string]string{
		clockRoot + "available_clocksource": "tsc kvm-clock hpet",
		dmiPath + "board_name":              "VirtualBox",
		dmiPath + "product_name":            "Standard PC (Q35 + ICH9, 2009) QEMU",
		dmiPath + "bios_vendor":             "SeaBIOS",
		clockPath:                           "kvm-clock",
		"proc/cpuinfo":                      "flags : rdseed hypervisor\n",
		"sys/hypervisor/type":               "xen",
		"sys/firmware/qemu_fw_cfg":          "",
		treePath + "compatible":             "linux,dummy-virt\x00",
	}

	for path, value := range guests {
		root := maps.Clone(native)
		root[path] = &fstest.MapFile{Data: []byte(value)}

		if linuxHost(root, false) != virtualHost {
			t.Fatal("ignored conflicting evidence", path)
		}
	}

	native["proc/cpuinfo"] = &fstest.MapFile{Data: []byte("flags : rdseed " + strings.Repeat("x", 8192))}

	if linuxHost(native, false) != uncertainHost {
		t.Fatal("accepted truncated flags")
	}

	soc := fstest.MapFS{
		clockPath:               {Data: []byte("arch_sys_counter")},
		treePath + "compatible": {Data: []byte("board\x00st,stm32mp157\x00")},
	}

	if linuxHost(soc, true) != "" {
		t.Fatal("excluded STM32")
	}

	if stm32Platform("st,stm32-rng\x00") || stm32Platform("st,stm32mp157") || stm32Platform("st,stm32\x00") {
		t.Fatal("accepted incomplete SoC identity")
	}

	if !stm32Compatible("st,stm32mp13-rng\x00") || stm32Compatible("st,stm32-rng") || stm32Compatible("st,stm32-rng-proxy\x00") {
		t.Fatal("incorrect platform driver compatibility")
	}

	soc[treePath+"hypervisor"] = &fstest.MapFile{}

	if linuxHost(soc, true) != virtualHost {
		t.Fatal("qualified virtual STM32")
	}
}
