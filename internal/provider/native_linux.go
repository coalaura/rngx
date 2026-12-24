package provider

import (
	"errors"
	"io"
	"io/fs"
	"strings"
)

const (
	dmiPath   = "sys/class/dmi/id/"
	treePath  = "sys/firmware/devicetree/base/"
	clockRoot = "sys/devices/system/clocksource/clocksource0/"
	clockPath = clockRoot + "current_clocksource"
)

var guestMarkers = [...]string{
	"qemu", "kvm", "virtual", "vmware", "xen", "bochs", "seabios", "ovmf", "bhyve", "parallels", "hyper-v", "hyperv", "hvm domu", "amazon ec2", "google compute", "openstack", "ovirt", "innotek", "cloud hypervisor", "firecracker", "nutanix", "digitalocean", "alibaba cloud", "virtio", "linux,dummy-virt", "apple,vz",
}

// Only inspect public platform classes. Never consult serials, UUIDs,
// network addresses or firmware tables containing per-machine data.
func linuxHost(root fs.FS, soc bool) string {
	indicators := [...]string{
		"sys/hypervisor/type",
		"proc/xen",
		"sys/firmware/qemu_fw_cfg",
		"sys/firmware/acpi/tables/WAET",
		treePath + "hypervisor",
		"sys/bus/virtio/devices/virtio0",
	}

	uncertain := false

	for _, path := range indicators {
		_, err := fs.Stat(root, path)
		if err == nil {
			return virtualHost
		}

		uncertain = uncertain || !errors.Is(err, fs.ErrNotExist)
	}

	clock, err := hostField(root, clockPath)
	if guestField(clock) {
		return virtualHost
	}

	uncertain = uncertain || err != nil || !meaningfulField(clock)

	// A guest may select the TSC even with a paravirtual clock available.
	extra := [...]string{clockRoot + "available_clocksource", dmiPath + "board_name", dmiPath + "bios_version", dmiPath + "product_family"}

	for _, path := range extra {
		value, err := hostField(root, path)
		if guestField(value) {
			return virtualHost
		}

		uncertain = uncertain || err != nil && !errors.Is(err, fs.ErrNotExist)
	}

	compatible, err := hostField(root, treePath+"compatible")
	if guestField(compatible) {
		return virtualHost
	}

	if soc {
		uncertain = uncertain || err != nil || !stm32Platform(compatible)
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		uncertain = true
	}

	fields := [...]string{"sys_vendor", "product_name", "board_vendor", "bios_vendor"}
	recognized := false

	for _, name := range fields {
		value, err := hostField(root, dmiPath+name)
		if guestField(value) {
			return virtualHost
		}

		if soc && errors.Is(err, fs.ErrNotExist) {
			continue
		}

		uncertain = uncertain || err != nil || !meaningfulField(value)

		if name == "sys_vendor" || name == "board_vendor" {
			recognized = recognized || nativeVendor(value)
		}
	}

	if !soc {
		switch clock {
		case "tsc", "hpet", "acpi_pm":
		default:
			uncertain = true
		}

		flags := kernelFlags(root)
		if strings.Contains(flags, " hypervisor ") {
			return virtualHost
		}

		uncertain = uncertain || !recognized || !strings.Contains(flags, " rdseed ")
	}

	if uncertain {
		return uncertainHost
	}

	return ""
}

func stm32Platform(compatible string) bool {
	if !strings.HasSuffix(compatible, "\x00") {
		return false
	}

	for entry := range strings.SplitSeq(compatible, "\x00") {
		model, found := strings.CutPrefix(entry, "st,stm32")
		if !found {
			continue
		}

		model = strings.TrimPrefix(model, "mp")
		if len(model) > 0 && model[0] >= '0' && model[0] <= '9' {
			return true
		}
	}

	return false
}

func hostField(root fs.FS, path string) (string, error) {
	file, err := root.Open(path)
	if err != nil {
		return "", err
	}

	defer file.Close()

	var data [512]byte

	count, err := io.ReadFull(file, data[:])
	if !errors.Is(err, io.ErrUnexpectedEOF) {
		if err == nil {
			err = io.ErrShortBuffer
		}

		return "", err
	}

	return strings.ToLower(strings.TrimSpace(string(data[:count]))), nil
}

func kernelFlags(root fs.FS) string {
	file, err := root.Open("proc/cpuinfo")
	if err != nil {
		return ""
	}

	defer file.Close()

	var data [8192]byte

	count, err := io.ReadFull(file, data[:])
	if err != nil && !errors.Is(err, io.ErrUnexpectedEOF) {
		return ""
	}

	text := string(data[:count])

	for {
		line, rest, complete := strings.Cut(text, "\n")
		if !complete || line == "" {
			return ""
		}

		key, value, found := strings.Cut(line, ":")
		if found && strings.TrimSpace(key) == "flags" {
			return " " + strings.ReplaceAll(strings.TrimSpace(value), "\t", " ") + " "
		}

		text = rest
	}
}

func guestField(value string) bool {
	for _, marker := range guestMarkers {
		if strings.Contains(value, marker) {
			return true
		}
	}

	return false
}

func meaningfulField(value string) bool {
	switch value {
	case "", "none", "unknown", "not specified", "default string", "system manufacturer", "system product name", "to be filled by o.e.m.":
		return false
	}

	return !strings.ContainsAny(value, "\x00\r\n")
}

func nativeVendor(value string) bool {
	switch value {
	case "acer", "apple inc.", "asrock", "asustek computer inc.", "dell inc.", "framework", "gigabyte technology co., ltd.", "hewlett-packard", "hp", "hpe", "intel corporation", "lenovo", "micro-star international co., ltd.", "microsoft corporation", "supermicro", "super micro computer, inc.", "system76":
		return true
	}

	return false
}
