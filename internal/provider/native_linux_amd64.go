package provider

import "os"

func nativeCPU() string {
	return linuxHost(os.DirFS("/"), false)
}
