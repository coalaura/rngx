package provider

import (
	"strconv"
	"time"
	"unsafe"
)

var (
	serviceMatch     uintptr
	entryMatch       uintptr
	matchingServices uintptr
	matchingService  uintptr
	nextObject       uintptr
	releaseObject    uintptr
	parentEntry      uintptr
	registryID       uintptr
	property         uintptr
	newString        uintptr
	releaseCF        uintptr
	typeID           uintptr
	dictionaryID     uintptr
	numberID         uintptr
	dictionaryValue  uintptr
	numberValue      uintptr
	equalCF          uintptr

	diskKeys = [...]string{"Operations (Read)", "Operations (Write)", "Bytes (Read)", "Bytes (Write)", "Total Time (Read)", "Total Time (Write)"}
)

//go:cgo_import_dynamic io_match IOServiceMatching "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
//go:cgo_import_dynamic io_entry_match IORegistryEntryIDMatching "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
//go:cgo_import_dynamic io_services IOServiceGetMatchingServices "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
//go:cgo_import_dynamic io_service IOServiceGetMatchingService "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
//go:cgo_import_dynamic io_next IOIteratorNext "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
//go:cgo_import_dynamic io_release IOObjectRelease "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
//go:cgo_import_dynamic io_parent IORegistryEntryGetParentEntry "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
//go:cgo_import_dynamic io_id IORegistryEntryGetRegistryEntryID "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
//go:cgo_import_dynamic io_property IORegistryEntryCreateCFProperty "/System/Library/Frameworks/IOKit.framework/Versions/A/IOKit"
//go:cgo_import_dynamic cf_string CFStringCreateWithCString "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
//go:cgo_import_dynamic cf_release CFRelease "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
//go:cgo_import_dynamic cf_type CFGetTypeID "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
//go:cgo_import_dynamic cf_dict_id CFDictionaryGetTypeID "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
//go:cgo_import_dynamic cf_num_id CFNumberGetTypeID "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
//go:cgo_import_dynamic cf_value CFDictionaryGetValue "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
//go:cgo_import_dynamic cf_number CFNumberGetValue "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"
//go:cgo_import_dynamic cf_equal CFEqual "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation"

func (scan *discovery) appendDarwinDisks(sources []Source) []Source {
	class := "IOBlockStorageDriver\x00"

	match, _, _ := callLibSystem(serviceMatch, uintptr(unsafe.Pointer(unsafe.StringData(class))), 0, 0)
	if match == 0 {
		scan.failed("", "storage", errAPI)

		return sources
	}

	var iterator uint32

	// Both IOServiceGetMatching* calls consume the matching dictionary.
	status, _, _ := callLibSystem(matchingServices, 0, match, uintptr(unsafe.Pointer(&iterator)))
	if int32(status) != 0 || iterator == 0 {
		scan.failed("", "storage", errInitialization)

		return sources
	}

	defer callLibSystem(releaseObject, uintptr(iterator), 0, 0)

	seen := make(map[uint64]*activity, maxActivityDevices)
	controllers := make(map[uint64]*activity, maxActivityDevices)
	before := len(sources)

	for range 32 {
		driver, _, _ := callLibSystem(nextObject, uintptr(iterator), 0, 0)
		if driver == 0 {
			break
		}

		identity := entryID(driver)
		parent, controller := physicalProvider(driver)

		callLibSystem(releaseObject, driver, 0, 0)

		if identity == 0 {
			continue
		}

		probe := registerDisk(seen, controllers, parent, controller, func() (counters, error) {
			return blockStatistics(identity)
		})

		if probe == nil {
			continue
		}

		sources = append(sources, probe.source())

		if len(seen) == maxActivityDevices {
			break
		}
	}

	if len(sources) == before {
		scan.failed("", "storage", errInitialization)
	}

	return sources
}

func registerDisk(seen, controllers map[uint64]*activity, parent, controller uint64, read func() (counters, error)) *activity {
	if parent == 0 {
		return nil
	}

	if prior, ok := seen[parent]; ok {
		prior.storage.Aliases++

		return nil
	}

	_, err := read()
	if err != nil {
		return nil
	}

	// Match the physical provider across child processes, even when a
	// different driver alias is encountered first. Registry IDs stay private.
	key := "storage:" + strconv.FormatUint(parent, 16)

	probe := &activity{
		name:    key,
		group:   "storage",
		device:  key,
		storage: &storageInfo{Incomplete: true},
		method:  "IOKit block statistics",
		minimum: 20 * time.Millisecond,
		labels:  []string{"reads", "writes", "bytes", "service-ns"},
		read:    read,
	}

	if controller != 0 {
		probe.device = "controller:" + strconv.FormatUint(controller, 16)

		if prior, ok := controllers[controller]; ok {
			prior.storage.Controller = true
			probe.storage.Controller = true
		} else {
			controllers[controller] = probe
		}
	}

	seen[parent] = probe

	return probe
}

func physicalProvider(driver uintptr) (uint64, uint64) {
	parent := serviceParent(driver)
	if parent == 0 {
		return 0, 0
	}

	defer callLibSystem(releaseObject, parent, 0, 0)

	properties := ioDictionary(parent, "Protocol Characteristics")
	if properties == 0 {
		return 0, 0
	}

	defer callLibSystem(releaseCF, properties, 0, 0)

	location := lookupCF(properties, "Physical Interconnect Location")
	if location == 0 || !matchesCF(location, "Internal") && !matchesCF(location, "External") {
		return 0, 0
	}

	// A common upstream service can serialize multiple devices. Different
	// parents do not rule out more distant shared backing.
	upstream := serviceParent(parent)
	if upstream == 0 {
		return entryID(parent), 0
	}

	defer callLibSystem(releaseObject, upstream, 0, 0)

	return entryID(parent), entryID(upstream)
}

func serviceParent(entry uintptr) uintptr {
	plane := "IOService\x00"

	var parent uint32

	status, _, _ := callLibSystem(parentEntry, entry, uintptr(unsafe.Pointer(unsafe.StringData(plane))), uintptr(unsafe.Pointer(&parent)))
	if int32(status) != 0 {
		return 0
	}

	return uintptr(parent)
}

func entryID(entry uintptr) uint64 {
	var identity uint64

	status, _, _ := callLibSystem(registryID, entry, uintptr(unsafe.Pointer(&identity)), 0)
	if int32(status) != 0 {
		return 0
	}

	return identity
}

func blockStatistics(identity uint64) (counters, error) {
	match, _, _ := callLibSystem(entryMatch, uintptr(identity), 0, 0)
	if match == 0 {
		return counters{}, ErrUnavailable
	}

	driver, _, _ := callLibSystem(matchingService, 0, match, 0)
	if driver == 0 {
		return counters{}, ErrUnavailable
	}

	defer callLibSystem(releaseObject, driver, 0, 0)

	stats := ioDictionary(driver, "Statistics")
	if stats == 0 {
		return counters{}, ErrUnavailable
	}

	defer callLibSystem(releaseCF, stats, 0, 0)

	var fields [6]uint64

	for index, name := range diskKeys {
		value, ok := diskNumberValue(stats, name)
		if !ok {
			return counters{}, ErrUnavailable
		}

		fields[index] = value
	}

	return counters{fields[0], fields[1], fields[2] + fields[3], fields[4] + fields[5]}, nil
}

func diskNumberValue(stats uintptr, name string) (uint64, bool) {
	value := lookupCF(stats, name)
	if !isCFType(value, numberID) {
		return 0, false
	}

	var number int64

	// kCFNumberSInt64Type
	ok, _, _ := callLibSystem(numberValue, value, 4, uintptr(unsafe.Pointer(&number)))

	return uint64(number), byte(ok) != 0 && number >= 0
}

func ioDictionary(entry uintptr, name string) uintptr {
	key := stringCF(name)
	if key == 0 {
		return 0
	}

	defer callLibSystem(releaseCF, key, 0, 0)

	value, _, _ := callDarwin(property, entry, key, 0, 0, 0, 0)
	if value != 0 && !isCFType(value, dictionaryID) {
		callLibSystem(releaseCF, value, 0, 0)

		return 0
	}

	return value
}

func isCFType(value, expected uintptr) bool {
	if value == 0 {
		return false
	}

	actual, _, _ := callLibSystem(typeID, value, 0, 0)
	wanted, _, _ := callLibSystem(expected, 0, 0, 0)

	return actual == wanted
}

func lookupCF(dictionary uintptr, name string) uintptr {
	key := stringCF(name)
	if key == 0 {
		return 0
	}

	defer callLibSystem(releaseCF, key, 0, 0)

	value, _, _ := callLibSystem(dictionaryValue, dictionary, key, 0)

	return value
}

func matchesCF(value uintptr, name string) bool {
	expected := stringCF(name)
	if expected == 0 {
		return false
	}

	defer callLibSystem(releaseCF, expected, 0, 0)

	equal, _, _ := callLibSystem(equalCF, value, expected, 0)

	return byte(equal) != 0
}

func stringCF(name string) uintptr {
	text := name + "\x00"
	value, _, _ := callLibSystem(newString, 0, uintptr(unsafe.Pointer(unsafe.StringData(text))), 0x08000100)

	return value
}
