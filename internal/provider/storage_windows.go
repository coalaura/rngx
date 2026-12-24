package provider

import (
	"strconv"
	"sync"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

const (
	diskCadence   = time.Second
	filetimeEpoch = 116444736000000000 // 100 ns ticks between 1601 and 1970.
)

type rawDiskItem struct {
	name   *uint16
	status uint32
	stamp  windows.Filetime
	first  int64
	second int64
	multi  uint32
}

type diskSample struct {
	number   uint32
	lanes    uint8
	stamp    windows.Filetime
	consumed bool
	values   counters
}

type diskQuery struct {
	mu        sync.Mutex
	last      time.Time
	completed time.Time
	samples   [maxActivityDevices]diskSample
	buffer    [8192]uint64
	err       error
}

var (
	pdh          = windows.NewLazySystemDLL("pdh.dll")
	openQuery    = pdh.NewProc("PdhOpenQueryW")
	addCounter   = pdh.NewProc("PdhAddEnglishCounterW")
	collectQuery = pdh.NewProc("PdhCollectQueryData")
	rawArray     = pdh.NewProc("PdhGetRawCounterArrayW")
	closeQuery   = pdh.NewProc("PdhCloseQuery")
	diskCounters = [...]string{`Disk Reads/sec`, `Disk Writes/sec`, `Disk Bytes/sec`, `% Disk Time`}
)

func (query *diskQuery) read(number uint32) (counterSnapshot, error) {
	if !query.mu.TryLock() {
		return counterSnapshot{}, errBusy
	}

	defer query.mu.Unlock()

	if time.Since(query.last) >= diskCadence {
		query.err = query.collect()
		query.completed = measurementNow()
		query.last = time.Now()
	}

	if query.err != nil {
		return counterSnapshot{}, query.err
	}

	for index := range query.samples {
		sample := &query.samples[index]
		if sample.number == number && sample.lanes == 15 {
			if sample.consumed {
				return counterSnapshot{}, errBackoff
			}

			sample.consumed = true

			snapshot := counterSnapshot{values: sample.values, completed: query.completed}

			// Reject missing and out-of-range FILETIMEs before converting
			// the 100 ns units to nanoseconds.
			ticks := uint64(sample.stamp.HighDateTime)<<32 | uint64(sample.stamp.LowDateTime)
			if ticks > filetimeEpoch && ticks-filetimeEpoch <= (1<<63-1)/100 {
				snapshot.stamp = time.Unix(0, sample.stamp.Nanoseconds())
			}

			return snapshot, nil
		}
	}

	return counterSnapshot{}, ErrUnavailable
}

// Use the raw cumulative numerators, never PDH's interpolated rates.
// IOCTL_DISK_PERFORMANCE would also enable system performance counters.
func (query *diskQuery) collect() error {
	var (
		handle uintptr
		fields [4]uintptr
	)

	status, _, _ := syscall.SyscallN(openQuery.Addr(), 0, 0, uintptr(unsafe.Pointer(&handle)))
	if status != 0 {
		return pdhFailure(uint32(status))
	}

	defer syscall.SyscallN(closeQuery.Addr(), handle)

	for index, counter := range diskCounters {
		path, err := windows.UTF16PtrFromString(`\PhysicalDisk(*)\` + counter)
		if err != nil {
			return err
		}

		status, _, _ = syscall.SyscallN(addCounter.Addr(), handle, uintptr(unsafe.Pointer(path)), 0, uintptr(unsafe.Pointer(&fields[index])))
		if status != 0 {
			return pdhFailure(uint32(status))
		}
	}

	status, _, _ = syscall.SyscallN(collectQuery.Addr(), handle)
	if status != 0 {
		return pdhFailure(uint32(status))
	}

	clear(query.samples[:])
	defer clear(query.buffer[:])

	for lane, field := range fields {
		var count uint32

		size := uint32(unsafe.Sizeof(query.buffer))

		status, _, _ = syscall.SyscallN(rawArray.Addr(), field, uintptr(unsafe.Pointer(&size)), uintptr(unsafe.Pointer(&count)), uintptr(unsafe.Pointer(&query.buffer)))
		if status != 0 {
			return pdhFailure(uint32(status))
		}

		if uintptr(size) > unsafe.Sizeof(query.buffer) || uintptr(count) > uintptr(size)/unsafe.Sizeof(rawDiskItem{}) {
			return errMeasurement
		}

		items := unsafe.Slice((*rawDiskItem)(unsafe.Pointer(&query.buffer)), count)

		for index := range items {
			item := &items[index]
			if item.status > 1 || item.first < 0 {
				continue
			}

			base := uintptr(unsafe.Pointer(&query.buffer))

			offset := uintptr(unsafe.Pointer(item.name)) - base
			if offset >= uintptr(size) || offset%2 != 0 {
				return ErrUnavailable
			}

			name := unsafe.Slice(item.name, (uintptr(size)-offset)/2)

			number, ok := diskNumber(name)
			if ok {
				query.record(number, lane, uint64(item.first), item.stamp)
			}
		}
	}

	return nil
}

func (query *diskQuery) record(number uint32, lane int, value uint64, stamp windows.Filetime) {
	for index := range query.samples {
		sample := &query.samples[index]
		if sample.lanes == 0 && lane == 0 {
			sample.number = number
			sample.stamp = stamp
		} else if sample.lanes == 0 || sample.number != number {
			continue
		}

		if sample.lanes&(1<<lane) != 0 || sample.stamp != stamp {
			sample.lanes = 255 // ambiguous device mapping or mixed snapshots

			return
		}

		sample.values[lane] = value
		sample.lanes |= 1 << lane

		return
	}
}

func (scan *discovery) appendWindowsDisks(sources []Source) []Source {
	if openQuery.Find() != nil || addCounter.Find() != nil || collectQuery.Find() != nil || rawArray.Find() != nil || closeQuery.Find() != nil {
		scan.failed("", "storage", errAPI)

		return sources
	}

	query := new(diskQuery)

	err := query.collect()
	if err != nil {
		scan.failed("", "storage", err)

		return sources
	}

	query.completed = measurementNow()
	query.last = time.Now()
	before := len(sources)

	for _, sample := range query.samples {
		if sample.lanes != 15 {
			continue
		}

		number := sample.number

		probe := &activity{
			name:    "storage:" + strconv.FormatUint(uint64(number), 10),
			group:   "storage",
			device:  "physical-disk-query",
			storage: &storageInfo{Incomplete: true},
			method:  "PDH PhysicalDisk",
			minimum: diskCadence,
			labels:  []string{"reads", "writes", "bytes", "service-100ns"},
			snapshot: func() (counterSnapshot, error) {
				return query.read(number)
			},
		}

		sources = append(sources, probe.source())
	}

	if len(sources) == before {
		scan.failed("", "storage", errMeasurement)
	}

	return sources
}

func pdhFailure(status uint32) error {
	switch status {
	case 0xc0000bdb: // PDH_ACCESS_DENIED
		return windows.ERROR_ACCESS_DENIED
	case 0x800007d1, 0x800007d5: // no instance or no data
		return errDeviceIdle
	case 0xc0000bb8, 0xc0000bb9: // missing object or counter
		return errAPI
	case 0xc0000bba, 0xc0000bc6:
		return errMeasurement
	default:
		return errInitialization
	}
}

// PhysicalDisk instances start with the drive number, optionally followed
// by mount names. Ignore _Total, partitions and nonnumeric instances.
func diskNumber(name []uint16) (uint32, bool) {
	var number uint32

	for index, digit := range name {
		if digit == 0 || digit == ' ' {
			return number, index != 0
		}

		if index >= 6 || digit < '0' || digit > '9' {
			break
		}

		number = number*10 + uint32(digit-'0')
	}

	return 0, false
}
