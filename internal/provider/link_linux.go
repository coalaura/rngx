package provider

import (
	"encoding/binary"
	"errors"

	"golang.org/x/sys/unix"
)

const (
	linkHeader   = unix.SizeofNlMsghdr + unix.SizeofIfInfomsg
	linkSequence = 1
	linkAttempts = 3
)

func transientLink(err error) bool {
	return errors.Is(err, unix.EAGAIN) || errors.Is(err, unix.EINTR) || errors.Is(err, unix.ENOBUFS) || errors.Is(err, unix.EBUSY) || errors.Is(err, unix.ETIMEDOUT)
}

// Request one interface, without dumping the namespace or subscribing to
// events. A fresh nonblocking socket isolates each sequence and needs no
// retained descriptor or cleanup on collector cancellation.
func linkStats(index uint32, name string) (counters, error) {
	file, err := unix.Socket(unix.AF_NETLINK, unix.SOCK_RAW|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, unix.NETLINK_ROUTE)
	if err != nil {
		return counters{}, err
	}

	defer unix.Close(file)

	var request [linkHeader]byte

	order := binary.NativeEndian
	order.PutUint32(request[:], linkHeader)
	order.PutUint16(request[4:], unix.RTM_GETLINK)
	order.PutUint16(request[6:], unix.NLM_F_REQUEST)
	order.PutUint32(request[8:], linkSequence)
	order.PutUint32(request[unix.SizeofNlMsghdr+4:], index)

	err = unix.Sendto(file, request[:], 0, &unix.SockaddrNetlink{Family: unix.AF_NETLINK})
	if err != nil {
		return counters{}, err
	}

	var reply [16384]byte

	size, from, err := unix.Recvfrom(file, reply[:], unix.MSG_TRUNC)
	if err != nil {
		return counters{}, err
	}

	kernel, ok := from.(*unix.SockaddrNetlink)

	if !ok || kernel.Pid != 0 || kernel.Groups != 0 || size <= 0 || size > len(reply) {
		return counters{}, ErrUnavailable
	}

	return parseLink(reply[:size], index, name)
}

func parseLink(reply []byte, index uint32, name string) (counters, error) {
	order := binary.NativeEndian
	if len(reply) < unix.SizeofNlMsghdr+4 || order.Uint32(reply) != uint32(len(reply)) || order.Uint32(reply[8:]) != linkSequence || order.Uint16(reply[6:])&unix.NLM_F_MULTI != 0 {
		return counters{}, ErrUnavailable
	}

	if order.Uint16(reply[4:]) == unix.NLMSG_ERROR {
		code := int32(order.Uint32(reply[unix.SizeofNlMsghdr:]))
		if code < 0 && code >= -4095 {
			return counters{}, unix.Errno(-code)
		}

		return counters{}, ErrUnavailable
	}

	if len(reply) < linkHeader || order.Uint16(reply[4:]) != unix.RTM_NEWLINK || order.Uint32(reply[unix.SizeofNlMsghdr+4:]) != index {
		return counters{}, ErrUnavailable
	}

	var (
		values counters
		named  bool
		found  bool
	)

	attributes := reply[linkHeader:]

	for len(attributes) > 0 {
		if len(attributes) < unix.SizeofRtAttr {
			return counters{}, ErrUnavailable
		}

		size := int(order.Uint16(attributes))
		aligned := (size + 3) &^ 3

		if size < unix.SizeofRtAttr || aligned > len(attributes) {
			return counters{}, ErrUnavailable
		}

		payload := attributes[unix.SizeofRtAttr:size]

		switch order.Uint16(attributes[2:]) {
		case unix.IFLA_IFNAME:
			if named || len(payload) != len(name)+1 || payload[len(name)] != 0 || string(payload[:len(name)]) != name {
				return counters{}, ErrUnavailable
			}

			named = true
		case unix.IFLA_STATS64:
			// The first four u64s are rx/tx packets and rx/tx bytes.
			if found || len(payload) < len(values)*8 || len(payload)%8 != 0 {
				return counters{}, ErrUnavailable
			}

			for lane := range values {
				values[lane] = order.Uint64(payload[lane*8:])
			}

			found = true
		}

		attributes = attributes[aligned:]
	}

	if !named || !found {
		return counters{}, ErrUnavailable
	}

	return values, nil
}
