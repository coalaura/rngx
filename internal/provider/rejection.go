package provider

import (
	"context"
	"errors"
	"io/fs"
	"strconv"
	"syscall"
)

// Rejection never exposes device paths, syscall text or measured values.
func Rejection(err error) string {
	switch {
	case errors.Is(err, ErrQuarantined):
		return "quarantined"
	case errors.Is(err, errBackoff), errors.Is(err, errCooling):
		return "deferred"
	case errors.Is(err, errBusy), errors.Is(err, syscall.EBUSY), errors.Is(err, syscall.EAGAIN):
		return "resource contention"
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, syscall.ETIMEDOUT):
		return "timeout"
	case errors.Is(err, context.Canceled):
		return "canceled"
	case errors.Is(err, fs.ErrPermission):
		return "permission denied"
	case errors.Is(err, errMeasurement), errors.Is(err, errAPI), errors.Is(err, errDeviceIdle), errors.Is(err, errInitialization):
		return discoveryReason(err)
	case unsupported(err):
		return "unsupported"
	case errors.Is(err, errWorkloadBaseline):
		return "workload baseline"
	case errors.Is(err, errBaseline):
		return "baseline"
	case errors.Is(err, errUnscheduled):
		return "counter stopped or multiplexed"
	case errors.Is(err, errVariation):
		return "insufficient variation"
	case errors.Is(err, errTransferStart):
		return "cache peer startup failed"
	case errors.Is(err, errTransferSpins):
		return "cache spin budget exhausted"
	case errors.Is(err, errTransferSchedule):
		return "cache scheduling contention"
	case errors.Is(err, errClockRate):
		return "insufficient rate residuals"
	case errors.Is(err, errClockBracket):
		return "residuals within bracket uncertainty"
	case errors.Is(err, errSharedClock):
		return "shared rate or within bracket uncertainty"
	case errors.Is(err, errUnresolved):
		return "insufficient clock resolution"
	case errors.Is(err, errWakeBudget):
		return "wakeup acquisition budget exhausted"
	case errors.Is(err, errUnchanged):
		return "unchanged sensor"
	case errors.Is(err, ErrInactive):
		return "inactive"
	case errors.Is(err, strconv.ErrRange), errors.Is(err, strconv.ErrSyntax):
		return "read failed"
	case errors.Is(err, ErrUnavailable), errors.Is(err, fs.ErrNotExist), errors.Is(err, syscall.ENODEV):
		return "unavailable"
	case errors.Is(err, errTimer):
		return "timer"
	default:
		return "read failed"
	}
}

func unsupported(err error) bool {
	return errors.Is(err, errors.ErrUnsupported) || errors.Is(err, syscall.ENOSYS) || errors.Is(err, syscall.ENOTTY) || errors.Is(err, syscall.EOPNOTSUPP)
}
