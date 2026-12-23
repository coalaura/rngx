#include "textflag.h"

TEXT procUsageTrampoline<>(SB),NOSPLIT,$0-0
	JMP libc_proc_pid_rusage(SB)

GLOBL ·procUsageAddr(SB), RODATA, $8
DATA ·procUsageAddr(SB)/8, $procUsageTrampoline<>(SB)

#define TRAMPOLINE(addr, local, symbol) \
	TEXT local<>(SB),NOSPLIT,$0-0; \
	JMP symbol(SB); \
	GLOBL addr(SB), RODATA, $8; \
	DATA addr(SB)/8, $local<>(SB)

TRAMPOLINE(·machHostAddr, machHost, rngx_mach_host_self)
TRAMPOLINE(·hostStatisticsAddr, hostStatistics, rngx_host_statistics64)
TRAMPOLINE(·sysctlAddr, routeSysctl, rngx_sysctl)
TRAMPOLINE(·serviceMatch, serviceMatch, io_match)
TRAMPOLINE(·entryMatch, entryMatch, io_entry_match)
TRAMPOLINE(·matchingServices, matchingServices, io_services)
TRAMPOLINE(·matchingService, matchingService, io_service)
TRAMPOLINE(·nextObject, nextObject, io_next)
TRAMPOLINE(·releaseObject, releaseObject, io_release)
TRAMPOLINE(·parentEntry, parentEntry, io_parent)
TRAMPOLINE(·registryID, registryID, io_id)
TRAMPOLINE(·property, property, io_property)
TRAMPOLINE(·newString, newString, cf_string)
TRAMPOLINE(·releaseCF, releaseCF, cf_release)
TRAMPOLINE(·typeID, typeID, cf_type)
TRAMPOLINE(·dictionaryID, dictionaryID, cf_dict_id)
TRAMPOLINE(·numberID, numberID, cf_num_id)
TRAMPOLINE(·dictionaryValue, dictionaryValue, cf_value)
TRAMPOLINE(·numberValue, numberValue, cf_number)
TRAMPOLINE(·equalCF, equalCF, cf_equal)
