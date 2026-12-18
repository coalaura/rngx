#include "textflag.h"

TEXT procUsageTrampoline<>(SB),NOSPLIT,$0-0
	JMP libc_proc_pid_rusage(SB)

GLOBL ·procUsageAddr(SB), RODATA, $8
DATA ·procUsageAddr(SB)/8, $procUsageTrampoline<>(SB)
