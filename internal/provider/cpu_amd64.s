#include "textflag.h"

TEXT ·cpuid(SB), NOSPLIT, $0-24
	MOVL leaf+0(FP), AX
	XORL CX, CX
	CPUID
	MOVL AX, eax+8(FP)
	MOVL BX, ebx+12(FP)
	MOVL CX, ecx+16(FP)
	MOVL DX, edx+20(FP)
	RET

// RDTSCP waits for preceding loads; fence following instructions too.
TEXT ·ticks(SB), NOSPLIT, $0-8
	RDTSCP
	LFENCE
	SHLQ $32, DX
	ORQ DX, AX
	MOVQ AX, ret+0(FP)
	RET

TEXT ·rdseed(SB), NOSPLIT, $0-9
	RDSEEDQ DX
	MOVQ DX, value+0(FP)
	SETCS valid+8(FP)
	RET

TEXT ·rdrand(SB), NOSPLIT, $0-9
	RDRANDQ DX
	MOVQ DX, value+0(FP)
	SETCS valid+8(FP)
	RET
