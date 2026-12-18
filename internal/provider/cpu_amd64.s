#include "textflag.h"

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
