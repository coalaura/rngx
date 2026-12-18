#include "textflag.h"

// FEAT_RNG sets NZCV to 0000 on success and 0100 on failure.
TEXT ·rndr(SB), NOSPLIT, $0-9
	MRS RNDR, R0
	CSET NE, R1
	MOVD R0, value+0(FP)
	MOVB R1, valid+8(FP)
	RET

TEXT ·rndrrs(SB), NOSPLIT, $0-9
	MRS RNDRRS, R0
	CSET NE, R1
	MOVD R0, value+0(FP)
	MOVB R1, valid+8(FP)
	RET
