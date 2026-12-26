//===- ARM.inc - The relocation types of ARM ------------------------------===//

// RELOC(name, class, field[, group]): those in relocatable files that ld.lld supports. The field, one of enum Field,
// tells where the value goes, and the group which part of it.
RELOC(R_ARM_NONE, CNone, None)
RELOC(R_ARM_V4BX, CNone, None)

RELOC(R_ARM_ABS32, CWord, Word)
RELOC(R_ARM_MOVW_ABS_NC, CAbs, Movw)
RELOC(R_ARM_MOVT_ABS, CAbs, Movt)
RELOC(R_ARM_THM_MOVW_ABS_NC, CAbs, ThmMovw)
RELOC(R_ARM_THM_MOVT_ABS, CAbs, ThmMovt)
RELOC(R_ARM_THM_ALU_ABS_G0_NC, CAbs, ThmAluAbs, 0)
RELOC(R_ARM_THM_ALU_ABS_G1_NC, CAbs, ThmAluAbs, 1)
RELOC(R_ARM_THM_ALU_ABS_G2_NC, CAbs, ThmAluAbs, 2)
RELOC(R_ARM_THM_ALU_ABS_G3, CAbs, ThmAluAbs, 3)

RELOC(R_ARM_REL32, CPc, Word)
RELOC(R_ARM_MOVW_PREL_NC, CPc, Movw)
RELOC(R_ARM_MOVT_PREL, CPc, Movt)
RELOC(R_ARM_THM_MOVW_PREL_NC, CPc, ThmMovw)
RELOC(R_ARM_THM_MOVT_PREL, CPc, ThmMovt)
RELOC(R_ARM_THM_JUMP8, CPc, ThmJump8)
RELOC(R_ARM_THM_JUMP11, CPc, ThmJump11)

RELOC(R_ARM_ALU_PC_G0, CPc, Alu, 0)
RELOC(R_ARM_ALU_PC_G0_NC, CPc, AluNc, 0)
RELOC(R_ARM_ALU_PC_G1, CPc, Alu, 1)
RELOC(R_ARM_ALU_PC_G1_NC, CPc, AluNc, 1)
RELOC(R_ARM_ALU_PC_G2, CPc, Alu, 2)
RELOC(R_ARM_LDR_PC_G0, CPc, Ldr, 0)
RELOC(R_ARM_LDR_PC_G1, CPc, Ldr, 1)
RELOC(R_ARM_LDR_PC_G2, CPc, Ldr, 2)
RELOC(R_ARM_LDRS_PC_G0, CPc, Ldrs, 0)
RELOC(R_ARM_LDRS_PC_G1, CPc, Ldrs, 1)
RELOC(R_ARM_LDRS_PC_G2, CPc, Ldrs, 2)
RELOC(R_ARM_THM_ALU_PREL_11_0, CPc, ThmAdr)
RELOC(R_ARM_THM_PC8, CPc, ThmPc8)
RELOC(R_ARM_THM_PC12, CPc, ThmPc12)

RELOC(R_ARM_CALL, CPlt, ArmCall)
RELOC(R_ARM_JUMP24, CPlt, Branch24)
RELOC(R_ARM_PC24, CPlt, Branch24)
RELOC(R_ARM_PLT32, CPlt, Branch24)
RELOC(R_ARM_PREL31, CPlt, Prel31)
RELOC(R_ARM_THM_JUMP19, CPlt, ThmJump19)
RELOC(R_ARM_THM_JUMP24, CPlt, ThmJump24)
RELOC(R_ARM_THM_CALL, CPlt, ThmCall)

RELOC(R_ARM_GOT_BREL, CGotBaseGot, Word)
RELOC(R_ARM_GOT_PREL, CGot, Word)
RELOC(R_ARM_GOTOFF32, CGotBaseRel, Word)
RELOC(R_ARM_BASE_PREL, CGotBasePc, Word)

// Relative to the static base
RELOC(R_ARM_SBREL32, CAbs, Word)
RELOC(R_ARM_MOVW_BREL_NC, CAbs, Movw)
RELOC(R_ARM_MOVT_BREL, CAbs, Movt)
RELOC(R_ARM_THM_MOVW_BREL_NC, CAbs, ThmMovw)
RELOC(R_ARM_THM_MOVT_BREL, CAbs, ThmMovt)

RELOC(R_ARM_TLS_LE32, CTlsLe, Word)
RELOC(R_ARM_TLS_IE32, CTlsIeOnly, Word)
RELOC(R_ARM_TLS_GD32, CTlsGdOnly, Word)
RELOC(R_ARM_TLS_LDM32, CTlsLdOnly, Word)
RELOC(R_ARM_TLS_LDO32, CTlsOff, Word)

// Arch::readAddends() replaces them.
RELOC(R_ARM_TARGET1, CUnknown, Word)
RELOC(R_ARM_TARGET2, CUnknown, Word)
