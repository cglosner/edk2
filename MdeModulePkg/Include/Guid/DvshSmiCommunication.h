/** @file
  Wire protocol for the Damn Vulnerable SMI Handler (DVSH).

  VENDORED, not written here. Upstream is Wenzel/tsffs, branch
  tutorial-dvsh-fuzzuer-asan, examples/tutorials/edk2-smm-dvsh, at
  DamnVulnerableSmmPkg/Include/Guid/DvshSmiCommunication.h. The path inside this tree
  deliberately mirrors theirs so a re-merge is one diff against that file.

  Everything below the banner is byte-for-byte upstream and MUST stay that way. It is the
  compatibility surface: their gen_seeds.py packs DVSH_SMI_REQUEST as "<IIQQII" plus 256
  data bytes and writes one seed per command id, so a seed crafted against their tree
  replays against ours unchanged -- which is the only reason two pipelines measuring the
  same handler produce comparable numbers. Renaming a command, reordering a field or
  changing DVSH_MAX_DATA_BYTES silently decouples the two.

  Consumed by MdeModulePkg/Universal/DvshSmm (the handler) and by
  MdeModulePkg/Application/SanBenchDrive (the exerciser that selects one command per
  boot). Reachable from both because each lists MdeModulePkg.dec.

  Copyright (C) 2024 Intel Corporation
  SPDX-License-Identifier: BSD-2-Clause-Patent
**/

#ifndef DVSH_SMI_COMMUNICATION_H_
#define DVSH_SMI_COMMUNICATION_H_

#define DVSH_SMI_HANDLER_GUID \
  { 0x25e6d8fc, 0x29fa, 0x48c2, { 0x8f, 0x8c, 0x63, 0x05, 0xed, 0xa8, 0xf3, 0xee } }

//
// Declared here and defined in the handler, rather than carried as a DEC [Guids] entry
// with AutoGen storage, for the reason SanBenchSmm.c gives at its own handler GUID:
// scripts/discover_smi.py finds a handler by its SmiHandlerRegister call site, so a
// locally defined GUID is discoverable without a package-level declaration.
//
extern EFI_GUID gDvshSmiHandlerGuid;

//
// Command catalogue. Ids 0x0F, 0x10, 0x11 and 0x14 are the first rows of the
// heap, stack and global OOB grids. The rest of each grid is appended: heap at
// 0x1F-0x24, stack at 0x25-0x2B, global at 0x2D-0x33. 0x2C is reserved and
// left unhandled by the handler on purpose.
//
typedef enum {
  DvshCmdRawReadMem                 = 0x01,
  DvshCmdRawWriteMem                = 0x02,
  DvshCmdSmmCallout                 = 0x03,
  DvshCmdSmramWrite                 = 0x04,
  DvshCmdCorruptedFunctionPointer   = 0x05,
  DvshCmdSignedIntOverflow          = 0x06,
  DvshCmdIntUnderflow               = 0x07,
  DvshCmdShiftOutOfBounds           = 0x08,
  DvshCmdArrayIndexOutOfBounds      = 0x09,
  DvshCmdMisalignedAccess           = 0x0A,
  DvshCmdDivideByZero               = 0x0B,
  DvshCmdNullDeref                  = 0x0C,
  DvshCmdPointerArithOverflow       = 0x0D,
  DvshCmdInvalidBoolEnumLoad        = 0x0E,
  DvshCmdHeapOobReadOverflow1Byte   = 0x0F,  // reused from old DvshCmdHeapOobRead
  DvshCmdHeapOobWriteOverflow1Byte  = 0x10,  // reused from old DvshCmdHeapOobWrite
  DvshCmdStackOobWriteOverflow1Byte = 0x11,  // reused from old DvshCmdStackOobWrite
  DvshCmdUseAfterFree               = 0x12,
  DvshCmdDoubleFree                 = 0x13,
  DvshCmdGlobalOobReadOverflow1Byte = 0x14,  // reused from old DvshCmdGlobalOob
  DvshCmdUseAfterReturn             = 0x15,
  DvshCmdUseAfterScope              = 0x16,
  DvshCmdUninitializedRead          = 0x17,
  DvshCmdStackCanarySmash           = 0x18,
  DvshCmdInvalidBool                = 0x19,
  DvshCmdUnreachable                = 0x1A,
  DvshCmdVlaBound                   = 0x1B,
  DvshCmdNonnullAttribute           = 0x1C,
  DvshCmdReturnsNonnullAttribute    = 0x1D,
  DvshCmdBuiltin                    = 0x1E,
  DvshCmdHeapOobReadOverflowHuge    = 0x1F,
  DvshCmdHeapOobReadUnderflow1Byte  = 0x20,
  DvshCmdHeapOobReadUnderflowHuge   = 0x21,
  DvshCmdHeapOobWriteOverflowHuge   = 0x22,
  DvshCmdHeapOobWriteUnderflow1Byte = 0x23,
  DvshCmdHeapOobWriteUnderflowHuge  = 0x24,
  DvshCmdStackOobReadOverflow1Byte   = 0x25,
  DvshCmdStackOobReadOverflowHuge    = 0x26,
  DvshCmdStackOobReadUnderflow1Byte  = 0x27,
  DvshCmdStackOobReadUnderflowHuge   = 0x28,
  DvshCmdStackOobWriteOverflowHuge   = 0x29,
  DvshCmdStackOobWriteUnderflow1Byte = 0x2A,
  DvshCmdStackOobWriteUnderflowHuge  = 0x2B,
  DvshCmdReserved0x2C                 = 0x2C,  // explicitly reserved: gap between the stack grid (0x25-0x2B) and the global grid (0x2D-0x33) below; unhandled by the switch, by design
  DvshCmdGlobalOobReadOverflowHuge    = 0x2D,
  DvshCmdGlobalOobReadUnderflow1Byte  = 0x2E,
  DvshCmdGlobalOobReadUnderflowHuge   = 0x2F,
  DvshCmdGlobalOobWriteOverflow1Byte  = 0x30,
  DvshCmdGlobalOobWriteOverflowHuge   = 0x31,
  DvshCmdGlobalOobWriteUnderflow1Byte = 0x32,
  DvshCmdGlobalOobWriteUnderflowHuge  = 0x33
} DVSH_COMMAND;

typedef enum {
  DvshStatusSuccess        = 0,
  DvshStatusInvalidCommand = 1,
  DvshStatusInvalidSize    = 2
} DVSH_STATUS;

#define DVSH_MAX_DATA_BYTES 256

//
// One flat struct for every command: a byte-mutation fuzzer and a seed
// crafter both stay branch-free (one layout, one switch in the handler)
// instead of a per-command union.
//
typedef struct {
  UINT32 Command;
  UINT32 Status;
  UINT64 Address;
  UINT64 Value;
  UINT32 Size;
  UINT32 Index;
  UINT8  Data[DVSH_MAX_DATA_BYTES];
} DVSH_SMI_REQUEST;

#endif
