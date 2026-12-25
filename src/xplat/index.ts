/**
 * Isolated opt-in cross-platform (`xplat`) barrel export.
 */
export {
  AARCH64_ISA,
  DARWIN_AARCH64_TARGET,
  DARWIN_X86_64_TARGET,
  LINUX_AARCH64_TARGET,
  LINUX_X86_64_TARGET,
  MAX_PORTABLE_STACK_BYTES,
  NATIVE_XPLAT_TARGETS,
  PORTABLE_CORE_TARGETS,
  PORTABLE_LAYOUT_112K_V1,
  SUPPORTED_ISAS,
  TARGET_DESCRIPTORS,
  WIN32_AARCH64_TARGET,
  WIN32_X86_64_TARGET,
  X86_64_ISA,
  hostExecutionCapability,
  isNativeXplatTarget,
  isPortableCoreTarget,
  isaById,
  isaForPortableCoreTarget,
  targetById,
  type ContainerFormat,
  type HostExecutionCapability,
  type IsaDescriptor,
  type IsaId,
  type NativeXplatTargetId,
  type OsBoundaryKind,
  type PortableCoreTargetId,
  type TargetDescriptor,
  type V1SupportTier,
  type XplatOs,
} from "./targets.ts";

export {
  PORTABLE_RECEIPT_SCHEMA,
  VERIFIED_SUBJECT_SCHEMA,
  canonicalizeHostSlots,
  computeVerifiedSubjectDigest,
  isSha256Digest,
  validatePortableReceipt,
  validatePortableStackBound,
  type CoreEntryMode,
  type LauncherPolicyKind,
  type PortableReceipt,
  type ReceiptValidationResult,
  type SigningProfileKind,
  type VerifiedSubjectInput,
  type WriteSafetyStatus,
} from "./receipt.ts";

export {
  HOST_ABI_SEALED,
  HOST_ABI_SLOTS,
  HOST_ABI_VERSION,
  HOST_ACTIVE_SLOT_COUNT,
  HOST_CONTEXT_LAYOUT,
  HOST_DIRENT_HEADER_BYTES,
  HOST_ERRNO,
  HOST_HANDLE_TABLE_CAPACITY,
  HOST_MAX_PATH_BYTES,
  HOST_OPEN_FLAGS,
  HOST_POLL_EVENT_BYTES,
  HOST_POLL_EVENTS,
  HOST_POLL_OP,
  HOST_SEEK_WHENCE,
  HOST_SHUTDOWN_HOW,
  HOST_SLOT_STRIDE_BYTES,
  HOST_STAT_LAYOUT,
  HOST_STDIO_HANDLES,
  HOST_TABLE_BYTES,
  HOST_TABLE_SLOTS,
  HOST_UNLINK_FLAGS,
  XPLAT_112K_LAYOUT,
  computeHostAbiSummaryDigest,
  hostSlotByIndex,
  hostSlotByName,
  hostSlotByOffset,
  packTaggedHandle,
  resolveAllowedHostSlots,
  slotIndexFromOffset,
  slotOffset,
  unpackTaggedHandle,
  type HostAllocEffect,
  type HostArgKind,
  type HostArgSpec,
  type HostReturnKind,
  type HostSlotSpec,
  type HostSlotTier,
  type ResolvedHostSlotsResult,
  type UnpackedTaggedHandle,
} from "./host-abi.ts";

export {
  verifyCore,
  type VerifyCoreFailure,
  type VerifyCoreOptions,
  type VerifyCoreResult,
  type VerifyCoreSuccess,
} from "./verify-core.ts";

export {
  auditLinuxExamples,
  type ExampleAuditEntry,
  type ExamplesAuditSummary,
} from "./audit-examples.ts";

export {
  verifyWriteSafety,
  type AbsVal,
  type MemoryRegion,
  type WriteSafetyFailure,
  type WriteSafetyResult,
  type WriteSafetySuccess,
} from "./write-safety.ts";

export {
  LINUX_X64_CORE_MAX_BYTES,
  LINUX_X64_CORE_VA,
  LINUX_X64_DISABLED_TRAMPOLINE_HEX,
  LINUX_X64_ELF_HEADER_HEX,
  LINUX_X64_ENABLED_TRAMPOLINES_HEX,
  LINUX_X64_FILE_BYTES,
  LINUX_X64_RODATA_MAX_BYTES,
  LINUX_X64_RODATA_VA,
  LINUX_X64_SHIM_CHUNKS,
  LINUX_X64_THUNK_BASE,
  LINUX_X64_THUNK_STRIDE,
  LINUX_X64_TRAMPOLINE_BASE,
  MAX_AUDITED_THUNK_BYTES,
  MAX_TOTAL_AUDITED_SHIM_BYTES,
  measureLinuxX64ShimStats,
  parseShimChunkBytes,
  type AuditedShimStats,
  type ShimChunk,
} from "./linux-x64-shim.ts";

export {
  XPLAT_VERIFIER_VERSION,
  computeLinuxX64ShimBundleDigest,
  computeLinuxX64TemplateDigest,
  packLinuxPortableElf,
  verifyLinuxPortableElf,
  type PackLinuxPortableFailure,
  type PackLinuxPortableOptions,
  type PackLinuxPortableResult,
  type PackLinuxPortableSuccess,
  type VerifyLinuxPortableResult,
} from "./pack-linux.ts";

export {
  PORTABLE_CAT_X64,
  PORTABLE_ECHO_X64,
  PORTABLE_WC_X64,
  parsePilotBytes,
  type PortablePilotSpec,
} from "./portable-pilots.ts";

export {
  FIXED_LINUX_X64_STARTUP_SYSCALLS,
  HOST_SLOT_SUMMARIES,
  LINUX_X64_SYSCALL_NAMES,
  computeHostSummaryProofDigest,
  deriveLinuxPortableSyscallAllowlist,
  verifyLinuxAbiSeam,
  type AbiSeamChunkReport,
  type DerivedSyscallAllowlistResult,
  type HostReturnDomain,
  type HostSlotSummary,
  type VerifyLinuxAbiSeamResult,
} from "./host-summaries.ts";

export {
  PINGPONG_EXPECTED_RESPONSE,
  PORTABLE_PINGPONG_ALLOWED_SLOTS,
  PORTABLE_PINGPONG_RODATA_BYTES,
  PORTABLE_PINGPONG_X64_HEX,
  parsePortablePingpongBytes,
} from "./portable-pingpong.ts";
export {
  PORTABLE_CAT_ARM64,
  PORTABLE_ECHO_ARM64,
  parseArm64PilotBytes,
} from "./portable-pilots-arm64.ts";
export {
  DARWIN_ARM64_LAYOUT,
  DARWIN_ARM64_SHIM_CHUNKS,
  DARWIN_MAX_THUNK_BYTES,
  DARWIN_MAX_TOTAL_SHIM_BYTES,
  auditDarwinShimBudget,
  buildDarwinArm64Trampolines,
  parseDarwinShimChunkBytes,
  type DarwinShimChunk,
} from "./darwin-arm64-shim.ts";
export {
  buildDarwinCodeSignature,
  packDarwinArm64PortableMachO,
  verifyDarwinArm64MachORederivation,
  type PackDarwinArm64Failure,
  type PackDarwinArm64Options,
  type PackDarwinArm64Result,
  type PackDarwinArm64Success,
  type RederivationCheckResult as DarwinRederivationCheckResult,
} from "./pack-darwin.ts";
export {
  HOST_TRANSCRIPT_SCHEMA,
  VIRTUAL_HOST_LAYOUT,
  computeTranscriptDigest,
  replayArm64Transcript,
  runArm64PortableEmulated,
  type HostCallTranscript,
  type HostCallTranscriptEntry,
  type VirtualFsInitialFile,
  type VirtualHostOutcome,
  type VirtualHostRunOptions,
  type VirtualHostRunResult,
} from "./virtual-host.ts";
