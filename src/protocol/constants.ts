import { TextDecoder } from 'node:util';

export const SVAR_MAGIC_BYTES = Buffer.from([0x53, 0x56, 0x41, 0x52]);
export const SVAR_MAGIC_U32 = 0x53564152;
export const SVAR_HEADER_BYTES = 16;

export const STBF_MAGIC_BYTES = Buffer.from([0x53, 0x54, 0x42, 0x46]);
export const STBF_MAGIC_U32 = 0x53544246;
export const STBF_HEADER_BYTES = 24;

export const LZ_STREAM_MAGIC_BYTE = 0xa5;
export type SupportedWireVersion = 1 | 2;

export const FRAME_OP_MASK = 0x0f;
export const FRAME_FLAG_COMPRESSED = 0x10;
export const FRAME_FLAG_HAS_EXT = 0x20;
export const FRAME_KNOWN_BITS_MASK = 0x3f;

export const V1_BITMAP_SEAT_ZONE = 0x01;
export const V1_BITMAP_PERK_CODE = 0x02;
export const V1_BITMAP_DISCOUNT_CENTS = 0x04;
export const V1_BITMAP_NOTE_TEXT = 0x08;
export const V1_BITMAP_SEALED_COUNT = 0x10;
export const V1_BITMAP_KNOWN_MASK = 0x1f;

export const TLV_WIRE_UTF8 = 1;
export const TLV_WIRE_UINT32 = 2;
export const TLV_WIRE_BYTES = 3;

export const TLV_TAG_OPERATOR_BADGE = 0x01;
export const TLV_TAG_MERCHANT_CODE = 0x02;
export const TLV_TAG_TERMINAL_REV = 0x03;
export const TLV_TAG_UPGRADED_FROM_V1 = 0x10;
export const TLV_TAG_SOURCE_OFFSET = 0x11;

// 带前驱范围承诺的 CHECKPOINT_SEAL 扩展段（语义 TLV，参与规范逻辑摘要）。
export const TLV_TAG_SEAL_RANGE_START = 0x20; // uint32 BE：承诺前驱范围在归档中的起始绝对偏移
export const TLV_TAG_SEAL_RANGE_END = 0x21; // uint32 BE：承诺前驱范围结束绝对偏移（必须等于封口帧自身起点）
export const TLV_TAG_SEAL_COMMITTED_COUNT = 0x22; // uint32：范围内按序完整落盘的前驱帧数量
export const TLV_TAG_SEAL_COMMITMENT_DIGEST = 0x23; // bytes(32)：累积帧链 + 范围字段的 SHA-256 承诺

// 恢复衔接见证 RECOVERY_WITNESS 扩展段。
export const TLV_TAG_WITNESS_SCHEMA = 0x24; // uint32：见证模式版本（当前为 1）
export const TLV_TAG_WITNESS_DISPOSED_START = 0x25; // uint32：被处置残尾区间起始偏移
export const TLV_TAG_WITNESS_DISPOSED_END = 0x26; // uint32：被处置残尾区间结束偏移
export const TLV_TAG_WITNESS_DISPOSED_SHA256 = 0x27; // bytes(32)：被处置残尾区间原始字节摘要
export const TLV_TAG_WITNESS_PLAN_DIGEST = 0x28; // bytes(32)：恢复计划（保留尾帧 + 重发裁决 + 续写帧）摘要

export const RECOVERY_WITNESS_SCHEMA_V1 = 1;
export const SEAL_COMMITMENT_DOMAIN = 'SVAR-SEAL-RANGE-COMMITMENT-V1';
export const SEAL_FRAME_CHAIN_DOMAIN = 'SVAR-SEAL-FRAME-CHAIN-V1';
export const RECOVERY_WITNESS_DOMAIN = 'SVAR-RECOVERY-WITNESS-V1';

export type StubOperation = 'ISSUE_STUB' | 'REDEEM_PERK' | 'AMEND_NOTE' | 'CHECKPOINT_SEAL' | 'RECOVERY_WITNESS';

export const OPERATION_TO_CODE: Readonly<Record<StubOperation, number>> = {
  ISSUE_STUB: 1,
  REDEEM_PERK: 2,
  AMEND_NOTE: 3,
  CHECKPOINT_SEAL: 4,
  RECOVERY_WITNESS: 5,
};

export const CODE_TO_OPERATION: Readonly<Record<number, StubOperation>> = {
  1: 'ISSUE_STUB',
  2: 'REDEEM_PERK',
  3: 'AMEND_NOTE',
  4: 'CHECKPOINT_SEAL',
  5: 'RECOVERY_WITNESS',
};

export type DecodeErrorCode =
  | 'CONTAINER_TRUNCATED' | 'CONTAINER_BAD_MAGIC' | 'CONTAINER_UNSUPPORTED_VERSION'
  | 'CONTAINER_HEADER_CRC_MISMATCH' | 'ARCHIVE_SIZE_EXCEEDED' | 'FRAME_COUNT_EXCEEDED'
  | 'FRAME_TRUNCATED_HEADER' | 'FRAME_BAD_MAGIC' | 'FRAME_UNSUPPORTED_VERSION'
  | 'FRAME_INVALID_FLAGS' | 'FRAME_HEADER_CRC_MISMATCH' | 'FRAME_TRUNCATED_BODY'
  | 'FRAME_PAYLOAD_CRC_MISMATCH' | 'BUDGET_COMPRESSED_SIZE_EXCEEDED'
  | 'BUDGET_UNCOMPRESSED_SIZE_EXCEEDED' | 'BUDGET_EXPANSION_RATIO_EXCEEDED'
  | 'BITSTREAM_BAD_MAGIC' | 'BITSTREAM_TRUNCATED' | 'BITSTREAM_VARINT_OVERFLOW'
  | 'BITSTREAM_VARINT_OVERLONG' | 'BITSTREAM_ZERO_OFFSET' | 'BITSTREAM_BACKREF_OOB'
  | 'BITSTREAM_PADDING_NONZERO' | 'BITSTREAM_LENGTH_MISMATCH'
  | 'PAYLOAD_MALFORMED_FIELD' | 'PAYLOAD_INVALID_UTF8' | 'PAYLOAD_TLV_TRUNCATED'
  | 'PAYLOAD_TLV_DUPLICATE_TAG' | 'PAYLOAD_TLV_COUNT_EXCEEDED' | 'PAYLOAD_DOMAIN_CONSTRAINT'
  | 'SEAL_COMMITMENT_MISSING' | 'SEAL_COMMITMENT_MALFORMED' | 'SEAL_COMMITMENT_RANGE_MISMATCH'
  | 'SEAL_COMMITMENT_COUNT_MISMATCH' | 'SEAL_COMMITMENT_DIGEST_MISMATCH'
  | 'RECOVERY_PLAN_CONFLICT' | 'RECOVERY_SPAN_BOUNDS_INVALID';

export class WireCodecError extends Error {
  public readonly code: DecodeErrorCode;
  public readonly byteOffset: number;

  public constructor(code: DecodeErrorCode, message: string, byteOffset = 0) {
    super(`[${code}@${byteOffset}] ${message}`);
    this.name = 'WireCodecError';
    this.code = code;
    this.byteOffset = byteOffset;
  }
}

export interface DecodeBudget {
  readonly maxArchiveBytes: number;
  readonly maxFrameCompressedBytes: number;
  readonly maxFrameUncompressedBytes: number;
  readonly maxExpansionRatio: number;
  readonly expansionGraceBytes: number;
  readonly maxVarintBits: number;
  readonly maxSlidingWindowBytes: number;
  readonly maxRecoveryScanBytes: number;
  readonly maxFramesPerArchive: number;
  readonly maxTlvCount: number;
  readonly maxStringFieldBytes: number;
}

export const DEFAULT_DECODE_BUDGET: DecodeBudget = {
  maxArchiveBytes: 4 * 1024 * 1024,
  maxFrameCompressedBytes: 32 * 1024,
  maxFrameUncompressedBytes: 64 * 1024,
  maxExpansionRatio: 16,
  expansionGraceBytes: 96,
  maxVarintBits: 28,
  maxSlidingWindowBytes: 8 * 1024,
  maxRecoveryScanBytes: 16 * 1024,
  maxFramesPerArchive: 10_000,
  maxTlvCount: 16,
  maxStringFieldBytes: 512,
};

export function resolveDecodeBudget(overrides?: Partial<DecodeBudget>): DecodeBudget {
  return overrides ? { ...DEFAULT_DECODE_BUDGET, ...overrides } : DEFAULT_DECODE_BUDGET;
}

export type ScalarTlvValue =
  | { readonly kind: 'utf8'; readonly value: string }
  | { readonly kind: 'uint32'; readonly value: number }
  | { readonly kind: 'bytes'; readonly value: Uint8Array };

export interface ScalarTlvEntry {
  readonly tag: number;
  readonly data: ScalarTlvValue;
}

export interface StubRecord {
  readonly boothId: string;
  readonly recordSeq: number;
  readonly operation: StubOperation;
  readonly stubSerial: string;
  readonly eventTimestampSec: number;
  readonly seatZone?: string;
  readonly perkCode?: string;
  readonly discountCents?: number;
  readonly noteText?: string;
  readonly sealedCount?: number;
  readonly extensions?: readonly ScalarTlvEntry[];
}

export interface ContainerHeader {
  readonly containerVersion: SupportedWireVersion;
  readonly flags: number;
  readonly venueEpoch: number;
  readonly createdAtSec: number;
  readonly headerCrc16: number;
}

export interface WireFrameHeader {
  readonly frameVersion: SupportedWireVersion;
  readonly operation: StubOperation;
  readonly compressed: boolean;
  readonly hasExtensions: boolean;
  readonly recordSeq: number;
  readonly compressedLength: number;
  readonly uncompressedLength: number;
  readonly payloadCrc32c: number;
  readonly headerCrc16: number;
}

export interface WireFrameEnvelope {
  readonly frameIndex: number;
  readonly startOffset: number;
  readonly endOffset: number;
  readonly frameVersion: SupportedWireVersion;
  readonly wasCompressed: boolean;
  readonly headerCrc16: number;
  readonly payloadCrc32c: number;
  readonly rawSha256: string;
  readonly logicalDigest: string;
  readonly record: StubRecord;
}

export interface CorruptSpanDiagnostic {
  readonly startOffset: number;
  readonly endOffset: number;
  readonly skippedBytes: number;
  readonly primaryErrorCode: DecodeErrorCode;
  readonly message: string;
  readonly resynced: boolean;
  readonly recoveredAtOffset: number | null;
  readonly rawSpanSha256: string;
  readonly hexPreview: string;
}

const STRICT_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });
const ASCII_IDENT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.:/-]{1,63}$/;
const MAX_DISCOUNT_CENTS = 5_000_000;

export function decodeStrictUtf8(source: Uint8Array, byteOffset: number, maxBytes: number): string {
  if (source.byteLength > maxBytes) {
    throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', `文本长度 ${source.byteLength} 超出上限 ${maxBytes}`, byteOffset);
  }
  try {
    const decoded = STRICT_UTF8_DECODER.decode(source);
    if (decoded.includes('\u0000')) {
      throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '文本字段禁止包含空字符 NUL', byteOffset);
    }
    return decoded;
  } catch (err) {
    if (err instanceof WireCodecError) throw err;
    throw new WireCodecError('PAYLOAD_INVALID_UTF8', '检测到非法 UTF-8 字节序列', byteOffset);
  }
}

export function isTransportProvenanceTag(tag: number): boolean {
  return tag >= 0x10 && tag <= 0x1f;
}

export function validateStubRecordDomain(record: StubRecord, budget: DecodeBudget, byteOffset = 0): void {
  if (!ASCII_IDENT_PATTERN.test(record.boothId)) {
    throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `非法服务台标识: ${record.boothId}`, byteOffset);
  }
  if (!Number.isInteger(record.recordSeq) || record.recordSeq < 1 || record.recordSeq > 0xffffffff) {
    throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `非法帧内序号: ${record.recordSeq}`, byteOffset);
  }
  if (!ASCII_IDENT_PATTERN.test(record.stubSerial)) {
    throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `非法票根序列号: ${record.stubSerial}`, byteOffset);
  }
  if (!Number.isInteger(record.eventTimestampSec) || record.eventTimestampSec < 0 || record.eventTimestampSec > 0xffffffff) {
    throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `非法事件时间戳: ${record.eventTimestampSec}`, byteOffset);
  }
  if (record.operation === 'REDEEM_PERK') {
    if (!record.perkCode || !ASCII_IDENT_PATTERN.test(record.perkCode)) {
      throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '权益核销记录必须包含合法 perkCode', byteOffset);
    }
    if (record.discountCents === undefined || !Number.isInteger(record.discountCents) || record.discountCents <= 0 || record.discountCents > MAX_DISCOUNT_CENTS) {
      throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '权益核销记录必须包含正整数优惠分值且不超过上限', byteOffset);
    }
  }
  if (record.discountCents !== undefined && (!Number.isInteger(record.discountCents) || record.discountCents < 0 || record.discountCents > MAX_DISCOUNT_CENTS)) {
    throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', `优惠金额越界: ${record.discountCents}`, byteOffset);
  }
  if (record.operation === 'AMEND_NOTE' && (!record.noteText || record.noteText.trim().length === 0)) {
    throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '备注订正记录必须提供非空备注内容', byteOffset);
  }
  if (record.operation === 'CHECKPOINT_SEAL' && (record.sealedCount === undefined || !Number.isInteger(record.sealedCount) || record.sealedCount < 1 || record.sealedCount > budget.maxFramesPerArchive)) {
    throw new WireCodecError('PAYLOAD_DOMAIN_CONSTRAINT', '批次封口记录必须包含合法的已封口计数', byteOffset);
  }
  if (record.noteText !== undefined && Buffer.byteLength(record.noteText, 'utf8') > budget.maxStringFieldBytes) {
    throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '备注文本字节长度超出预算上限', byteOffset);
  }
  if (record.seatZone !== undefined && (record.seatZone.length === 0 || Buffer.byteLength(record.seatZone, 'utf8') > budget.maxStringFieldBytes)) {
    throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '观赛分区字段为空或超出长度预算', byteOffset);
  }
  if (record.extensions && record.extensions.length > budget.maxTlvCount) {
    throw new WireCodecError('PAYLOAD_TLV_COUNT_EXCEEDED', `扩展 TLV 数量 ${record.extensions.length} 超出上限 ${budget.maxTlvCount}`, byteOffset);
  }
}
