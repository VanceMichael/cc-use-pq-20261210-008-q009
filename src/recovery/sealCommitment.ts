import { createHash } from 'node:crypto';
import {
  DecodeBudget, resolveDecodeBudget, ScalarTlvEntry,
  SEAL_COMMITMENT_DOMAIN, SEAL_FRAME_CHAIN_DOMAIN,
  TLV_TAG_SEAL_COMMITMENT_DIGEST, TLV_TAG_SEAL_COMMITTED_COUNT,
  TLV_TAG_SEAL_RANGE_END, TLV_TAG_SEAL_RANGE_START,
  StubRecord, WireFrameEnvelope, WireCodecError,
} from '../protocol/constants';
import { decodeRecordFrameAt } from '../wire/frameCodec';

/**
 * 带前驱范围承诺的 CHECKPOINT_SEAL 完整性核验。
 *
 * 旧式封口帧只携带孤立的 sealedCount 整数；本模块定义的强承诺封口额外在语义 TLV 段中绑定：
 *   - rangeStartOffset / rangeEndOffset：被承诺前驱帧范围在归档中的绝对字节区间；
 *   - committedCount：范围内按序完整落盘的 STBF 帧数；
 *   - commitmentDigest：对“范围边界 + 逐帧 rawSha256 累积链 + booth/序号”的 SHA-256 承诺。
 *
 * 半写残缺封口（帧头/体 CRC 或比特流失败）根本无法解码；脏零扇区里残留的旧封口碎片
 * 即使帧体 CRC 完好，其内嵌范围偏移与累积链也无法在当前文件布局下重算一致，从而被识破。
 */

export interface SealRangeSegment {
  /** 该帧在归档镜像中的起始绝对偏移。 */
  readonly startOffset: number;
  /** 该帧在归档镜像中的结束绝对偏移（不含）。 */
  readonly endOffset: number;
  /** 完整帧原始字节（[startOffset, endOffset) 的零拷贝视图亦可）。 */
  readonly rawBytes: Uint8Array;
}

export type SealCommitmentStrength = 'STRONG' | 'LEGACY_COUNT_ONLY' | 'BROKEN';

export interface SealCommitmentFields {
  readonly rangeStartOffset: number;
  readonly rangeEndOffset: number;
  readonly committedCount: number;
  readonly commitmentDigest: string;
}

export interface SealCommitmentVerification {
  readonly boothId: string;
  readonly recordSeq: number;
  readonly sealStartOffset: number;
  readonly sealEndOffset: number;
  readonly strength: SealCommitmentStrength;
  readonly valid: boolean;
  readonly fields: SealCommitmentFields | null;
  /** 按当前镜像重算得到的范围帧数与承诺摘要（STRONG 时用于比对）。 */
  readonly recomputedCount: number | null;
  readonly recomputedDigest: string | null;
  readonly rejectionReasons: readonly string[];
}

function writeU32Be(target: Buffer, value: number, offset: number): void {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
    throw new WireCodecError('SEAL_COMMITMENT_RANGE_MISMATCH', `封口承诺偏移/计数越界: ${value}`, offset);
  }
  target.writeUInt32BE(value >>> 0, offset);
}

/** 逐帧累积哈希链：chain_i = sha256(chain_{i-1} || u32(start) || u32(end) || rawSha256(frame))。 */
export function computeSealFrameChain(segments: readonly SealRangeSegment[]): Buffer {
  const hasher = createHash('sha256');
  hasher.update(Buffer.from(`${SEAL_FRAME_CHAIN_DOMAIN}\n`, 'utf8'));
  for (const segment of segments) {
    const bounds = Buffer.alloc(8);
    writeU32Be(bounds, segment.startOffset, 0);
    writeU32Be(bounds, segment.endOffset, 4);
    hasher.update(bounds);
    hasher.update(createHash('sha256').update(segment.rawBytes).digest());
  }
  return hasher.digest();
}

/** 计算绑定 booth / 封口序号 / 范围边界 / 帧数 / 帧链的最终累积封口承诺。 */
export function computeSealRangeCommitment(params: {
  readonly boothId: string;
  readonly sealRecordSeq: number;
  readonly rangeStartOffset: number;
  readonly rangeEndOffset: number;
  readonly segments: readonly SealRangeSegment[];
}): Buffer {
  const chainDigest = computeSealFrameChain(params.segments);
  const hasher = createHash('sha256');
  hasher.update(Buffer.from(`${SEAL_COMMITMENT_DOMAIN}\n`, 'utf8'));
  hasher.update(Buffer.from(params.boothId, 'utf8'));
  const fixed = Buffer.alloc(16);
  writeU32Be(fixed, params.sealRecordSeq, 0);
  writeU32Be(fixed, params.rangeStartOffset, 4);
  writeU32Be(fixed, params.rangeEndOffset, 8);
  writeU32Be(fixed, params.segments.length, 12);
  hasher.update(fixed);
  hasher.update(chainDigest);
  return hasher.digest();
}

/** 由前驱帧段构造四个封口承诺语义 TLV（标签按序，便于确定性编码）。 */
export function buildSealCommitmentExtensions(params: {
  readonly boothId: string;
  readonly sealRecordSeq: number;
  readonly rangeStartOffset: number;
  readonly rangeEndOffset: number;
  readonly segments: readonly SealRangeSegment[];
}): ScalarTlvEntry[] {
  const digest = computeSealRangeCommitment(params);
  return [
    { tag: TLV_TAG_SEAL_RANGE_START, data: { kind: 'uint32', value: params.rangeStartOffset >>> 0 } },
    { tag: TLV_TAG_SEAL_RANGE_END, data: { kind: 'uint32', value: params.rangeEndOffset >>> 0 } },
    { tag: TLV_TAG_SEAL_COMMITTED_COUNT, data: { kind: 'uint32', value: params.segments.length >>> 0 } },
    { tag: TLV_TAG_SEAL_COMMITMENT_DIGEST, data: { kind: 'bytes', value: Uint8Array.from(digest) } },
  ];
}

/**
 * 构造携带强前驱范围承诺的 CHECKPOINT_SEAL 记录。sealedCount 默认取承诺范围内帧数，
 * 与既有“批次已封口计数”语义保持一致。
 */
export function buildCommittedSealRecord(params: {
  readonly boothId: string;
  readonly recordSeq: number;
  readonly sealSerial: string;
  readonly eventTimestampSec: number;
  readonly rangeStartOffset: number;
  readonly rangeEndOffset: number;
  readonly segments: readonly SealRangeSegment[];
  readonly sealedCount?: number;
  readonly extraExtensions?: readonly ScalarTlvEntry[];
}): StubRecord {
  const commitmentExtensions = buildSealCommitmentExtensions({
    boothId: params.boothId,
    sealRecordSeq: params.recordSeq,
    rangeStartOffset: params.rangeStartOffset,
    rangeEndOffset: params.rangeEndOffset,
    segments: params.segments,
  });
  const extensions: ScalarTlvEntry[] = [...(params.extraExtensions ?? []), ...commitmentExtensions];
  return {
    boothId: params.boothId,
    recordSeq: params.recordSeq,
    operation: 'CHECKPOINT_SEAL',
    stubSerial: params.sealSerial,
    eventTimestampSec: params.eventTimestampSec,
    sealedCount: params.sealedCount ?? params.segments.length,
    extensions,
  };
}

export function readSealCommitmentFields(record: StubRecord): SealCommitmentFields | null {
  const ext = record.extensions ?? [];
  let rangeStart: number | null = null;
  let rangeEnd: number | null = null;
  let count: number | null = null;
  let digest: string | null = null;
  for (const item of ext) {
    if (item.tag === TLV_TAG_SEAL_RANGE_START && item.data.kind === 'uint32') rangeStart = item.data.value;
    else if (item.tag === TLV_TAG_SEAL_RANGE_END && item.data.kind === 'uint32') rangeEnd = item.data.value;
    else if (item.tag === TLV_TAG_SEAL_COMMITTED_COUNT && item.data.kind === 'uint32') count = item.data.value;
    else if (item.tag === TLV_TAG_SEAL_COMMITMENT_DIGEST && item.data.kind === 'bytes') {
      digest = Buffer.from(item.data.value).toString('hex');
    }
  }
  if (rangeStart === null && rangeEnd === null && count === null && digest === null) return null;
  if (rangeStart === null || rangeEnd === null || count === null || digest === null) {
    throw new WireCodecError('SEAL_COMMITMENT_MALFORMED', '封口承诺 TLV 字段不完整', 0);
  }
  if (digest.length !== 64) {
    throw new WireCodecError('SEAL_COMMITMENT_MALFORMED', `封口承诺摘要长度非法: ${digest.length / 2}B`, 0);
  }
  return {
    rangeStartOffset: rangeStart >>> 0,
    rangeEndOffset: rangeEnd >>> 0,
    committedCount: count >>> 0,
    commitmentDigest: digest,
  };
}

/**
 * 核验一个已解码封口信封的前驱范围累积承诺。
 *
 * - 无承诺 TLV 的旧合法封口：降级为 LEGACY_COUNT_ONLY（信封本身已通过帧头/CRC/域校验）。
 * - 携带承诺但任一绑定字段或重算链不一致：BROKEN / valid=false（半写封口、旧扇区幽灵封口均落此）。
 */
export function verifySealFrameCommitment(
  source: Uint8Array,
  envelope: WireFrameEnvelope,
  budgetOverrides?: Partial<DecodeBudget>,
): SealCommitmentVerification {
  const budget = resolveDecodeBudget(budgetOverrides);
  const base: SealCommitmentVerification = {
    boothId: envelope.record.boothId,
    recordSeq: envelope.record.recordSeq,
    sealStartOffset: envelope.startOffset,
    sealEndOffset: envelope.endOffset,
    strength: 'LEGACY_COUNT_ONLY',
    valid: true,
    fields: null,
    recomputedCount: null,
    recomputedDigest: null,
    rejectionReasons: [],
  };

  if (envelope.record.operation !== 'CHECKPOINT_SEAL') {
    return { ...base, valid: false, strength: 'BROKEN', rejectionReasons: ['目标帧不是 CHECKPOINT_SEAL'] };
  }

  let fields: SealCommitmentFields | null;
  try {
    fields = readSealCommitmentFields(envelope.record);
  } catch (err) {
    return {
      ...base, strength: 'BROKEN', valid: false,
      rejectionReasons: [err instanceof Error ? err.message : String(err)],
    };
  }

  if (!fields) {
    // 既有合法归档的旧式封口：只有 sealedCount 整数，结构与 CRC 已由解码器保证。
    const count = envelope.record.sealedCount;
    if (count === undefined || count < 1) {
      return { ...base, strength: 'BROKEN', valid: false, rejectionReasons: ['旧式封口缺少合法 sealedCount'] };
    }
    return base;
  }

  const reasons: string[] = [];
  if (fields.rangeEndOffset !== envelope.startOffset) {
    reasons.push(`范围结束偏移 ${fields.rangeEndOffset} 不等于封口起点 ${envelope.startOffset}`);
  }
  if (fields.committedCount < 1) {
    reasons.push('承诺帧数必须为正整数');
  }
  if (fields.rangeStartOffset < 16 || fields.rangeStartOffset > fields.rangeEndOffset) {
    reasons.push('承诺范围偏移区间非法');
  }

  const segments: SealRangeSegment[] = [];
  let cursor = fields.rangeStartOffset;
  let frameIndex = 0;
  let decodeError: string | null = null;
  if (reasons.length === 0) {
    try {
      while (cursor < fields.rangeEndOffset) {
        const candidate = decodeRecordFrameAt(source, cursor, frameIndex, budget);
        if (candidate.startOffset !== cursor) {
          decodeError = `范围帧起点 ${candidate.startOffset} 与游标 ${cursor} 不一致`;
          break;
        }
        if (candidate.endOffset > fields.rangeEndOffset) {
          decodeError = `范围帧 [${candidate.startOffset},${candidate.endOffset}) 越过承诺结束 ${fields.rangeEndOffset}`;
          break;
        }
        segments.push({
          startOffset: candidate.startOffset,
          endOffset: candidate.endOffset,
          rawBytes: source.subarray(candidate.startOffset, candidate.endOffset),
        });
        cursor = candidate.endOffset;
        frameIndex += 1;
      }
      if (!decodeError && cursor !== fields.rangeEndOffset) {
        decodeError = `承诺范围尾部残留 ${fields.rangeEndOffset - cursor} 个未消费字节`;
      }
    } catch (err) {
      decodeError = `承诺范围内前驱帧连续解码失败: ${err instanceof Error ? err.message : String(err)}`;
    }
  }
  if (decodeError) reasons.push(decodeError);

  const recomputedCount = segments.length;
  let recomputedDigest: string | null = null;
  if (!decodeError && reasons.length === 0) {
    const digest = computeSealRangeCommitment({
      boothId: envelope.record.boothId,
      sealRecordSeq: envelope.record.recordSeq,
      rangeStartOffset: fields.rangeStartOffset,
      rangeEndOffset: fields.rangeEndOffset,
      segments,
    });
    recomputedDigest = digest.toString('hex');
    if (recomputedCount !== fields.committedCount) {
      reasons.push(`承诺帧数 ${fields.committedCount} 与范围内实际连续帧 ${recomputedCount} 不一致`);
    }
    if (recomputedDigest !== fields.commitmentDigest) {
      reasons.push('累积封口承诺摘要与前驱有效记录范围重算结果不一致（半写/旧扇区残留封口）');
    }
    if (envelope.record.sealedCount !== undefined && envelope.record.sealedCount !== fields.committedCount) {
      reasons.push(`孤立 sealedCount=${envelope.record.sealedCount} 与承诺帧数 ${fields.committedCount} 不一致`);
    }
  }

  return {
    ...base,
    strength: reasons.length === 0 ? 'STRONG' : 'BROKEN',
    valid: reasons.length === 0,
    fields,
    recomputedCount,
    recomputedDigest,
    rejectionReasons: reasons,
  };
}
