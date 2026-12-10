import { createHash } from 'node:crypto';
import {
  DecodeBudget, RECOVERY_WITNESS_DOMAIN, RECOVERY_WITNESS_SCHEMA_V1,
  resolveDecodeBudget, ScalarTlvEntry, SupportedWireVersion, TLV_TAG_WITNESS_DISPOSED_END,
  TLV_TAG_WITNESS_DISPOSED_SHA256, TLV_TAG_WITNESS_DISPOSED_START, TLV_TAG_WITNESS_PLAN_DIGEST,
  TLV_TAG_WITNESS_SCHEMA, StubRecord, WireFrameEnvelope,
} from '../protocol/constants';
import { canonicalLogicalDigest, sha256Hex } from '../protocol/checksum';
import { encodeRecordFrame, decodeRecordFrameAt, FrameEncodeOptions } from '../wire/frameCodec';
import { scanArchiveStream, ArchiveScanResult } from '../wire/resyncScanner';
import { EvidenceLedger, EvidenceClassification, LedgerSnapshot } from '../reconcile/evidenceLedger';
import { diagnoseCrashTail, CrashTailDiagnosis } from './crashDiagnosis';
import {
  buildCommittedSealRecord, SealRangeSegment, SealCommitmentVerification, verifySealFrameCommitment,
} from './sealCommitment';

/**
 * 安全恢复续写 + 重启重发幂等转正编排。
 *
 * 字节层保证：
 *  1. 原镜像 [0, intactTailEnd) 逐字节保留——最后有效封口点之前的历史（含中段坏块与其后
 *     已封口批次）以及封口点之后完整落盘的未封口尾帧都不重编码、不截断；
 *  2. 仅丢弃 [intactTailEnd, EOF) 的 Torn Tail / 零填充脏扇区 / 伪 STBF 幽灵区间，
 *     并在衔接处写入一帧标准 RECOVERY_WITNESS，TLV 绑定被处置区间的边界与 rawSha256；
 *  3. 待发队列与盘上完整尾帧按 booth#recordSeq + 逻辑摘要/rawSha 裁决：
 *     原字节重发 → EXACT 幂等；跨版本等价 → EQUIV 幂等；盘上缺失 → 以队列原字节补写；
 *     同序号逻辑摘要篡改 → CONFLICT_TAMPER，不写入、交台账 FROZEN_CONFLICT；
 *  4. 续写新业务帧后，由恢复引擎签发覆盖“旧封口点之后全部在档帧”的新强承诺封口。
 */

export interface ResendQueueItem {
  /** 待发队列中的原始 STBF 帧字节（原字节重发）。 */
  readonly rawFrame?: Uint8Array | Buffer;
  /** 或直接给出业务记录，由引擎按 encodeOptions 编码为跨版本等价重发帧。 */
  readonly record?: StubRecord;
  readonly encodeOptions?: FrameEncodeOptions;
  readonly sourceLabel?: string;
}

export interface RecoveryWitnessRequest {
  readonly boothId: string;
  readonly witnessSeq: number;
  readonly witnessSerial: string;
  readonly eventTimestampSec: number;
  readonly noteText?: string;
}

export interface NewSealRequest {
  readonly boothId: string;
  readonly recordSeq: number;
  readonly sealSerial: string;
  readonly eventTimestampSec: number;
  readonly frameVersion?: SupportedWireVersion;
  readonly compress?: boolean;
  /** 默认取新封口承诺范围内的实际帧数。 */
  readonly sealedCount?: number;
}

export type ResendMatchKind =
  | 'EXACT_ON_DISK' | 'EQUIV_ON_DISK' | 'MISSING_ON_DISK'
  | 'CONFLICT_TAMPER' | 'UNPARSEABLE_QUEUE_ITEM';

export type ResendAction =
  | 'LEDGER_DUP' | 'APPEND_MISSING_FRAME' | 'FREEZE_CONFLICT' | 'SKIP_UNPARSEABLE';

export interface ResendMergeDecision {
  readonly queueIndex: number;
  readonly sourceLabel: string;
  readonly boothId: string | null;
  readonly recordSeq: number | null;
  readonly logicalDigest: string | null;
  readonly rawSha256: string | null;
  readonly match: ResendMatchKind;
  readonly matchedRegion: 'UNSEALED_TAIL' | 'SEALED_HISTORY' | null;
  readonly matchedStartOffset: number | null;
  readonly action: ResendAction;
  readonly reason: string;
}

export interface RecoveryWitnessRecord {
  readonly schema: typeof RECOVERY_WITNESS_SCHEMA_V1;
  readonly witnessEnvelope: WireFrameEnvelope | null;
  readonly frameOffset: number;
  readonly frameEndOffset: number;
  readonly frameRawSha256: string;
  readonly disposedSpan: CrashTailDiagnosis['disposedSpan'];
  readonly commitPoint: {
    readonly boothId: string;
    readonly recordSeq: number;
    readonly startOffset: number;
    readonly endOffset: number;
    readonly strength: SealCommitmentVerification['strength'] | null;
    readonly commitmentValid: boolean;
  };
  readonly preservedUnsealedTail: readonly {
    readonly boothId: string;
    readonly recordSeq: number;
    readonly startOffset: number;
    readonly endOffset: number;
    readonly rawSha256: string;
    readonly logicalDigest: string;
  }[];
  readonly resendSummary: {
    readonly total: number;
    readonly exact: number;
    readonly equiv: number;
    readonly missingAppended: number;
    readonly conflict: number;
    readonly unparseable: number;
  };
  readonly appendedQueueFrameCount: number;
  readonly newRecordCount: number;
  readonly newSeal: {
    readonly recordSeq: number;
    readonly startOffset: number;
    readonly endOffset: number;
    readonly commitmentValid: boolean;
    readonly strength: SealCommitmentVerification['strength'];
    readonly commitmentDigest: string | null;
  } | null;
  readonly planDigest: string;
}

export interface QueueReconciliationEntry {
  readonly queueIndex: number;
  readonly classification: EvidenceClassification;
  readonly ledgerSeqKey: string | null;
}

export interface RecoveryReconciliationReport {
  readonly snapshot: LedgerSnapshot;
  readonly queueClassifications: readonly QueueReconciliationEntry[];
}

export interface RecoverCrashOptions {
  readonly budget?: Partial<DecodeBudget>;
  readonly witness: RecoveryWitnessRequest;
  readonly newRecords?: readonly StubRecord[];
  readonly newSeal: NewSealRequest;
  readonly resendQueue?: readonly ResendQueueItem[];
  /** 恢复后立即用 EvidenceLedger 核对“续写归档扫描 + 重启队列重放”。 */
  readonly reconcileWithLedger?: boolean;
  readonly continuedSourceLabel?: string;
  readonly queueSourceLabel?: string;
}

export interface CrashRecoveryResult {
  readonly diagnosis: CrashTailDiagnosis;
  readonly continuedBuffer: Buffer;
  readonly outputScan: ArchiveScanResult;
  readonly witness: RecoveryWitnessRecord;
  readonly resendDecisions: readonly ResendMergeDecision[];
  readonly queueEnvelopes: readonly WireFrameEnvelope[];
  readonly conflictDetected: boolean;
  readonly conflictSeqKeys: readonly string[];
  reconciliation: RecoveryReconciliationReport | null;
}

function u32Bytes(value: number): Buffer {
  const buf = Buffer.alloc(4);
  buf.writeUInt32BE(value >>> 0, 0);
  return buf;
}

function buildRecoveryPlanDigest(params: {
  readonly diagnosis: CrashTailDiagnosis;
  readonly decisions: readonly ResendMergeDecision[];
  readonly newRecordDigests: readonly string[];
  readonly newSealSeq: number;
}): string {
  const hasher = createHash('sha256');
  hasher.update(Buffer.from(`${RECOVERY_WITNESS_DOMAIN}\n`, 'utf8'));
  hasher.update(`disposed=${params.diagnosis.disposedSpan.startOffset}:${params.diagnosis.disposedSpan.endOffset}:${params.diagnosis.disposedSpan.sha256}\n`);
  const seal = params.diagnosis.lastCommittedSeal;
  if (seal) {
    hasher.update(`commit=${seal.envelope.record.boothId}#${seal.envelope.record.recordSeq}@${seal.envelope.startOffset}-${seal.envelope.endOffset}:${seal.commitment.strength}:${seal.commitment.valid}\n`);
  } else {
    hasher.update('commit=NONE\n');
  }
  for (const tail of params.diagnosis.unsealedTailFrames) {
    hasher.update(`tail=${tail.record.boothId}#${tail.record.recordSeq}:${tail.rawSha256}:${tail.logicalDigest}\n`);
  }
  for (const decision of params.decisions) {
    hasher.update(
      `queue=${decision.queueIndex}:${decision.match}:${decision.boothId ?? ''}#${decision.recordSeq ?? ''}`
      + `:${decision.logicalDigest ?? ''}:${decision.rawSha256 ?? ''}:${decision.action}\n`,
    );
  }
  for (const digest of params.newRecordDigests) hasher.update(`newrec=${digest}\n`);
  hasher.update(`newseal=${params.newSealSeq >>> 0}\n`);
  return hasher.digest('hex');
}

interface ResolvedQueueItem {
  readonly index: number;
  readonly rawFrame: Buffer;
  readonly envelope: WireFrameEnvelope | null;
  readonly error: string | null;
  readonly sourceLabel: string;
}

function resolveQueueItem(item: ResendQueueItem, index: number, budget: DecodeBudget): ResolvedQueueItem {
  const sourceLabel = item.sourceLabel ?? `restart-queue-${index}`;
  let rawFrame: Buffer;
  if (item.rawFrame !== undefined) {
    rawFrame = Buffer.isBuffer(item.rawFrame) ? item.rawFrame : Buffer.from(item.rawFrame);
  } else if (item.record) {
    rawFrame = encodeRecordFrame(item.record, { ...(item.encodeOptions ?? {}), budget });
  } else {
    return { index, rawFrame: Buffer.alloc(0), envelope: null, error: '队列项既无 rawFrame 也无 record', sourceLabel };
  }
  try {
    const envelope = decodeRecordFrameAt(rawFrame, 0, index, budget);
    return { index, rawFrame, envelope, error: null, sourceLabel };
  } catch (err) {
    return {
      index, rawFrame, envelope: null,
      error: err instanceof Error ? err.message : String(err),
      sourceLabel,
    };
  }
}

export function reconcileCrashRecovery(
  result: CrashRecoveryResult,
  options?: { readonly continuedSourceLabel?: string; readonly queueSourceLabel?: string },
): RecoveryReconciliationReport {
  const ledger = new EvidenceLedger();
  ledger.ingestScanResult(result.outputScan, options?.continuedSourceLabel ?? 'recovered-continued-archive');
  const queueLabel = options?.queueSourceLabel ?? 'restart-pending-queue';
  const queueClassifications: QueueReconciliationEntry[] = result.queueEnvelopes.map((envelope) => {
    const classification = ledger.ingestEnvelope(envelope, queueLabel);
    return {
      queueIndex: envelope.frameIndex,
      classification,
      ledgerSeqKey: `${envelope.record.boothId}#${envelope.record.recordSeq}`,
    };
  });
  return { snapshot: ledger.snapshot(), queueClassifications };
}

export function recoverCrashArchive(source: Uint8Array, options: RecoverCrashOptions): CrashRecoveryResult {
  const budget = resolveDecodeBudget(options.budget);
  const diagnosis = diagnoseCrashTail(source, { budget });
  const queueItems = options.resendQueue ?? [];

  // 1) 解析重启待发队列。
  const resolvedQueue = queueItems.map((item, index) => resolveQueueItem(item, index, budget));

  // 2) 队列与盘上帧裁决（先于组装，决定哪些缺失帧需要补写）。
  const decisions: ResendMergeDecision[] = [];
  const conflictSeqKeys: string[] = [];
  const appendQueueFrames: Buffer[] = [];
  let exactCount = 0;
  let equivCount = 0;
  let conflictCount = 0;
  let unparseableCount = 0;

  for (const resolved of resolvedQueue) {
    if (!resolved.envelope) {
      unparseableCount += 1;
      decisions.push({
        queueIndex: resolved.index, sourceLabel: resolved.sourceLabel,
        boothId: null, recordSeq: null, logicalDigest: null, rawSha256: null,
        match: 'UNPARSEABLE_QUEUE_ITEM', matchedRegion: null, matchedStartOffset: null,
        action: 'SKIP_UNPARSEABLE', reason: `队列帧无法解码: ${resolved.error}`,
      });
      continue;
    }
    const env = resolved.envelope;
    const seqKey = `${env.record.boothId}#${env.record.recordSeq}`;
    const tailMatch = diagnosis.unsealedTailFrames.find(
      (frame) => `${frame.record.boothId}#${frame.record.recordSeq}` === seqKey,
    );
    const historyMatch = tailMatch ?? diagnosis.sealedHistoryFrames.find(
      (frame) => `${frame.record.boothId}#${frame.record.recordSeq}` === seqKey,
    );
    const matchedRegion: ResendMergeDecision['matchedRegion'] = tailMatch
      ? 'UNSEALED_TAIL'
      : historyMatch ? 'SEALED_HISTORY' : null;

    if (!historyMatch) {
      decisions.push({
        queueIndex: resolved.index, sourceLabel: resolved.sourceLabel,
        boothId: env.record.boothId, recordSeq: env.record.recordSeq,
        logicalDigest: env.logicalDigest, rawSha256: env.rawSha256,
        match: 'MISSING_ON_DISK', matchedRegion: null, matchedStartOffset: null,
        action: 'APPEND_MISSING_FRAME',
        reason: `同序号 ${seqKey} 在崩溃镜像最后封口点之后无完整落盘副本，重发原字节补写`,
      });
      appendQueueFrames.push(resolved.rawFrame);
      continue;
    }

    if (env.logicalDigest !== historyMatch.logicalDigest) {
      conflictCount += 1;
      conflictSeqKeys.push(seqKey);
      decisions.push({
        queueIndex: resolved.index, sourceLabel: resolved.sourceLabel,
        boothId: env.record.boothId, recordSeq: env.record.recordSeq,
        logicalDigest: env.logicalDigest, rawSha256: env.rawSha256,
        match: 'CONFLICT_TAMPER', matchedRegion, matchedStartOffset: historyMatch.startOffset,
        action: 'FREEZE_CONFLICT',
        reason: `重发记录与盘上同序号尾帧 ${seqKey} 逻辑摘要矛盾（${historyMatch.logicalDigest.slice(0, 12)} != ${env.logicalDigest.slice(0, 12)}），立即冻结`,
      });
      continue;
    }

    const isExactRaw = env.rawSha256 === historyMatch.rawSha256;
    if (isExactRaw) exactCount += 1;
    else equivCount += 1;
    decisions.push({
      queueIndex: resolved.index, sourceLabel: resolved.sourceLabel,
      boothId: env.record.boothId, recordSeq: env.record.recordSeq,
      logicalDigest: env.logicalDigest, rawSha256: env.rawSha256,
      match: isExactRaw ? 'EXACT_ON_DISK' : 'EQUIV_ON_DISK',
      matchedRegion, matchedStartOffset: historyMatch.startOffset,
      action: 'LEDGER_DUP',
      reason: isExactRaw
        ? `重发原字节与盘上完整帧 ${seqKey} rawSha256 一致，台账按 EXACT_WIRE_DUP 幂等收敛`
        : `跨版本等价重发与盘上帧 ${seqKey} 规范逻辑摘要一致，台账按 CROSS_VERSION_EQUIV_DUP 幂等收敛`,
    });
  }

  // 3) 组装续写缓冲：原样保留前缀 [0, intactTailEnd)。
  const prefix = source.subarray(0, diagnosis.intactTailEndOffset);
  const chunks: Uint8Array[] = [prefix];
  let outCursor = diagnosis.intactTailEndOffset;

  const trackSegment = (frame: Buffer): SealRangeSegment => {
    const startOffset = outCursor;
    outCursor += frame.byteLength;
    chunks.push(frame);
    return { startOffset, endOffset: outCursor, rawBytes: frame };
  };

  // 新封口承诺范围起点 = 最后有效封口点结束处（其后所有在档帧都属于新批次）。
  const rangeStartOffset = diagnosis.commitEndOffset;
  const rangeSegments: SealRangeSegment[] = diagnosis.unsealedTailFrames.map((frame) => ({
    startOffset: frame.startOffset,
    endOffset: frame.endOffset,
    rawBytes: source.subarray(frame.startOffset, frame.endOffset),
  }));

  // 3a) 恢复见证帧（标准 RECOVERY_WITNESS 帧，携带可核查结构化 TLV）。
  const planDigestBeforeWitness = buildRecoveryPlanDigest({
    diagnosis, decisions,
    newRecordDigests: (options.newRecords ?? []).map((record) => canonicalLogicalDigest(record)),
    newSealSeq: options.newSeal.recordSeq,
  });
  const witnessExtensions: ScalarTlvEntry[] = [
    { tag: TLV_TAG_WITNESS_SCHEMA, data: { kind: 'uint32', value: RECOVERY_WITNESS_SCHEMA_V1 } },
    { tag: TLV_TAG_WITNESS_DISPOSED_START, data: { kind: 'uint32', value: diagnosis.disposedSpan.startOffset >>> 0 } },
    { tag: TLV_TAG_WITNESS_DISPOSED_END, data: { kind: 'uint32', value: diagnosis.disposedSpan.endOffset >>> 0 } },
    { tag: TLV_TAG_WITNESS_DISPOSED_SHA256, data: { kind: 'bytes', value: Buffer.from(diagnosis.disposedSpan.sha256, 'hex') } },
    { tag: TLV_TAG_WITNESS_PLAN_DIGEST, data: { kind: 'bytes', value: Buffer.from(planDigestBeforeWitness, 'hex') } },
  ];
  const witnessNote = options.witness.noteText
    ?? `SVAR-RECOVERY-WITNESS V1 disposed=[${diagnosis.disposedSpan.startOffset},${diagnosis.disposedSpan.endOffset})`
      + ` sha256=${diagnosis.disposedSpan.sha256.slice(0, 24)} preservedTail=${diagnosis.unsealedTailFrames.length}`
      + ` queueExact=${exactCount} queueEquiv=${equivCount} appended=${appendQueueFrames.length} conflict=${conflictCount}`;
  const witnessRecord: StubRecord = {
    boothId: options.witness.boothId,
    recordSeq: options.witness.witnessSeq,
    operation: 'RECOVERY_WITNESS',
    stubSerial: options.witness.witnessSerial,
    eventTimestampSec: options.witness.eventTimestampSec,
    noteText: witnessNote,
    extensions: witnessExtensions,
  };
  const witnessFrame = encodeRecordFrame(witnessRecord, { frameVersion: 2, compress: true, budget });
  const witnessSegment = trackSegment(witnessFrame);
  rangeSegments.push(witnessSegment);
  const witnessFrameOffset = witnessSegment.startOffset;
  const witnessFrameEnd = witnessSegment.endOffset;
  const witnessFrameSha = sha256Hex(witnessFrame);

  // 3b) 盘上缺失的重发尾帧以队列原字节补写（保持其 rawSha256 证据）。
  for (const frame of appendQueueFrames) {
    rangeSegments.push(trackSegment(frame));
  }

  // 3c) 重启后新产生的业务记录。
  const newRecordDigests: string[] = [];
  for (const record of options.newRecords ?? []) {
    newRecordDigests.push(canonicalLogicalDigest(record));
    const frame = encodeRecordFrame(record, { frameVersion: 2, compress: true, budget });
    rangeSegments.push(trackSegment(frame));
  }

  // 3d) 新强承诺封口：覆盖 [commitEndOffset, sealStart) 内全部在档帧。
  const newSealStart = outCursor;
  const sealRecord = buildCommittedSealRecord({
    boothId: options.newSeal.boothId,
    recordSeq: options.newSeal.recordSeq,
    sealSerial: options.newSeal.sealSerial,
    eventTimestampSec: options.newSeal.eventTimestampSec,
    rangeStartOffset,
    rangeEndOffset: newSealStart,
    segments: rangeSegments,
    sealedCount: options.newSeal.sealedCount ?? rangeSegments.length,
  });
  const newSealFrame = encodeRecordFrame(sealRecord, {
    frameVersion: options.newSeal.frameVersion ?? 2,
    compress: options.newSeal.compress ?? true,
    budget,
  });
  const sealSegment = trackSegment(newSealFrame);

  const continuedBuffer = Buffer.concat(chunks);

  // 4) 产物标准扫描自检（前缀中的中段坏块仍保留，故允许重同步跨过去）。
  const outputScan = scanArchiveStream(continuedBuffer, { resyncOnCorruption: true, budget });
  const newSealEnvelope = outputScan.frames.find(
    (frame) => frame.record.operation === 'CHECKPOINT_SEAL' && frame.record.recordSeq === options.newSeal.recordSeq
      && frame.startOffset === newSealStart,
  ) ?? null;
  const newSealVerification: SealCommitmentVerification | null = newSealEnvelope
    ? verifySealFrameCommitment(continuedBuffer, newSealEnvelope, budget)
    : null;
  const witnessEnvelope = outputScan.frames.find(
    (frame) => frame.record.operation === 'RECOVERY_WITNESS' && frame.record.recordSeq === options.witness.witnessSeq,
  ) ?? null;

  const planDigest = buildRecoveryPlanDigest({
    diagnosis, decisions, newRecordDigests, newSealSeq: options.newSeal.recordSeq,
  });

  const witness: RecoveryWitnessRecord = {
    schema: RECOVERY_WITNESS_SCHEMA_V1,
    witnessEnvelope,
    frameOffset: witnessFrameOffset,
    frameEndOffset: witnessFrameEnd,
    frameRawSha256: witnessFrameSha,
    disposedSpan: diagnosis.disposedSpan,
    commitPoint: {
      boothId: diagnosis.lastCommittedSeal?.envelope.record.boothId ?? options.newSeal.boothId,
      recordSeq: diagnosis.lastCommittedSeal?.envelope.record.recordSeq ?? 0,
      startOffset: diagnosis.commitStartOffset,
      endOffset: diagnosis.commitEndOffset,
      strength: diagnosis.lastCommittedSeal?.commitment.strength ?? null,
      commitmentValid: diagnosis.lastCommittedSeal?.commitment.valid ?? false,
    },
    preservedUnsealedTail: diagnosis.unsealedTailFrames.map((frame) => ({
      boothId: frame.record.boothId,
      recordSeq: frame.record.recordSeq,
      startOffset: frame.startOffset,
      endOffset: frame.endOffset,
      rawSha256: frame.rawSha256,
      logicalDigest: frame.logicalDigest,
    })),
    resendSummary: {
      total: resolvedQueue.length,
      exact: exactCount,
      equiv: equivCount,
      missingAppended: appendQueueFrames.length,
      conflict: conflictCount,
      unparseable: unparseableCount,
    },
    appendedQueueFrameCount: appendQueueFrames.length,
    newRecordCount: (options.newRecords ?? []).length,
    newSeal: {
      recordSeq: options.newSeal.recordSeq,
      startOffset: newSealStart,
      endOffset: sealSegment.endOffset,
      commitmentValid: newSealVerification?.valid ?? false,
      strength: newSealVerification?.strength ?? 'BROKEN',
      commitmentDigest: newSealVerification?.fields?.commitmentDigest ?? null,
    },
    planDigest,
  };

  const result: CrashRecoveryResult = {
    diagnosis,
    continuedBuffer,
    outputScan,
    witness,
    resendDecisions: decisions,
    queueEnvelopes: resolvedQueue.map((item) => item.envelope).filter((env): env is WireFrameEnvelope => env !== null),
    conflictDetected: conflictCount > 0,
    conflictSeqKeys,
    reconciliation: null,
  };

  if (options.reconcileWithLedger) {
    result.reconciliation = reconcileCrashRecovery(result, {
      continuedSourceLabel: options.continuedSourceLabel ?? 'recovered-continued-archive',
      queueSourceLabel: options.queueSourceLabel ?? 'restart-pending-queue',
    });
  }
  return result;
}

/** 便捷封装：诊断 + 恢复 + 台账核对一步完成。 */
export function recoverAndReconcileCrashArchive(
  source: Uint8Array,
  options: RecoverCrashOptions,
): CrashRecoveryResult {
  return recoverCrashArchive(source, { ...options, reconcileWithLedger: true });
}
