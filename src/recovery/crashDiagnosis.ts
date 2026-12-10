import { hexSlicePreview, sha256Hex } from '../protocol/checksum';
import {
  ContainerHeader, CorruptSpanDiagnostic, DecodeBudget, DecodeErrorCode,
  resolveDecodeBudget, STBF_HEADER_BYTES, WireCodecError, WireFrameEnvelope,
} from '../protocol/constants';
import { decodeContainerHeader, decodeFrameHeaderAt, decodeRecordFrameAt } from '../wire/frameCodec';
import { ArchiveScanResult, scanArchiveStream } from '../wire/resyncScanner';
import { SealCommitmentVerification, verifySealFrameCommitment } from './sealCommitment';

/**
 * 掉电崩溃归档尾部诊断。
 *
 * 核心分界：最后一个“通过前驱范围累积承诺核验”的 CHECKPOINT_SEAL 提交点。
 *  - 该点之前的所有字节（含中段局部闪存坏块及其后已封口批次）一律属于既有历史，
 *    诊断只隔离/上报，绝不建议截断；
 *  - 该点之后执行不跳帧的严格连续行走：能完整 CRC/解码的帧 = 已完整落盘但未封口尾帧；
 *    第一处解码失败起 = Torn Tail 残尾 + 预分配零填充 + 脏扇区伪 STBF/旧封口碎片，
 *    统一构成“待处置残尾区间”，其区间摘要进入恢复见证。
 */

export type DirtyFragmentKind =
  | 'STBF_MAGIC_ONLY'
  | 'PARTIAL_HEADER'
  | 'HEADER_REJECTED'
  | 'BODY_TRUNCATED'
  | 'BODY_CRC_MISMATCH'
  | 'BITSTREAM_INVALID'
  | 'PAYLOAD_INVALID'
  | 'GHOST_SEAL_BROKEN_COMMITMENT'
  | 'GHOST_SEAL_LEGACY'
  | 'VALID_FRAME_IN_RESIDUAL';

export interface ZeroFillRun {
  readonly startOffset: number;
  readonly endOffset: number;
  readonly byteLength: number;
}

export interface DirtyStbfFragment {
  readonly offset: number;
  readonly kind: DirtyFragmentKind;
  readonly errorCode: DecodeErrorCode | null;
  readonly message: string;
  readonly fragmentEndOffset: number;
  readonly rawFragmentSha256: string;
  readonly sealCommitment: SealCommitmentVerification | null;
}

export interface TornTailDescriptor {
  readonly startOffset: number;
  /** 按帧头声明长度推断的残尾逻辑结束（可能超过镜像长度）。 */
  readonly declaredFrameEnd: number | null;
  /** 实际可观测残尾结束（镜像末尾或声明边界取小）。 */
  readonly endOffset: number;
  readonly observedEndOffset: number;
  readonly faultCode: DecodeErrorCode;
  readonly message: string;
  readonly hasStbfSyncMagic: boolean;
  readonly headerBytesAvailable: number;
  readonly rawSpanSha256: string;
  readonly hexPreview: string;
}

export interface TailResidualSummary {
  readonly startOffset: number;
  readonly endOffset: number;
  readonly byteLength: number;
  readonly sha256: string;
  readonly zeroFillRuns: readonly ZeroFillRun[];
  readonly stbfFragments: readonly DirtyStbfFragment[];
  readonly tornTail: TornTailDescriptor | null;
}

export interface CommittedSealPoint {
  readonly envelope: WireFrameEnvelope;
  readonly commitment: SealCommitmentVerification;
}

export interface CrashTailDiagnosis {
  readonly schema: 'SVAR-CRASH-TAIL-DIAGNOSIS-V1';
  readonly archiveSha256: string;
  readonly totalBytes: number;
  readonly containerHeader: ContainerHeader | null;
  readonly scan: ArchiveScanResult;
  /** 最后一个通过承诺核验（或旧式结构合法）的封口提交点；整份归档无封口时为 null。 */
  readonly lastCommittedSeal: CommittedSealPoint | null;
  /** 安全续写前缀边界：优先最后封口结束；无封口时退化为最后可解码帧结束或容器头末尾。 */
  readonly safePrefixEndOffset: number;
  readonly commitStartOffset: number;
  readonly commitEndOffset: number;
  /** 最后有效封口点之前的中段/历史坏块（必须原样保留）。 */
  readonly historicalCorruptSpans: readonly CorruptSpanDiagnostic[];
  /** 截止最后有效封口点（含）的全部已恢复合法帧，偏移与 rawSha 与原镜像一致。 */
  readonly sealedHistoryFrames: readonly WireFrameEnvelope[];
  /** 最后封口点之后、严格连续行走确认完整落盘的未封口尾帧。 */
  readonly unsealedTailFrames: readonly WireFrameEnvelope[];
  readonly intactTailEndOffset: number;
  readonly tailFault: { readonly code: DecodeErrorCode; readonly message: string; readonly offset: number } | null;
  readonly tornTail: TornTailDescriptor | null;
  readonly residual: TailResidualSummary;
  /** 恢复续写时应整体丢弃并见证的残尾区间 [intactTailEndOffset, totalBytes)。 */
  readonly disposedSpan: {
    readonly startOffset: number;
    readonly endOffset: number;
    readonly byteLength: number;
    readonly sha256: string;
  };
  readonly counts: {
    readonly sealedHistoryFrames: number;
    readonly historicalCorruptSpans: number;
    readonly unsealedTailFrames: number;
    readonly stbfFragments: number;
    readonly ghostSealsRejected: number;
    readonly zeroFillBytes: number;
  };
}

export interface DiagnoseCrashTailOptions {
  readonly budget?: Partial<DecodeBudget>;
  /** 残尾脏扇区线性扫描时，对每个 STBF 候选做完整解码核验（默认 true）。 */
  readonly inspectFragments?: boolean;
}

function hasStbfMagicAt(source: Uint8Array, pos: number): boolean {
  return pos + 4 <= source.byteLength
    && source[pos] === 0x53 && source[pos + 1] === 0x54
    && source[pos + 2] === 0x42 && source[pos + 3] === 0x46;
}

function failureOf(err: unknown, offset: number): { readonly code: DecodeErrorCode; readonly message: string } {
  if (err instanceof WireCodecError) return { code: err.code, message: err.message };
  return { code: 'PAYLOAD_MALFORMED_FIELD', message: `[unexpected@${offset}] ${err instanceof Error ? err.message : String(err)}` };
}

function classifyFragmentError(code: DecodeErrorCode): DirtyFragmentKind {
  if (code === 'FRAME_TRUNCATED_HEADER') return 'PARTIAL_HEADER';
  if (code === 'FRAME_BAD_MAGIC' || code === 'FRAME_HEADER_CRC_MISMATCH' || code === 'FRAME_UNSUPPORTED_VERSION'
    || code === 'FRAME_INVALID_FLAGS' || code === 'BUDGET_COMPRESSED_SIZE_EXCEEDED'
    || code === 'BUDGET_UNCOMPRESSED_SIZE_EXCEEDED' || code === 'BUDGET_EXPANSION_RATIO_EXCEEDED') {
    return 'HEADER_REJECTED';
  }
  if (code === 'FRAME_TRUNCATED_BODY') return 'BODY_TRUNCATED';
  if (code === 'FRAME_PAYLOAD_CRC_MISMATCH') return 'BODY_CRC_MISMATCH';
  if (code.startsWith('BITSTREAM_')) return 'BITSTREAM_INVALID';
  return 'PAYLOAD_INVALID';
}

function scanZeroRuns(source: Uint8Array, start: number, end: number, minRun = 8): ZeroFillRun[] {
  const runs: ZeroFillRun[] = [];
  let runStart = -1;
  for (let pos = start; pos <= end; pos += 1) {
    const isZero = pos < end && source[pos] === 0x00;
    if (isZero && runStart < 0) runStart = pos;
    if (!isZero && runStart >= 0) {
      if (pos - runStart >= minRun) runs.push({ startOffset: runStart, endOffset: pos, byteLength: pos - runStart });
      runStart = -1;
    }
  }
  return runs;
}

function inspectStbfFragment(
  source: Uint8Array,
  pos: number,
  budget: DecodeBudget,
  scanSealVerdict: SealCommitmentVerification | null,
): DirtyStbfFragment {
  const headerAvailable = Math.max(0, Math.min(STBF_HEADER_BYTES, source.byteLength - pos));
  let header: ReturnType<typeof decodeFrameHeaderAt> | null = null;
  let headerError: { code: DecodeErrorCode; message: string } | null = null;
  try {
    header = decodeFrameHeaderAt(source, pos, budget);
  } catch (err) {
    headerError = failureOf(err, pos);
  }

  if (!header) {
    const fragmentEnd = Math.min(source.byteLength, pos + Math.max(4, headerAvailable));
    const kind: DirtyFragmentKind = headerError?.code === 'FRAME_TRUNCATED_HEADER'
      ? 'PARTIAL_HEADER'
      : headerError ? classifyFragmentError(headerError.code) : 'STBF_MAGIC_ONLY';
    return {
      offset: pos, kind,
      errorCode: headerError?.code ?? null,
      message: headerError?.message ?? '仅发现 STBF 魔数字节，不足帧头',
      fragmentEndOffset: fragmentEnd,
      rawFragmentSha256: sha256Hex(source, pos, fragmentEnd),
      sealCommitment: null,
    };
  }

  const declaredEnd = pos + STBF_HEADER_BYTES + header.compressedLength;
  const frameSpanEnd = Math.min(source.byteLength, declaredEnd);
  let envelope: WireFrameEnvelope | null = null;
  let bodyError: { code: DecodeErrorCode; message: string } | null = null;
  try {
    envelope = decodeRecordFrameAt(source, pos, 0, budget);
  } catch (err) {
    bodyError = failureOf(err, pos);
  }

  if (!envelope) {
    return {
      offset: pos,
      kind: classifyFragmentError(bodyError?.code ?? 'FRAME_TRUNCATED_BODY'),
      errorCode: bodyError?.code ?? null,
      message: bodyError?.message ?? '候选帧解码失败',
      fragmentEndOffset: frameSpanEnd,
      rawFragmentSha256: sha256Hex(source, pos, frameSpanEnd),
      sealCommitment: null,
    };
  }

  if (envelope.record.operation === 'CHECKPOINT_SEAL') {
    const verdict = scanSealVerdict ?? verifySealFrameCommitment(source, envelope, budget);
    const kind: DirtyFragmentKind = verdict.valid
      ? (verdict.strength === 'STRONG' ? 'GHOST_SEAL_BROKEN_COMMITMENT' : 'GHOST_SEAL_LEGACY')
      : 'GHOST_SEAL_BROKEN_COMMITMENT';
    // 能在残尾脏区完整解码的封口一律不是活提交点：强承诺核验失败即旧碎片；
    // 即便降级为 LEGACY，它也位于严格行走中断之后的脏区，按幽灵碎片登记。
    return {
      offset: pos,
      kind: verdict.valid && verdict.strength === 'STRONG' ? 'VALID_FRAME_IN_RESIDUAL' : kind,
      errorCode: verdict.valid ? null : 'SEAL_COMMITMENT_DIGEST_MISMATCH',
      message: verdict.valid
        ? '残尾脏区中存在结构完整的封口候选（需结合行走路径判定为幽灵）'
        : `残尾旧封口碎片承诺核验失败: ${verdict.rejectionReasons.join('; ')}`,
      fragmentEndOffset: envelope.endOffset,
      rawFragmentSha256: envelope.rawSha256,
      sealCommitment: verdict,
    };
  }

  return {
    offset: pos, kind: 'VALID_FRAME_IN_RESIDUAL', errorCode: null,
    message: '残尾区间内通过完整解码的非封口候选帧',
    fragmentEndOffset: envelope.endOffset,
    rawFragmentSha256: envelope.rawSha256,
    sealCommitment: null,
  };
}

/**
 * 诊断崩溃归档。永不抛错于畸形输入（非预期异常也会收敛为诊断结果或向上抛出编程错误之外的
 * WireCodecError 分类），调用方仍可用 try/catch 兜底。
 */
export function diagnoseCrashTail(source: Uint8Array, options?: DiagnoseCrashTailOptions): CrashTailDiagnosis {
  const budget = resolveDecodeBudget(options?.budget);
  const inspectFragments = options?.inspectFragments ?? true;
  const archiveSha256 = sha256Hex(source);

  let containerHeader: ContainerHeader | null = null;
  try {
    containerHeader = decodeContainerHeader(source, 0);
  } catch {
    containerHeader = null;
  }

  const scan = scanArchiveStream(source, { resyncOnCorruption: true, budget });

  // 1) 核验扫描到的全部封口，选取最后一个有效提交点。强承诺封口自证范围，优先于旧式封口；
  //    若整份归档只有旧式合法封口（兼容既有归档），则取顺序上最后一个结构合法封口。
  const sealPoints: CommittedSealPoint[] = [];
  const verdictByOffset = new Map<number, SealCommitmentVerification>();
  for (const frame of scan.frames) {
    if (frame.record.operation !== 'CHECKPOINT_SEAL') continue;
    const verdict = verifySealFrameCommitment(source, frame, budget);
    verdictByOffset.set(frame.startOffset, verdict);
    if (verdict.valid) sealPoints.push({ envelope: frame, commitment: verdict });
  }

  const strongPoints = sealPoints.filter((point) => point.commitment.strength === 'STRONG');
  const selectedPool = strongPoints.length > 0 ? strongPoints : sealPoints;
  const lastCommittedSeal: CommittedSealPoint | null = selectedPool.length > 0
    ? selectedPool.reduce((latest, point) =>
      point.envelope.endOffset > latest.envelope.endOffset ? point : latest)
    : null;

  const lastDecodedFrame = scan.frames.reduce<WireFrameEnvelope | null>(
    (latest, frame) => (latest === null || frame.endOffset > latest.endOffset ? frame : latest), null,
  );
  const safePrefixEndOffset = lastCommittedSeal?.envelope.endOffset
    ?? lastDecodedFrame?.endOffset
    ?? Math.min(16, source.byteLength);
  const commitEndOffset = lastCommittedSeal?.envelope.endOffset ?? safePrefixEndOffset;
  const commitStartOffset = lastCommittedSeal?.envelope.startOffset ?? safePrefixEndOffset;

  // 2) 从最后提交点末尾执行严格连续行走（不做前瞻跳帧），区分完整未封口尾帧与残尾起点。
  const unsealedTailFrames: WireFrameEnvelope[] = [];
  let cursor = commitEndOffset;
  let tailFault: { code: DecodeErrorCode; message: string; offset: number } | null = null;
  let tailFrameIndex = scan.frames.length;
  while (cursor < source.byteLength) {
    if (unsealedTailFrames.length + 1 > budget.maxFramesPerArchive) {
      tailFault = {
        code: 'FRAME_COUNT_EXCEEDED',
        message: `未封口尾帧数达到上限 ${budget.maxFramesPerArchive}`,
        offset: cursor,
      };
      break;
    }
    try {
      const envelope = decodeRecordFrameAt(source, cursor, tailFrameIndex, budget);
      unsealedTailFrames.push(envelope);
      tailFrameIndex += 1;
      cursor = envelope.endOffset;
    } catch (err) {
      const failure = failureOf(err, cursor);
      tailFault = { code: failure.code, message: failure.message, offset: cursor };
      break;
    }
  }
  const intactTailEndOffset = cursor;

  // 3) 残尾区间分类：零填充游程 + 全部 STBF 候选碎片（含半写残帧与旧封口幽灵）。
  const residualStart = intactTailEndOffset;
  const residualEnd = source.byteLength;
  const zeroFillRuns = scanZeroRuns(source, residualStart, residualEnd);
  const zeroFillBytes = zeroFillRuns.reduce((acc, run) => acc + run.byteLength, 0);

  const stbfFragments: DirtyStbfFragment[] = [];
  if (inspectFragments) {
    for (let pos = residualStart; pos + 4 <= residualEnd; pos += 1) {
      if (!hasStbfMagicAt(source, pos)) continue;
      const verdict = verdictByOffset.get(pos) ?? null;
      stbfFragments.push(inspectStbfFragment(source, pos, budget, verdict));
    }
  }

  let tornTail: TornTailDescriptor | null = null;
  if (tailFault && residualStart < residualEnd) {
    let declaredFrameEnd: number | null = null;
    let headerBytesAvailable = Math.max(0, Math.min(STBF_HEADER_BYTES, residualEnd - residualStart));
    try {
      const header = decodeFrameHeaderAt(source, residualStart, budget);
      declaredFrameEnd = residualStart + STBF_HEADER_BYTES + header.compressedLength;
      headerBytesAvailable = STBF_HEADER_BYTES;
    } catch {
      // 帧头本身半写或 CRC 失败：保持 declaredFrameEnd=null。
    }
    const logicalEnd = declaredFrameEnd === null ? residualEnd : Math.min(residualEnd, declaredFrameEnd);
    tornTail = {
      startOffset: residualStart,
      declaredFrameEnd,
      endOffset: logicalEnd,
      observedEndOffset: residualEnd,
      faultCode: tailFault.code,
      message: tailFault.message,
      hasStbfSyncMagic: hasStbfMagicAt(source, residualStart),
      headerBytesAvailable,
      rawSpanSha256: sha256Hex(source, residualStart, logicalEnd),
      hexPreview: hexSlicePreview(source, residualStart, Math.min(residualEnd, residualStart + 64), 24),
    };
  }

  const residual: TailResidualSummary = {
    startOffset: residualStart,
    endOffset: residualEnd,
    byteLength: residualEnd - residualStart,
    sha256: sha256Hex(source, residualStart, residualEnd),
    zeroFillRuns,
    stbfFragments,
    tornTail,
  };

  // 4) 最后提交点之前的损坏跨度即中段历史坏块；其后的扫描跨度属于残尾/脏区，不计入历史。
  const historicalCorruptSpans = scan.corruptSpans.filter((span) => span.endOffset <= commitEndOffset);

  const sealedHistoryFrames = scan.frames.filter((frame) => frame.endOffset <= commitEndOffset);
  const ghostSealsRejected = stbfFragments.filter(
    (fragment) => fragment.kind === 'GHOST_SEAL_BROKEN_COMMITMENT' || fragment.kind === 'GHOST_SEAL_LEGACY',
  ).length;

  return {
    schema: 'SVAR-CRASH-TAIL-DIAGNOSIS-V1',
    archiveSha256,
    totalBytes: source.byteLength,
    containerHeader,
    scan,
    lastCommittedSeal,
    safePrefixEndOffset,
    commitStartOffset,
    commitEndOffset,
    historicalCorruptSpans,
    sealedHistoryFrames,
    unsealedTailFrames,
    intactTailEndOffset,
    tailFault,
    tornTail,
    residual,
    disposedSpan: {
      startOffset: residualStart,
      endOffset: residualEnd,
      byteLength: residualEnd - residualStart,
      sha256: residual.sha256,
    },
    counts: {
      sealedHistoryFrames: sealedHistoryFrames.length,
      historicalCorruptSpans: historicalCorruptSpans.length,
      unsealedTailFrames: unsealedTailFrames.length,
      stbfFragments: stbfFragments.length,
      ghostSealsRejected,
      zeroFillBytes,
    },
  };
}
