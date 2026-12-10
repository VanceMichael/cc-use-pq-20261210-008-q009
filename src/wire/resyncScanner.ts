import { hexSlicePreview, sha256Hex } from '../protocol/checksum';
import {
  ContainerHeader, CorruptSpanDiagnostic, DecodeBudget, DecodeErrorCode,
  resolveDecodeBudget, STBF_HEADER_BYTES, SVAR_HEADER_BYTES, WireCodecError, WireFrameEnvelope,
} from '../protocol/constants';
import { decodeContainerHeader, decodeFrameHeaderAt, decodeRecordFrameAt } from './frameCodec';

export interface ScanArchiveOptions {
  readonly resyncOnCorruption?: boolean;
  readonly strictDualFrameLookahead?: boolean;
  readonly budget?: Partial<DecodeBudget>;
}

export interface ArchiveScanResult {
  readonly archiveSha256: string;
  readonly totalBytes: number;
  readonly containerHeader: ContainerHeader | null;
  readonly frames: readonly WireFrameEnvelope[];
  readonly corruptSpans: readonly CorruptSpanDiagnostic[];
  readonly decoyCandidatesRejected: number;
  readonly resyncCount: number;
  readonly unrecoveredBytes: number;
  readonly isClean: boolean;
}

interface ResyncSearchOutcome {
  readonly recoveredEnvelope: WireFrameEnvelope | null;
  readonly decoysRejected: number;
}

function buildCorruptDiagnostic(
  source: Uint8Array,
  startOffset: number,
  endOffset: number,
  code: DecodeErrorCode,
  message: string,
  resynced: boolean,
  recoveredAtOffset: number | null,
): CorruptSpanDiagnostic {
  const safeEnd = Math.max(startOffset, Math.min(source.byteLength, endOffset));
  return {
    startOffset,
    endOffset: safeEnd,
    skippedBytes: safeEnd - startOffset,
    primaryErrorCode: code,
    message,
    resynced,
    recoveredAtOffset,
    rawSpanSha256: sha256Hex(source, startOffset, safeEnd),
    hexPreview: hexSlicePreview(source, startOffset, safeEnd, 24),
  };
}

function hasStbfMagicAt(source: Uint8Array, pos: number): boolean {
  return (
    pos + 4 <= source.byteLength &&
    source[pos] === 0x53 &&
    source[pos + 1] === 0x54 &&
    source[pos + 2] === 0x42 &&
    source[pos + 3] === 0x46
  );
}

function isNextBoundaryAligned(source: Uint8Array, afterOffset: number, budget: DecodeBudget): boolean {
  if (afterOffset === source.byteLength) return true;
  if (source.byteLength - afterOffset < STBF_HEADER_BYTES || !hasStbfMagicAt(source, afterOffset)) {
    return false;
  }
  try {
    const nextHeader = decodeFrameHeaderAt(source, afterOffset, budget);
    return afterOffset + STBF_HEADER_BYTES + nextHeader.compressedLength <= source.byteLength;
  } catch {
    return false;
  }
}

function searchForwardResync(
  source: Uint8Array,
  searchStart: number,
  nextFrameIndex: number,
  budget: DecodeBudget,
  strictDualFrameLookahead: boolean,
): ResyncSearchOutcome {
  const maxCandidateStart = Math.min(
    source.byteLength - STBF_HEADER_BYTES,
    searchStart + budget.maxRecoveryScanBytes,
  );
  let decoysRejected = 0;
  let fallbackIsolatedCandidate: WireFrameEnvelope | null = null;

  for (let pos = searchStart; pos <= maxCandidateStart; pos += 1) {
    if (!hasStbfMagicAt(source, pos)) continue;
    try {
      decodeFrameHeaderAt(source, pos, budget);
    } catch {
      decoysRejected += 1;
      continue;
    }

    let candidateEnvelope: WireFrameEnvelope;
    try {
      candidateEnvelope = decodeRecordFrameAt(source, pos, nextFrameIndex, budget);
    } catch {
      decoysRejected += 1;
      continue;
    }

    if (isNextBoundaryAligned(source, candidateEnvelope.endOffset, budget)) {
      return { recoveredEnvelope: candidateEnvelope, decoysRejected };
    }
    if (!strictDualFrameLookahead && fallbackIsolatedCandidate === null) {
      fallbackIsolatedCandidate = candidateEnvelope;
    } else {
      decoysRejected += 1;
    }
  }

  return { recoveredEnvelope: fallbackIsolatedCandidate, decoysRejected };
}

function toCodecFailure(err: unknown, fallbackOffset: number): { readonly code: DecodeErrorCode; readonly message: string } {
  if (err instanceof WireCodecError) {
    return { code: err.code, message: err.message };
  }
  return { code: 'PAYLOAD_MALFORMED_FIELD', message: `[unexpected@${fallbackOffset}] ${err instanceof Error ? err.message : String(err)}` };
}

export function scanArchiveStream(source: Uint8Array, options?: ScanArchiveOptions): ArchiveScanResult {
  const budget = resolveDecodeBudget(options?.budget);
  const resyncOnCorruption = options?.resyncOnCorruption ?? true;
  const strictDualFrameLookahead = options?.strictDualFrameLookahead ?? false;
  const archiveSha256 = sha256Hex(source);

  if (source.byteLength > budget.maxArchiveBytes) {
    const span = buildCorruptDiagnostic(
      source, 0, source.byteLength, 'ARCHIVE_SIZE_EXCEEDED',
      `输入字节流长度 ${source.byteLength} 超出归档预算上限 ${budget.maxArchiveBytes}`, false, null,
    );
    return {
      archiveSha256, totalBytes: source.byteLength, containerHeader: null, frames: [],
      corruptSpans: [span], decoyCandidatesRejected: 0, resyncCount: 0,
      unrecoveredBytes: source.byteLength, isClean: false,
    };
  }

  const frames: WireFrameEnvelope[] = [];
  const corruptSpans: CorruptSpanDiagnostic[] = [];
  let decoyCandidatesRejected = 0;
  let resyncCount = 0;
  let unrecoveredBytes = 0;
  let containerHeader: ContainerHeader | null = null;
  let cursor = 0;

  try {
    containerHeader = decodeContainerHeader(source, 0);
    cursor = SVAR_HEADER_BYTES;
  } catch (err) {
    const failure = toCodecFailure(err, 0);
    if (!resyncOnCorruption || source.byteLength < STBF_HEADER_BYTES) {
      corruptSpans.push(buildCorruptDiagnostic(source, 0, source.byteLength, failure.code, failure.message, false, null));
      return {
        archiveSha256, totalBytes: source.byteLength, containerHeader: null, frames: [],
        corruptSpans, decoyCandidatesRejected: 0, resyncCount: 0,
        unrecoveredBytes: source.byteLength, isClean: false,
      };
    }

    const headerRecovery = searchForwardResync(source, 0, 0, budget, strictDualFrameLookahead);
    decoyCandidatesRejected += headerRecovery.decoysRejected;
    if (!headerRecovery.recoveredEnvelope) {
      corruptSpans.push(buildCorruptDiagnostic(source, 0, source.byteLength, failure.code, failure.message, false, null));
      return {
        archiveSha256, totalBytes: source.byteLength, containerHeader: null, frames: [],
        corruptSpans, decoyCandidatesRejected, resyncCount: 0,
        unrecoveredBytes: source.byteLength, isClean: false,
      };
    }

    const recovered = headerRecovery.recoveredEnvelope;
    corruptSpans.push(buildCorruptDiagnostic(source, 0, recovered.startOffset, failure.code, failure.message, true, recovered.startOffset));
    resyncCount += 1;
    frames.push(recovered);
    cursor = recovered.endOffset;
  }

  while (cursor < source.byteLength) {
    if (frames.length >= budget.maxFramesPerArchive) {
      unrecoveredBytes += source.byteLength - cursor;
      corruptSpans.push(buildCorruptDiagnostic(
        source, cursor, source.byteLength, 'FRAME_COUNT_EXCEEDED',
        `已解码帧数达到上限 ${budget.maxFramesPerArchive}`, false, null,
      ));
      break;
    }

    try {
      const envelope = decodeRecordFrameAt(source, cursor, frames.length, budget);
      frames.push(envelope);
      cursor = envelope.endOffset;
    } catch (err) {
      const faultStart = cursor;
      const failure = toCodecFailure(err, faultStart);
      if (!resyncOnCorruption || source.byteLength - (faultStart + 1) < STBF_HEADER_BYTES) {
        unrecoveredBytes += source.byteLength - faultStart;
        corruptSpans.push(buildCorruptDiagnostic(source, faultStart, source.byteLength, failure.code, failure.message, false, null));
        break;
      }

      const outcome = searchForwardResync(source, faultStart + 1, frames.length, budget, strictDualFrameLookahead);
      decoyCandidatesRejected += outcome.decoysRejected;
      if (!outcome.recoveredEnvelope) {
        unrecoveredBytes += source.byteLength - faultStart;
        corruptSpans.push(buildCorruptDiagnostic(source, faultStart, source.byteLength, failure.code, failure.message, false, null));
        break;
      }

      const recovered = outcome.recoveredEnvelope;
      corruptSpans.push(buildCorruptDiagnostic(
        source, faultStart, recovered.startOffset, failure.code, failure.message, true, recovered.startOffset,
      ));
      resyncCount += 1;
      frames.push(recovered);
      cursor = recovered.endOffset;
    }
  }

  return {
    archiveSha256,
    totalBytes: source.byteLength,
    containerHeader,
    frames,
    corruptSpans,
    decoyCandidatesRejected,
    resyncCount,
    unrecoveredBytes,
    isClean: containerHeader !== null && corruptSpans.length === 0,
  };
}
