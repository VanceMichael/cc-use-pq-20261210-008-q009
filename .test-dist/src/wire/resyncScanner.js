"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.scanArchiveStream = scanArchiveStream;
const checksum_1 = require("../protocol/checksum");
const constants_1 = require("../protocol/constants");
const frameCodec_1 = require("./frameCodec");
function buildCorruptDiagnostic(source, startOffset, endOffset, code, message, resynced, recoveredAtOffset) {
    const safeEnd = Math.max(startOffset, Math.min(source.byteLength, endOffset));
    return {
        startOffset,
        endOffset: safeEnd,
        skippedBytes: safeEnd - startOffset,
        primaryErrorCode: code,
        message,
        resynced,
        recoveredAtOffset,
        rawSpanSha256: (0, checksum_1.sha256Hex)(source, startOffset, safeEnd),
        hexPreview: (0, checksum_1.hexSlicePreview)(source, startOffset, safeEnd, 24),
    };
}
function hasStbfMagicAt(source, pos) {
    return (pos + 4 <= source.byteLength &&
        source[pos] === 0x53 &&
        source[pos + 1] === 0x54 &&
        source[pos + 2] === 0x42 &&
        source[pos + 3] === 0x46);
}
function isNextBoundaryAligned(source, afterOffset, budget) {
    if (afterOffset === source.byteLength)
        return true;
    if (source.byteLength - afterOffset < constants_1.STBF_HEADER_BYTES || !hasStbfMagicAt(source, afterOffset)) {
        return false;
    }
    try {
        const nextHeader = (0, frameCodec_1.decodeFrameHeaderAt)(source, afterOffset, budget);
        return afterOffset + constants_1.STBF_HEADER_BYTES + nextHeader.compressedLength <= source.byteLength;
    }
    catch {
        return false;
    }
}
function searchForwardResync(source, searchStart, nextFrameIndex, budget, strictDualFrameLookahead) {
    const maxCandidateStart = Math.min(source.byteLength - constants_1.STBF_HEADER_BYTES, searchStart + budget.maxRecoveryScanBytes);
    let decoysRejected = 0;
    let fallbackIsolatedCandidate = null;
    for (let pos = searchStart; pos <= maxCandidateStart; pos += 1) {
        if (!hasStbfMagicAt(source, pos))
            continue;
        try {
            (0, frameCodec_1.decodeFrameHeaderAt)(source, pos, budget);
        }
        catch {
            decoysRejected += 1;
            continue;
        }
        let candidateEnvelope;
        try {
            candidateEnvelope = (0, frameCodec_1.decodeRecordFrameAt)(source, pos, nextFrameIndex, budget);
        }
        catch {
            decoysRejected += 1;
            continue;
        }
        if (isNextBoundaryAligned(source, candidateEnvelope.endOffset, budget)) {
            return { recoveredEnvelope: candidateEnvelope, decoysRejected };
        }
        if (!strictDualFrameLookahead && fallbackIsolatedCandidate === null) {
            fallbackIsolatedCandidate = candidateEnvelope;
        }
        else {
            decoysRejected += 1;
        }
    }
    return { recoveredEnvelope: fallbackIsolatedCandidate, decoysRejected };
}
function toCodecFailure(err, fallbackOffset) {
    if (err instanceof constants_1.WireCodecError) {
        return { code: err.code, message: err.message };
    }
    return { code: 'PAYLOAD_MALFORMED_FIELD', message: `[unexpected@${fallbackOffset}] ${err instanceof Error ? err.message : String(err)}` };
}
function scanArchiveStream(source, options) {
    const budget = (0, constants_1.resolveDecodeBudget)(options?.budget);
    const resyncOnCorruption = options?.resyncOnCorruption ?? true;
    const strictDualFrameLookahead = options?.strictDualFrameLookahead ?? false;
    const archiveSha256 = (0, checksum_1.sha256Hex)(source);
    if (source.byteLength > budget.maxArchiveBytes) {
        const span = buildCorruptDiagnostic(source, 0, source.byteLength, 'ARCHIVE_SIZE_EXCEEDED', `输入字节流长度 ${source.byteLength} 超出归档预算上限 ${budget.maxArchiveBytes}`, false, null);
        return {
            archiveSha256, totalBytes: source.byteLength, containerHeader: null, frames: [],
            corruptSpans: [span], decoyCandidatesRejected: 0, resyncCount: 0,
            unrecoveredBytes: source.byteLength, isClean: false,
        };
    }
    const frames = [];
    const corruptSpans = [];
    let decoyCandidatesRejected = 0;
    let resyncCount = 0;
    let unrecoveredBytes = 0;
    let containerHeader = null;
    let cursor = 0;
    try {
        containerHeader = (0, frameCodec_1.decodeContainerHeader)(source, 0);
        cursor = constants_1.SVAR_HEADER_BYTES;
    }
    catch (err) {
        const failure = toCodecFailure(err, 0);
        if (!resyncOnCorruption || source.byteLength < constants_1.STBF_HEADER_BYTES) {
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
            corruptSpans.push(buildCorruptDiagnostic(source, cursor, source.byteLength, 'FRAME_COUNT_EXCEEDED', `已解码帧数达到上限 ${budget.maxFramesPerArchive}`, false, null));
            break;
        }
        try {
            const envelope = (0, frameCodec_1.decodeRecordFrameAt)(source, cursor, frames.length, budget);
            frames.push(envelope);
            cursor = envelope.endOffset;
        }
        catch (err) {
            const faultStart = cursor;
            const failure = toCodecFailure(err, faultStart);
            if (!resyncOnCorruption || source.byteLength - (faultStart + 1) < constants_1.STBF_HEADER_BYTES) {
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
            corruptSpans.push(buildCorruptDiagnostic(source, faultStart, recovered.startOffset, failure.code, failure.message, true, recovered.startOffset));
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
