"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.diagnoseCrashTail = diagnoseCrashTail;
const checksum_1 = require("../protocol/checksum");
const constants_1 = require("../protocol/constants");
const frameCodec_1 = require("../wire/frameCodec");
const resyncScanner_1 = require("../wire/resyncScanner");
const sealCommitment_1 = require("./sealCommitment");
function hasStbfMagicAt(source, pos) {
    return pos + 4 <= source.byteLength
        && source[pos] === 0x53 && source[pos + 1] === 0x54
        && source[pos + 2] === 0x42 && source[pos + 3] === 0x46;
}
function failureOf(err, offset) {
    if (err instanceof constants_1.WireCodecError)
        return { code: err.code, message: err.message };
    return { code: 'PAYLOAD_MALFORMED_FIELD', message: `[unexpected@${offset}] ${err instanceof Error ? err.message : String(err)}` };
}
function classifyFragmentError(code) {
    if (code === 'FRAME_TRUNCATED_HEADER')
        return 'PARTIAL_HEADER';
    if (code === 'FRAME_BAD_MAGIC' || code === 'FRAME_HEADER_CRC_MISMATCH' || code === 'FRAME_UNSUPPORTED_VERSION'
        || code === 'FRAME_INVALID_FLAGS' || code === 'BUDGET_COMPRESSED_SIZE_EXCEEDED'
        || code === 'BUDGET_UNCOMPRESSED_SIZE_EXCEEDED' || code === 'BUDGET_EXPANSION_RATIO_EXCEEDED') {
        return 'HEADER_REJECTED';
    }
    if (code === 'FRAME_TRUNCATED_BODY')
        return 'BODY_TRUNCATED';
    if (code === 'FRAME_PAYLOAD_CRC_MISMATCH')
        return 'BODY_CRC_MISMATCH';
    if (code.startsWith('BITSTREAM_'))
        return 'BITSTREAM_INVALID';
    return 'PAYLOAD_INVALID';
}
function scanZeroRuns(source, start, end, minRun = 8) {
    const runs = [];
    let runStart = -1;
    for (let pos = start; pos <= end; pos += 1) {
        const isZero = pos < end && source[pos] === 0x00;
        if (isZero && runStart < 0)
            runStart = pos;
        if (!isZero && runStart >= 0) {
            if (pos - runStart >= minRun)
                runs.push({ startOffset: runStart, endOffset: pos, byteLength: pos - runStart });
            runStart = -1;
        }
    }
    return runs;
}
function inspectStbfFragment(source, pos, budget, scanSealVerdict) {
    const headerAvailable = Math.max(0, Math.min(constants_1.STBF_HEADER_BYTES, source.byteLength - pos));
    let header = null;
    let headerError = null;
    try {
        header = (0, frameCodec_1.decodeFrameHeaderAt)(source, pos, budget);
    }
    catch (err) {
        headerError = failureOf(err, pos);
    }
    if (!header) {
        const fragmentEnd = Math.min(source.byteLength, pos + Math.max(4, headerAvailable));
        const kind = headerError?.code === 'FRAME_TRUNCATED_HEADER'
            ? 'PARTIAL_HEADER'
            : headerError ? classifyFragmentError(headerError.code) : 'STBF_MAGIC_ONLY';
        return {
            offset: pos, kind,
            errorCode: headerError?.code ?? null,
            message: headerError?.message ?? '仅发现 STBF 魔数字节，不足帧头',
            fragmentEndOffset: fragmentEnd,
            rawFragmentSha256: (0, checksum_1.sha256Hex)(source, pos, fragmentEnd),
            sealCommitment: null,
        };
    }
    const declaredEnd = pos + constants_1.STBF_HEADER_BYTES + header.compressedLength;
    const frameSpanEnd = Math.min(source.byteLength, declaredEnd);
    let envelope = null;
    let bodyError = null;
    try {
        envelope = (0, frameCodec_1.decodeRecordFrameAt)(source, pos, 0, budget);
    }
    catch (err) {
        bodyError = failureOf(err, pos);
    }
    if (!envelope) {
        return {
            offset: pos,
            kind: classifyFragmentError(bodyError?.code ?? 'FRAME_TRUNCATED_BODY'),
            errorCode: bodyError?.code ?? null,
            message: bodyError?.message ?? '候选帧解码失败',
            fragmentEndOffset: frameSpanEnd,
            rawFragmentSha256: (0, checksum_1.sha256Hex)(source, pos, frameSpanEnd),
            sealCommitment: null,
        };
    }
    if (envelope.record.operation === 'CHECKPOINT_SEAL') {
        const verdict = scanSealVerdict ?? (0, sealCommitment_1.verifySealFrameCommitment)(source, envelope, budget);
        const kind = verdict.valid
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
function diagnoseCrashTail(source, options) {
    const budget = (0, constants_1.resolveDecodeBudget)(options?.budget);
    const inspectFragments = options?.inspectFragments ?? true;
    const archiveSha256 = (0, checksum_1.sha256Hex)(source);
    let containerHeader = null;
    try {
        containerHeader = (0, frameCodec_1.decodeContainerHeader)(source, 0);
    }
    catch {
        containerHeader = null;
    }
    const scan = (0, resyncScanner_1.scanArchiveStream)(source, { resyncOnCorruption: true, budget });
    // 1) 核验扫描到的全部封口，选取最后一个有效提交点。强承诺封口自证范围，优先于旧式封口；
    //    若整份归档只有旧式合法封口（兼容既有归档），则取顺序上最后一个结构合法封口。
    const sealPoints = [];
    const verdictByOffset = new Map();
    for (const frame of scan.frames) {
        if (frame.record.operation !== 'CHECKPOINT_SEAL')
            continue;
        const verdict = (0, sealCommitment_1.verifySealFrameCommitment)(source, frame, budget);
        verdictByOffset.set(frame.startOffset, verdict);
        if (verdict.valid)
            sealPoints.push({ envelope: frame, commitment: verdict });
    }
    const strongPoints = sealPoints.filter((point) => point.commitment.strength === 'STRONG');
    const selectedPool = strongPoints.length > 0 ? strongPoints : sealPoints;
    const lastCommittedSeal = selectedPool.length > 0
        ? selectedPool.reduce((latest, point) => point.envelope.endOffset > latest.envelope.endOffset ? point : latest)
        : null;
    const lastDecodedFrame = scan.frames.reduce((latest, frame) => (latest === null || frame.endOffset > latest.endOffset ? frame : latest), null);
    const safePrefixEndOffset = lastCommittedSeal?.envelope.endOffset
        ?? lastDecodedFrame?.endOffset
        ?? Math.min(16, source.byteLength);
    const commitEndOffset = lastCommittedSeal?.envelope.endOffset ?? safePrefixEndOffset;
    const commitStartOffset = lastCommittedSeal?.envelope.startOffset ?? safePrefixEndOffset;
    // 2) 从最后提交点末尾执行严格连续行走（不做前瞻跳帧），区分完整未封口尾帧与残尾起点。
    const unsealedTailFrames = [];
    let cursor = commitEndOffset;
    let tailFault = null;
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
            const envelope = (0, frameCodec_1.decodeRecordFrameAt)(source, cursor, tailFrameIndex, budget);
            unsealedTailFrames.push(envelope);
            tailFrameIndex += 1;
            cursor = envelope.endOffset;
        }
        catch (err) {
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
    const stbfFragments = [];
    if (inspectFragments) {
        for (let pos = residualStart; pos + 4 <= residualEnd; pos += 1) {
            if (!hasStbfMagicAt(source, pos))
                continue;
            const verdict = verdictByOffset.get(pos) ?? null;
            stbfFragments.push(inspectStbfFragment(source, pos, budget, verdict));
        }
    }
    let tornTail = null;
    if (tailFault && residualStart < residualEnd) {
        let declaredFrameEnd = null;
        let headerBytesAvailable = Math.max(0, Math.min(constants_1.STBF_HEADER_BYTES, residualEnd - residualStart));
        try {
            const header = (0, frameCodec_1.decodeFrameHeaderAt)(source, residualStart, budget);
            declaredFrameEnd = residualStart + constants_1.STBF_HEADER_BYTES + header.compressedLength;
            headerBytesAvailable = constants_1.STBF_HEADER_BYTES;
        }
        catch {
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
            rawSpanSha256: (0, checksum_1.sha256Hex)(source, residualStart, logicalEnd),
            hexPreview: (0, checksum_1.hexSlicePreview)(source, residualStart, Math.min(residualEnd, residualStart + 64), 24),
        };
    }
    const residual = {
        startOffset: residualStart,
        endOffset: residualEnd,
        byteLength: residualEnd - residualStart,
        sha256: (0, checksum_1.sha256Hex)(source, residualStart, residualEnd),
        zeroFillRuns,
        stbfFragments,
        tornTail,
    };
    // 4) 最后提交点之前的损坏跨度即中段历史坏块；其后的扫描跨度属于残尾/脏区，不计入历史。
    const historicalCorruptSpans = scan.corruptSpans.filter((span) => span.endOffset <= commitEndOffset);
    const sealedHistoryFrames = scan.frames.filter((frame) => frame.endOffset <= commitEndOffset);
    const ghostSealsRejected = stbfFragments.filter((fragment) => fragment.kind === 'GHOST_SEAL_BROKEN_COMMITMENT' || fragment.kind === 'GHOST_SEAL_LEGACY').length;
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
