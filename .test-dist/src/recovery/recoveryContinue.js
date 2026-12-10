"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.reconcileCrashRecovery = reconcileCrashRecovery;
exports.recoverCrashArchive = recoverCrashArchive;
exports.recoverAndReconcileCrashArchive = recoverAndReconcileCrashArchive;
const node_crypto_1 = require("node:crypto");
const constants_1 = require("../protocol/constants");
const checksum_1 = require("../protocol/checksum");
const frameCodec_1 = require("../wire/frameCodec");
const resyncScanner_1 = require("../wire/resyncScanner");
const evidenceLedger_1 = require("../reconcile/evidenceLedger");
const crashDiagnosis_1 = require("./crashDiagnosis");
const sealCommitment_1 = require("./sealCommitment");
function u32Bytes(value) {
    const buf = Buffer.alloc(4);
    buf.writeUInt32BE(value >>> 0, 0);
    return buf;
}
function buildRecoveryPlanDigest(params) {
    const hasher = (0, node_crypto_1.createHash)('sha256');
    hasher.update(Buffer.from(`${constants_1.RECOVERY_WITNESS_DOMAIN}\n`, 'utf8'));
    hasher.update(`disposed=${params.diagnosis.disposedSpan.startOffset}:${params.diagnosis.disposedSpan.endOffset}:${params.diagnosis.disposedSpan.sha256}\n`);
    const seal = params.diagnosis.lastCommittedSeal;
    if (seal) {
        hasher.update(`commit=${seal.envelope.record.boothId}#${seal.envelope.record.recordSeq}@${seal.envelope.startOffset}-${seal.envelope.endOffset}:${seal.commitment.strength}:${seal.commitment.valid}\n`);
    }
    else {
        hasher.update('commit=NONE\n');
    }
    for (const tail of params.diagnosis.unsealedTailFrames) {
        hasher.update(`tail=${tail.record.boothId}#${tail.record.recordSeq}:${tail.rawSha256}:${tail.logicalDigest}\n`);
    }
    for (const decision of params.decisions) {
        hasher.update(`queue=${decision.queueIndex}:${decision.match}:${decision.boothId ?? ''}#${decision.recordSeq ?? ''}`
            + `:${decision.logicalDigest ?? ''}:${decision.rawSha256 ?? ''}:${decision.action}\n`);
    }
    for (const digest of params.newRecordDigests)
        hasher.update(`newrec=${digest}\n`);
    hasher.update(`newseal=${params.newSealSeq >>> 0}\n`);
    return hasher.digest('hex');
}
function resolveQueueItem(item, index, budget) {
    const sourceLabel = item.sourceLabel ?? `restart-queue-${index}`;
    let rawFrame;
    if (item.rawFrame !== undefined) {
        rawFrame = Buffer.isBuffer(item.rawFrame) ? item.rawFrame : Buffer.from(item.rawFrame);
    }
    else if (item.record) {
        rawFrame = (0, frameCodec_1.encodeRecordFrame)(item.record, { ...(item.encodeOptions ?? {}), budget });
    }
    else {
        return { index, rawFrame: Buffer.alloc(0), envelope: null, error: '队列项既无 rawFrame 也无 record', sourceLabel };
    }
    try {
        const envelope = (0, frameCodec_1.decodeRecordFrameAt)(rawFrame, 0, index, budget);
        return { index, rawFrame, envelope, error: null, sourceLabel };
    }
    catch (err) {
        return {
            index, rawFrame, envelope: null,
            error: err instanceof Error ? err.message : String(err),
            sourceLabel,
        };
    }
}
function reconcileCrashRecovery(result, options) {
    const ledger = new evidenceLedger_1.EvidenceLedger();
    ledger.ingestScanResult(result.outputScan, options?.continuedSourceLabel ?? 'recovered-continued-archive');
    const queueLabel = options?.queueSourceLabel ?? 'restart-pending-queue';
    const queueClassifications = result.queueEnvelopes.map((envelope) => {
        const classification = ledger.ingestEnvelope(envelope, queueLabel);
        return {
            queueIndex: envelope.frameIndex,
            classification,
            ledgerSeqKey: `${envelope.record.boothId}#${envelope.record.recordSeq}`,
        };
    });
    return { snapshot: ledger.snapshot(), queueClassifications };
}
function recoverCrashArchive(source, options) {
    const budget = (0, constants_1.resolveDecodeBudget)(options.budget);
    const diagnosis = (0, crashDiagnosis_1.diagnoseCrashTail)(source, { budget });
    const queueItems = options.resendQueue ?? [];
    // 1) 解析重启待发队列。
    const resolvedQueue = queueItems.map((item, index) => resolveQueueItem(item, index, budget));
    // 2) 队列与盘上帧裁决（先于组装，决定哪些缺失帧需要补写）。
    const decisions = [];
    const conflictSeqKeys = [];
    const appendQueueFrames = [];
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
        const tailMatch = diagnosis.unsealedTailFrames.find((frame) => `${frame.record.boothId}#${frame.record.recordSeq}` === seqKey);
        const historyMatch = tailMatch ?? diagnosis.sealedHistoryFrames.find((frame) => `${frame.record.boothId}#${frame.record.recordSeq}` === seqKey);
        const matchedRegion = tailMatch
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
        if (isExactRaw)
            exactCount += 1;
        else
            equivCount += 1;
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
    const chunks = [prefix];
    let outCursor = diagnosis.intactTailEndOffset;
    const trackSegment = (frame) => {
        const startOffset = outCursor;
        outCursor += frame.byteLength;
        chunks.push(frame);
        return { startOffset, endOffset: outCursor, rawBytes: frame };
    };
    // 新封口承诺范围起点 = 最后有效封口点结束处（其后所有在档帧都属于新批次）。
    const rangeStartOffset = diagnosis.commitEndOffset;
    const rangeSegments = diagnosis.unsealedTailFrames.map((frame) => ({
        startOffset: frame.startOffset,
        endOffset: frame.endOffset,
        rawBytes: source.subarray(frame.startOffset, frame.endOffset),
    }));
    // 3a) 恢复见证帧（标准 RECOVERY_WITNESS 帧，携带可核查结构化 TLV）。
    const planDigestBeforeWitness = buildRecoveryPlanDigest({
        diagnosis, decisions,
        newRecordDigests: (options.newRecords ?? []).map((record) => (0, checksum_1.canonicalLogicalDigest)(record)),
        newSealSeq: options.newSeal.recordSeq,
    });
    const witnessExtensions = [
        { tag: constants_1.TLV_TAG_WITNESS_SCHEMA, data: { kind: 'uint32', value: constants_1.RECOVERY_WITNESS_SCHEMA_V1 } },
        { tag: constants_1.TLV_TAG_WITNESS_DISPOSED_START, data: { kind: 'uint32', value: diagnosis.disposedSpan.startOffset >>> 0 } },
        { tag: constants_1.TLV_TAG_WITNESS_DISPOSED_END, data: { kind: 'uint32', value: diagnosis.disposedSpan.endOffset >>> 0 } },
        { tag: constants_1.TLV_TAG_WITNESS_DISPOSED_SHA256, data: { kind: 'bytes', value: Buffer.from(diagnosis.disposedSpan.sha256, 'hex') } },
        { tag: constants_1.TLV_TAG_WITNESS_PLAN_DIGEST, data: { kind: 'bytes', value: Buffer.from(planDigestBeforeWitness, 'hex') } },
    ];
    const witnessNote = options.witness.noteText
        ?? `SVAR-RECOVERY-WITNESS V1 disposed=[${diagnosis.disposedSpan.startOffset},${diagnosis.disposedSpan.endOffset})`
            + ` sha256=${diagnosis.disposedSpan.sha256.slice(0, 24)} preservedTail=${diagnosis.unsealedTailFrames.length}`
            + ` queueExact=${exactCount} queueEquiv=${equivCount} appended=${appendQueueFrames.length} conflict=${conflictCount}`;
    const witnessRecord = {
        boothId: options.witness.boothId,
        recordSeq: options.witness.witnessSeq,
        operation: 'RECOVERY_WITNESS',
        stubSerial: options.witness.witnessSerial,
        eventTimestampSec: options.witness.eventTimestampSec,
        noteText: witnessNote,
        extensions: witnessExtensions,
    };
    const witnessFrame = (0, frameCodec_1.encodeRecordFrame)(witnessRecord, { frameVersion: 2, compress: true, budget });
    const witnessSegment = trackSegment(witnessFrame);
    rangeSegments.push(witnessSegment);
    const witnessFrameOffset = witnessSegment.startOffset;
    const witnessFrameEnd = witnessSegment.endOffset;
    const witnessFrameSha = (0, checksum_1.sha256Hex)(witnessFrame);
    // 3b) 盘上缺失的重发尾帧以队列原字节补写（保持其 rawSha256 证据）。
    for (const frame of appendQueueFrames) {
        rangeSegments.push(trackSegment(frame));
    }
    // 3c) 重启后新产生的业务记录。
    const newRecordDigests = [];
    for (const record of options.newRecords ?? []) {
        newRecordDigests.push((0, checksum_1.canonicalLogicalDigest)(record));
        const frame = (0, frameCodec_1.encodeRecordFrame)(record, { frameVersion: 2, compress: true, budget });
        rangeSegments.push(trackSegment(frame));
    }
    // 3d) 新强承诺封口：覆盖 [commitEndOffset, sealStart) 内全部在档帧。
    const newSealStart = outCursor;
    const sealRecord = (0, sealCommitment_1.buildCommittedSealRecord)({
        boothId: options.newSeal.boothId,
        recordSeq: options.newSeal.recordSeq,
        sealSerial: options.newSeal.sealSerial,
        eventTimestampSec: options.newSeal.eventTimestampSec,
        rangeStartOffset,
        rangeEndOffset: newSealStart,
        segments: rangeSegments,
        sealedCount: options.newSeal.sealedCount ?? rangeSegments.length,
    });
    const newSealFrame = (0, frameCodec_1.encodeRecordFrame)(sealRecord, {
        frameVersion: options.newSeal.frameVersion ?? 2,
        compress: options.newSeal.compress ?? true,
        budget,
    });
    const sealSegment = trackSegment(newSealFrame);
    const continuedBuffer = Buffer.concat(chunks);
    // 4) 产物标准扫描自检（前缀中的中段坏块仍保留，故允许重同步跨过去）。
    const outputScan = (0, resyncScanner_1.scanArchiveStream)(continuedBuffer, { resyncOnCorruption: true, budget });
    const newSealEnvelope = outputScan.frames.find((frame) => frame.record.operation === 'CHECKPOINT_SEAL' && frame.record.recordSeq === options.newSeal.recordSeq
        && frame.startOffset === newSealStart) ?? null;
    const newSealVerification = newSealEnvelope
        ? (0, sealCommitment_1.verifySealFrameCommitment)(continuedBuffer, newSealEnvelope, budget)
        : null;
    const witnessEnvelope = outputScan.frames.find((frame) => frame.record.operation === 'RECOVERY_WITNESS' && frame.record.recordSeq === options.witness.witnessSeq) ?? null;
    const planDigest = buildRecoveryPlanDigest({
        diagnosis, decisions, newRecordDigests, newSealSeq: options.newSeal.recordSeq,
    });
    const witness = {
        schema: constants_1.RECOVERY_WITNESS_SCHEMA_V1,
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
    const result = {
        diagnosis,
        continuedBuffer,
        outputScan,
        witness,
        resendDecisions: decisions,
        queueEnvelopes: resolvedQueue.map((item) => item.envelope).filter((env) => env !== null),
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
function recoverAndReconcileCrashArchive(source, options) {
    return recoverCrashArchive(source, { ...options, reconcileWithLedger: true });
}
