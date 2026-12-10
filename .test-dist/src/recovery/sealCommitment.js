"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.computeSealFrameChain = computeSealFrameChain;
exports.computeSealRangeCommitment = computeSealRangeCommitment;
exports.buildSealCommitmentExtensions = buildSealCommitmentExtensions;
exports.buildCommittedSealRecord = buildCommittedSealRecord;
exports.readSealCommitmentFields = readSealCommitmentFields;
exports.verifySealFrameCommitment = verifySealFrameCommitment;
const node_crypto_1 = require("node:crypto");
const constants_1 = require("../protocol/constants");
const frameCodec_1 = require("../wire/frameCodec");
function writeU32Be(target, value, offset) {
    if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) {
        throw new constants_1.WireCodecError('SEAL_COMMITMENT_RANGE_MISMATCH', `封口承诺偏移/计数越界: ${value}`, offset);
    }
    target.writeUInt32BE(value >>> 0, offset);
}
/** 逐帧累积哈希链：chain_i = sha256(chain_{i-1} || u32(start) || u32(end) || rawSha256(frame))。 */
function computeSealFrameChain(segments) {
    const hasher = (0, node_crypto_1.createHash)('sha256');
    hasher.update(Buffer.from(`${constants_1.SEAL_FRAME_CHAIN_DOMAIN}\n`, 'utf8'));
    for (const segment of segments) {
        const bounds = Buffer.alloc(8);
        writeU32Be(bounds, segment.startOffset, 0);
        writeU32Be(bounds, segment.endOffset, 4);
        hasher.update(bounds);
        hasher.update((0, node_crypto_1.createHash)('sha256').update(segment.rawBytes).digest());
    }
    return hasher.digest();
}
/** 计算绑定 booth / 封口序号 / 范围边界 / 帧数 / 帧链的最终累积封口承诺。 */
function computeSealRangeCommitment(params) {
    const chainDigest = computeSealFrameChain(params.segments);
    const hasher = (0, node_crypto_1.createHash)('sha256');
    hasher.update(Buffer.from(`${constants_1.SEAL_COMMITMENT_DOMAIN}\n`, 'utf8'));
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
function buildSealCommitmentExtensions(params) {
    const digest = computeSealRangeCommitment(params);
    return [
        { tag: constants_1.TLV_TAG_SEAL_RANGE_START, data: { kind: 'uint32', value: params.rangeStartOffset >>> 0 } },
        { tag: constants_1.TLV_TAG_SEAL_RANGE_END, data: { kind: 'uint32', value: params.rangeEndOffset >>> 0 } },
        { tag: constants_1.TLV_TAG_SEAL_COMMITTED_COUNT, data: { kind: 'uint32', value: params.segments.length >>> 0 } },
        { tag: constants_1.TLV_TAG_SEAL_COMMITMENT_DIGEST, data: { kind: 'bytes', value: Uint8Array.from(digest) } },
    ];
}
/**
 * 构造携带强前驱范围承诺的 CHECKPOINT_SEAL 记录。sealedCount 默认取承诺范围内帧数，
 * 与既有“批次已封口计数”语义保持一致。
 */
function buildCommittedSealRecord(params) {
    const commitmentExtensions = buildSealCommitmentExtensions({
        boothId: params.boothId,
        sealRecordSeq: params.recordSeq,
        rangeStartOffset: params.rangeStartOffset,
        rangeEndOffset: params.rangeEndOffset,
        segments: params.segments,
    });
    const extensions = [...(params.extraExtensions ?? []), ...commitmentExtensions];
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
function readSealCommitmentFields(record) {
    const ext = record.extensions ?? [];
    let rangeStart = null;
    let rangeEnd = null;
    let count = null;
    let digest = null;
    for (const item of ext) {
        if (item.tag === constants_1.TLV_TAG_SEAL_RANGE_START && item.data.kind === 'uint32')
            rangeStart = item.data.value;
        else if (item.tag === constants_1.TLV_TAG_SEAL_RANGE_END && item.data.kind === 'uint32')
            rangeEnd = item.data.value;
        else if (item.tag === constants_1.TLV_TAG_SEAL_COMMITTED_COUNT && item.data.kind === 'uint32')
            count = item.data.value;
        else if (item.tag === constants_1.TLV_TAG_SEAL_COMMITMENT_DIGEST && item.data.kind === 'bytes') {
            digest = Buffer.from(item.data.value).toString('hex');
        }
    }
    if (rangeStart === null && rangeEnd === null && count === null && digest === null)
        return null;
    if (rangeStart === null || rangeEnd === null || count === null || digest === null) {
        throw new constants_1.WireCodecError('SEAL_COMMITMENT_MALFORMED', '封口承诺 TLV 字段不完整', 0);
    }
    if (digest.length !== 64) {
        throw new constants_1.WireCodecError('SEAL_COMMITMENT_MALFORMED', `封口承诺摘要长度非法: ${digest.length / 2}B`, 0);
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
function verifySealFrameCommitment(source, envelope, budgetOverrides) {
    const budget = (0, constants_1.resolveDecodeBudget)(budgetOverrides);
    const base = {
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
    let fields;
    try {
        fields = readSealCommitmentFields(envelope.record);
    }
    catch (err) {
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
    const reasons = [];
    if (fields.rangeEndOffset !== envelope.startOffset) {
        reasons.push(`范围结束偏移 ${fields.rangeEndOffset} 不等于封口起点 ${envelope.startOffset}`);
    }
    if (fields.committedCount < 1) {
        reasons.push('承诺帧数必须为正整数');
    }
    if (fields.rangeStartOffset < 16 || fields.rangeStartOffset > fields.rangeEndOffset) {
        reasons.push('承诺范围偏移区间非法');
    }
    const segments = [];
    let cursor = fields.rangeStartOffset;
    let frameIndex = 0;
    let decodeError = null;
    if (reasons.length === 0) {
        try {
            while (cursor < fields.rangeEndOffset) {
                const candidate = (0, frameCodec_1.decodeRecordFrameAt)(source, cursor, frameIndex, budget);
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
        }
        catch (err) {
            decodeError = `承诺范围内前驱帧连续解码失败: ${err instanceof Error ? err.message : String(err)}`;
        }
    }
    if (decodeError)
        reasons.push(decodeError);
    const recomputedCount = segments.length;
    let recomputedDigest = null;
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
