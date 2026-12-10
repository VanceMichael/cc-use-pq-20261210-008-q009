"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.DEFAULT_DECODE_BUDGET = exports.WireCodecError = exports.CODE_TO_OPERATION = exports.OPERATION_TO_CODE = exports.RECOVERY_WITNESS_DOMAIN = exports.SEAL_FRAME_CHAIN_DOMAIN = exports.SEAL_COMMITMENT_DOMAIN = exports.RECOVERY_WITNESS_SCHEMA_V1 = exports.TLV_TAG_WITNESS_PLAN_DIGEST = exports.TLV_TAG_WITNESS_DISPOSED_SHA256 = exports.TLV_TAG_WITNESS_DISPOSED_END = exports.TLV_TAG_WITNESS_DISPOSED_START = exports.TLV_TAG_WITNESS_SCHEMA = exports.TLV_TAG_SEAL_COMMITMENT_DIGEST = exports.TLV_TAG_SEAL_COMMITTED_COUNT = exports.TLV_TAG_SEAL_RANGE_END = exports.TLV_TAG_SEAL_RANGE_START = exports.TLV_TAG_SOURCE_OFFSET = exports.TLV_TAG_UPGRADED_FROM_V1 = exports.TLV_TAG_TERMINAL_REV = exports.TLV_TAG_MERCHANT_CODE = exports.TLV_TAG_OPERATOR_BADGE = exports.TLV_WIRE_BYTES = exports.TLV_WIRE_UINT32 = exports.TLV_WIRE_UTF8 = exports.V1_BITMAP_KNOWN_MASK = exports.V1_BITMAP_SEALED_COUNT = exports.V1_BITMAP_NOTE_TEXT = exports.V1_BITMAP_DISCOUNT_CENTS = exports.V1_BITMAP_PERK_CODE = exports.V1_BITMAP_SEAT_ZONE = exports.FRAME_KNOWN_BITS_MASK = exports.FRAME_FLAG_HAS_EXT = exports.FRAME_FLAG_COMPRESSED = exports.FRAME_OP_MASK = exports.LZ_STREAM_MAGIC_BYTE = exports.STBF_HEADER_BYTES = exports.STBF_MAGIC_U32 = exports.STBF_MAGIC_BYTES = exports.SVAR_HEADER_BYTES = exports.SVAR_MAGIC_U32 = exports.SVAR_MAGIC_BYTES = void 0;
exports.resolveDecodeBudget = resolveDecodeBudget;
exports.decodeStrictUtf8 = decodeStrictUtf8;
exports.isTransportProvenanceTag = isTransportProvenanceTag;
exports.validateStubRecordDomain = validateStubRecordDomain;
const node_util_1 = require("node:util");
exports.SVAR_MAGIC_BYTES = Buffer.from([0x53, 0x56, 0x41, 0x52]);
exports.SVAR_MAGIC_U32 = 0x53564152;
exports.SVAR_HEADER_BYTES = 16;
exports.STBF_MAGIC_BYTES = Buffer.from([0x53, 0x54, 0x42, 0x46]);
exports.STBF_MAGIC_U32 = 0x53544246;
exports.STBF_HEADER_BYTES = 24;
exports.LZ_STREAM_MAGIC_BYTE = 0xa5;
exports.FRAME_OP_MASK = 0x0f;
exports.FRAME_FLAG_COMPRESSED = 0x10;
exports.FRAME_FLAG_HAS_EXT = 0x20;
exports.FRAME_KNOWN_BITS_MASK = 0x3f;
exports.V1_BITMAP_SEAT_ZONE = 0x01;
exports.V1_BITMAP_PERK_CODE = 0x02;
exports.V1_BITMAP_DISCOUNT_CENTS = 0x04;
exports.V1_BITMAP_NOTE_TEXT = 0x08;
exports.V1_BITMAP_SEALED_COUNT = 0x10;
exports.V1_BITMAP_KNOWN_MASK = 0x1f;
exports.TLV_WIRE_UTF8 = 1;
exports.TLV_WIRE_UINT32 = 2;
exports.TLV_WIRE_BYTES = 3;
exports.TLV_TAG_OPERATOR_BADGE = 0x01;
exports.TLV_TAG_MERCHANT_CODE = 0x02;
exports.TLV_TAG_TERMINAL_REV = 0x03;
exports.TLV_TAG_UPGRADED_FROM_V1 = 0x10;
exports.TLV_TAG_SOURCE_OFFSET = 0x11;
// 带前驱范围承诺的 CHECKPOINT_SEAL 扩展段（语义 TLV，参与规范逻辑摘要）。
exports.TLV_TAG_SEAL_RANGE_START = 0x20; // uint32 BE：承诺前驱范围在归档中的起始绝对偏移
exports.TLV_TAG_SEAL_RANGE_END = 0x21; // uint32 BE：承诺前驱范围结束绝对偏移（必须等于封口帧自身起点）
exports.TLV_TAG_SEAL_COMMITTED_COUNT = 0x22; // uint32：范围内按序完整落盘的前驱帧数量
exports.TLV_TAG_SEAL_COMMITMENT_DIGEST = 0x23; // bytes(32)：累积帧链 + 范围字段的 SHA-256 承诺
// 恢复衔接见证 RECOVERY_WITNESS 扩展段。
exports.TLV_TAG_WITNESS_SCHEMA = 0x24; // uint32：见证模式版本（当前为 1）
exports.TLV_TAG_WITNESS_DISPOSED_START = 0x25; // uint32：被处置残尾区间起始偏移
exports.TLV_TAG_WITNESS_DISPOSED_END = 0x26; // uint32：被处置残尾区间结束偏移
exports.TLV_TAG_WITNESS_DISPOSED_SHA256 = 0x27; // bytes(32)：被处置残尾区间原始字节摘要
exports.TLV_TAG_WITNESS_PLAN_DIGEST = 0x28; // bytes(32)：恢复计划（保留尾帧 + 重发裁决 + 续写帧）摘要
exports.RECOVERY_WITNESS_SCHEMA_V1 = 1;
exports.SEAL_COMMITMENT_DOMAIN = 'SVAR-SEAL-RANGE-COMMITMENT-V1';
exports.SEAL_FRAME_CHAIN_DOMAIN = 'SVAR-SEAL-FRAME-CHAIN-V1';
exports.RECOVERY_WITNESS_DOMAIN = 'SVAR-RECOVERY-WITNESS-V1';
exports.OPERATION_TO_CODE = {
    ISSUE_STUB: 1,
    REDEEM_PERK: 2,
    AMEND_NOTE: 3,
    CHECKPOINT_SEAL: 4,
    RECOVERY_WITNESS: 5,
};
exports.CODE_TO_OPERATION = {
    1: 'ISSUE_STUB',
    2: 'REDEEM_PERK',
    3: 'AMEND_NOTE',
    4: 'CHECKPOINT_SEAL',
    5: 'RECOVERY_WITNESS',
};
class WireCodecError extends Error {
    code;
    byteOffset;
    constructor(code, message, byteOffset = 0) {
        super(`[${code}@${byteOffset}] ${message}`);
        this.name = 'WireCodecError';
        this.code = code;
        this.byteOffset = byteOffset;
    }
}
exports.WireCodecError = WireCodecError;
exports.DEFAULT_DECODE_BUDGET = {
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
function resolveDecodeBudget(overrides) {
    return overrides ? { ...exports.DEFAULT_DECODE_BUDGET, ...overrides } : exports.DEFAULT_DECODE_BUDGET;
}
const STRICT_UTF8_DECODER = new node_util_1.TextDecoder('utf-8', { fatal: true });
const ASCII_IDENT_PATTERN = /^[A-Za-z0-9][A-Za-z0-9_.:/-]{1,63}$/;
const MAX_DISCOUNT_CENTS = 5_000_000;
function decodeStrictUtf8(source, byteOffset, maxBytes) {
    if (source.byteLength > maxBytes) {
        throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', `文本长度 ${source.byteLength} 超出上限 ${maxBytes}`, byteOffset);
    }
    try {
        const decoded = STRICT_UTF8_DECODER.decode(source);
        if (decoded.includes('\u0000')) {
            throw new WireCodecError('PAYLOAD_MALFORMED_FIELD', '文本字段禁止包含空字符 NUL', byteOffset);
        }
        return decoded;
    }
    catch (err) {
        if (err instanceof WireCodecError)
            throw err;
        throw new WireCodecError('PAYLOAD_INVALID_UTF8', '检测到非法 UTF-8 字节序列', byteOffset);
    }
}
function isTransportProvenanceTag(tag) {
    return tag >= 0x10 && tag <= 0x1f;
}
function validateStubRecordDomain(record, budget, byteOffset = 0) {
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
