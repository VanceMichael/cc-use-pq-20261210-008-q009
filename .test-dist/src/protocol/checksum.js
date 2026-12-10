"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.Crc32cAccumulator = exports.Crc16Accumulator = void 0;
exports.normalizeSliceBounds = normalizeSliceBounds;
exports.crc16Ccitt = crc16Ccitt;
exports.crc32c = crc32c;
exports.sha256Hex = sha256Hex;
exports.canonicalLogicalRepresentation = canonicalLogicalRepresentation;
exports.canonicalLogicalDigest = canonicalLogicalDigest;
exports.hexSlicePreview = hexSlicePreview;
const node_crypto_1 = require("node:crypto");
const constants_1 = require("./constants");
const CRC16_TABLE = buildCrc16CcittTable();
const CRC32C_TABLE = buildCrc32cTable();
function buildCrc16CcittTable() {
    const table = new Uint16Array(256);
    for (let i = 0; i < 256; i += 1) {
        let crc = (i << 8) & 0xffff;
        for (let bit = 0; bit < 8; bit += 1) {
            crc = (crc & 0x8000) !== 0 ? (((crc << 1) ^ 0x1021) & 0xffff) : ((crc << 1) & 0xffff);
        }
        table[i] = crc;
    }
    return table;
}
function buildCrc32cTable() {
    const table = new Uint32Array(256);
    for (let i = 0; i < 256; i += 1) {
        let crc = i;
        for (let bit = 0; bit < 8; bit += 1) {
            crc = (crc & 1) !== 0 ? ((crc >>> 1) ^ 0x82f63b78) : (crc >>> 1);
        }
        table[i] = crc >>> 0;
    }
    return table;
}
function normalizeSliceBounds(length, start = 0, end = length) {
    const clampedStart = Math.max(0, Math.min(length, Math.trunc(start)));
    const clampedEnd = Math.max(clampedStart, Math.min(length, Math.trunc(end)));
    return { start: clampedStart, end: clampedEnd };
}
class Crc16Accumulator {
    state = 0xffff;
    update(source, start = 0, end = source.byteLength) {
        const bounds = normalizeSliceBounds(source.byteLength, start, end);
        let crc = this.state;
        for (let idx = bounds.start; idx < bounds.end; idx += 1) {
            crc = (((crc << 8) & 0xffff) ^ CRC16_TABLE[((crc >>> 8) ^ source[idx]) & 0xff]) & 0xffff;
        }
        this.state = crc;
        return this;
    }
    digest() {
        return this.state & 0xffff;
    }
    reset() {
        this.state = 0xffff;
    }
}
exports.Crc16Accumulator = Crc16Accumulator;
class Crc32cAccumulator {
    state = 0xffffffff;
    update(source, start = 0, end = source.byteLength) {
        const bounds = normalizeSliceBounds(source.byteLength, start, end);
        let crc = this.state >>> 0;
        for (let idx = bounds.start; idx < bounds.end; idx += 1) {
            crc = (crc >>> 8) ^ CRC32C_TABLE[(crc ^ source[idx]) & 0xff];
        }
        this.state = crc >>> 0;
        return this;
    }
    digest() {
        return (this.state ^ 0xffffffff) >>> 0;
    }
    reset() {
        this.state = 0xffffffff;
    }
}
exports.Crc32cAccumulator = Crc32cAccumulator;
function crc16Ccitt(source, start = 0, end = source.byteLength) {
    return new Crc16Accumulator().update(source, start, end).digest();
}
function crc32c(source, start = 0, end = source.byteLength) {
    return new Crc32cAccumulator().update(source, start, end).digest();
}
function sha256Hex(source, start = 0, end = source.byteLength) {
    const bounds = normalizeSliceBounds(source.byteLength, start, end);
    return (0, node_crypto_1.createHash)('sha256').update(source.subarray(bounds.start, bounds.end)).digest('hex');
}
function serializeSemanticExtensions(extensions) {
    if (!extensions || extensions.length === 0)
        return '';
    const semantic = extensions
        .filter((entry) => !(0, constants_1.isTransportProvenanceTag)(entry.tag))
        .slice()
        .sort((left, right) => left.tag - right.tag);
    return semantic
        .map((item) => {
        if (item.data.kind === 'utf8')
            return `${item.tag}:u:${Buffer.from(item.data.value, 'utf8').toString('hex')}`;
        if (item.data.kind === 'uint32')
            return `${item.tag}:n:${item.data.value >>> 0}`;
        return `${item.tag}:b:${Buffer.from(item.data.value).toString('hex')}`;
    })
        .join('|');
}
function canonicalLogicalRepresentation(record) {
    const fields = [
        ['boothId', record.boothId],
        ['recordSeq', String(record.recordSeq >>> 0)],
        ['operation', record.operation],
        ['stubSerial', record.stubSerial],
        ['eventTimestampSec', String(record.eventTimestampSec >>> 0)],
        ['seatZone', record.seatZone ?? ''],
        ['perkCode', record.perkCode ?? ''],
        ['discountCents', record.discountCents !== undefined ? String(record.discountCents) : ''],
        ['noteText', record.noteText ?? ''],
        ['sealedCount', record.sealedCount !== undefined ? String(record.sealedCount) : ''],
        ['semanticExt', serializeSemanticExtensions(record.extensions)],
    ];
    return fields.map(([key, val]) => `${key}=${Buffer.from(val, 'utf8').toString('hex')}`).join('&');
}
function canonicalLogicalDigest(record) {
    return (0, node_crypto_1.createHash)('sha256').update(canonicalLogicalRepresentation(record), 'utf8').digest('hex');
}
function hexSlicePreview(source, start = 0, end = source.byteLength, maxPreviewBytes = 24) {
    const bounds = normalizeSliceBounds(source.byteLength, start, end);
    if (bounds.end === bounds.start)
        return '';
    const previewEnd = Math.min(bounds.end, bounds.start + Math.max(1, maxPreviewBytes));
    const hex = Buffer.from(source.subarray(bounds.start, previewEnd)).toString('hex');
    return previewEnd < bounds.end ? `${hex}...(+${bounds.end - previewEnd}B)` : hex;
}
