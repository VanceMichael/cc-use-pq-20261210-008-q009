"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const strict_1 = __importDefault(require("node:assert/strict"));
const node_test_1 = require("node:test");
const index_1 = require("../src/index");
function assertWireError(fn, expectedCode) {
    strict_1.default.throws(fn, (err) => {
        strict_1.default.ok(err instanceof index_1.WireCodecError, `期望抛出 WireCodecError，实际为 ${String(err)}`);
        strict_1.default.equal(err.code, expectedCode);
        return true;
    });
}
(0, node_test_1.describe)('BitWriter / BitReader 位游标与受限变长整数', () => {
    (0, node_test_1.it)('精确往返读写非字节对齐比特块与最小变长整数序列', () => {
        const writer = new index_1.BitWriter();
        writer.writeBits(0b101, 3);
        writer.writeBits(0b11001, 5);
        writer.writeBits(0x7a5f, 15);
        writer.writeBoundedVarint(0);
        writer.writeBoundedVarint(127);
        writer.writeBoundedVarint(128);
        writer.writeBoundedVarint(16_384);
        writer.writeBoundedVarint(2_097_151);
        writer.writeAlignedBytes(Buffer.from('PLAZA-STUB', 'utf8'));
        const encoded = writer.finish();
        const reader = new index_1.BitReader(encoded);
        strict_1.default.equal(reader.readBits(3), 0b101);
        strict_1.default.equal(reader.readBits(5), 0b11001);
        strict_1.default.equal(reader.readBits(15), 0x7a5f);
        strict_1.default.equal(reader.readBoundedVarint(), 0);
        strict_1.default.equal(reader.readBoundedVarint(), 127);
        strict_1.default.equal(reader.readBoundedVarint(), 128);
        strict_1.default.equal(reader.readBoundedVarint(), 16_384);
        strict_1.default.equal(reader.readBoundedVarint(), 2_097_151);
        const alignedSlice = reader.readAlignedBytes(10);
        strict_1.default.equal(Buffer.from(alignedSlice).toString('utf8'), 'PLAZA-STUB');
        reader.verifyAllRemainingZeroPadding();
    });
    (0, node_test_1.it)('拒绝非最小冗余前导零编码与超位宽移位溢出的变长整数', () => {
        const overlongBuf = Buffer.from([0x80, 0x00]);
        assertWireError(() => new index_1.BitReader(overlongBuf).readBoundedVarint(28), 'BITSTREAM_VARINT_OVERLONG');
        const overflowChain = Buffer.from([0xff, 0xff, 0xff, 0xff, 0x7f]);
        assertWireError(() => new index_1.BitReader(overflowChain).readBoundedVarint(28), 'BITSTREAM_VARINT_OVERFLOW');
        const narrowBudgetErr = Buffer.from([0x81, 0x20]);
        assertWireError(() => new index_1.BitReader(narrowBudgetErr).readBoundedVarint(10), 'BITSTREAM_VARINT_OVERFLOW');
    });
    (0, node_test_1.it)('拦截非零对齐脏比特填充与越界截断读取', () => {
        const dirtyPad = Buffer.from([0b1010_0111]);
        const reader = new index_1.BitReader(dirtyPad);
        strict_1.default.equal(reader.readBits(3), 0b101);
        assertWireError(() => reader.verifyAndConsumeByteAlignment(), 'BITSTREAM_PADDING_NONZERO');
        const shortBuf = Buffer.from([0xaa]);
        const truncReader = new index_1.BitReader(shortBuf);
        strict_1.default.equal(truncReader.readBits(6), 0b101010);
        assertWireError(() => truncReader.readBits(4), 'BITSTREAM_TRUNCATED');
    });
});
(0, node_test_1.describe)('滑动窗口 LZ-RLE 压缩往返与对抗比特流防护', () => {
    (0, node_test_1.it)('对包含重复游程、周期性窗口回引与混合中文备注的载荷无损压缩还原', () => {
        const repeatedBanner = 'BOOTH-PLAZA-N1|PERK-TEA-1500|社区第二观赛现场票根|'.repeat(18);
        const rleTail = 'Z'.repeat(260);
        const mixedPlain = Buffer.from(`${repeatedBanner}${rleTail}END-MARKER`, 'utf8');
        const compressed = (0, index_1.compressLzRle)(mixedPlain);
        strict_1.default.ok(compressed.byteLength < mixedPlain.byteLength / 2, `期望显著压缩率，实际 ${compressed.byteLength} vs ${mixedPlain.byteLength}`);
        const restored = (0, index_1.decompressLzRle)(compressed);
        strict_1.default.deepEqual(restored, mixedPlain);
        strict_1.default.equal((0, index_1.crc32c)(restored), (0, index_1.crc32c)(mixedPlain));
        strict_1.default.equal((0, index_1.crc16Ccitt)(restored), (0, index_1.crc16Ccitt)(mixedPlain));
        strict_1.default.equal((0, index_1.sha256Hex)(restored), (0, index_1.sha256Hex)(mixedPlain));
    });
    (0, node_test_1.it)('正常还原空载荷与微小短字节载荷', () => {
        const emptyCompressed = (0, index_1.compressLzRle)(Buffer.alloc(0));
        strict_1.default.equal((0, index_1.decompressLzRle)(emptyCompressed).byteLength, 0);
        const tiny = Buffer.from([0x53, 0x56, 0x41]);
        const restoredTiny = (0, index_1.decompressLzRle)((0, index_1.compressLzRle)(tiny));
        strict_1.default.deepEqual(restoredTiny, tiny);
    });
    (0, node_test_1.it)('拦截滑动窗口零偏移死循环回引与窗口起点前越界回引', () => {
        const zeroOffsetWriter = new index_1.BitWriter();
        zeroOffsetWriter.writeBits(index_1.LZ_STREAM_MAGIC_BYTE, 8);
        zeroOffsetWriter.writeBoundedVarint(12);
        zeroOffsetWriter.writeBits(0, 2);
        zeroOffsetWriter.writeBoundedVarint(3);
        zeroOffsetWriter.writeBits(0x41, 8);
        zeroOffsetWriter.writeBits(0x42, 8);
        zeroOffsetWriter.writeBits(0x43, 8);
        zeroOffsetWriter.writeBits(2, 2);
        zeroOffsetWriter.writeBoundedVarint(0);
        zeroOffsetWriter.writeBoundedVarint(9);
        zeroOffsetWriter.writeBits(3, 2);
        const zeroOffsetStream = zeroOffsetWriter.finish();
        assertWireError(() => (0, index_1.decompressLzRle)(zeroOffsetStream), 'BITSTREAM_ZERO_OFFSET');
        const oobWriter = new index_1.BitWriter();
        oobWriter.writeBits(index_1.LZ_STREAM_MAGIC_BYTE, 8);
        oobWriter.writeBoundedVarint(16);
        oobWriter.writeBits(0, 2);
        oobWriter.writeBoundedVarint(4);
        oobWriter.writeBits(0x31, 8);
        oobWriter.writeBits(0x32, 8);
        oobWriter.writeBits(0x33, 8);
        oobWriter.writeBits(0x34, 8);
        oobWriter.writeBits(2, 2);
        oobWriter.writeBoundedVarint(5);
        oobWriter.writeBoundedVarint(6);
        oobWriter.writeBits(3, 2);
        const oobStream = oobWriter.finish();
        assertWireError(() => (0, index_1.decompressLzRle)(oobStream), 'BITSTREAM_BACKREF_OOB');
    });
    (0, node_test_1.it)('阻断高膨胀比解压炸弹、单帧容量超限与 EOS 后尾随脏字节', () => {
        const tightBudget = (0, index_1.resolveDecodeBudget)({
            maxFrameUncompressedBytes: 2048,
            maxExpansionRatio: 4,
            expansionGraceBytes: 32,
        });
        const bombWriter = new index_1.BitWriter();
        bombWriter.writeBits(index_1.LZ_STREAM_MAGIC_BYTE, 8);
        bombWriter.writeBoundedVarint(600);
        bombWriter.writeBits(1, 2);
        bombWriter.writeBoundedVarint(600);
        bombWriter.writeBits(0x41, 8);
        bombWriter.writeBits(3, 2);
        const ratioBomb = bombWriter.finish();
        assertWireError(() => (0, index_1.decompressLzRle)(ratioBomb, tightBudget), 'BUDGET_EXPANSION_RATIO_EXCEEDED');
        const hugeHeaderWriter = new index_1.BitWriter();
        hugeHeaderWriter.writeBits(index_1.LZ_STREAM_MAGIC_BYTE, 8);
        hugeHeaderWriter.writeBoundedVarint(index_1.DEFAULT_DECODE_BUDGET.maxFrameUncompressedBytes + 128);
        hugeHeaderWriter.writeBits(3, 2);
        assertWireError(() => (0, index_1.decompressLzRle)(hugeHeaderWriter.finish()), 'BUDGET_UNCOMPRESSED_SIZE_EXCEEDED');
        const validCompressed = (0, index_1.compressLzRle)(Buffer.from('CLEAN-PAYLOAD-DATA', 'utf8'));
        const trailingGarbage = Buffer.concat([validCompressed, Buffer.from([0x00])]);
        assertWireError(() => (0, index_1.decompressLzRle)(trailingGarbage), 'BITSTREAM_LENGTH_MISMATCH');
        assertWireError(() => (0, index_1.decompressLzRle)(Buffer.from([0x00, 0x04])), 'BITSTREAM_BAD_MAGIC');
    });
});
