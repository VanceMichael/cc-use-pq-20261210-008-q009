import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  BitReader,
  BitWriter,
  compressLzRle,
  crc16Ccitt,
  crc32c,
  decompressLzRle,
  DEFAULT_DECODE_BUDGET,
  LZ_STREAM_MAGIC_BYTE,
  resolveDecodeBudget,
  sha256Hex,
  WireCodecError,
} from '../src/index';

function assertWireError(fn: () => unknown, expectedCode: string): void {
  assert.throws(fn, (err: unknown) => {
    assert.ok(err instanceof WireCodecError, `期望抛出 WireCodecError，实际为 ${String(err)}`);
    assert.equal(err.code, expectedCode);
    return true;
  });
}

describe('BitWriter / BitReader 位游标与受限变长整数', () => {
  it('精确往返读写非字节对齐比特块与最小变长整数序列', () => {
    const writer = new BitWriter();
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
    const reader = new BitReader(encoded);
    assert.equal(reader.readBits(3), 0b101);
    assert.equal(reader.readBits(5), 0b11001);
    assert.equal(reader.readBits(15), 0x7a5f);
    assert.equal(reader.readBoundedVarint(), 0);
    assert.equal(reader.readBoundedVarint(), 127);
    assert.equal(reader.readBoundedVarint(), 128);
    assert.equal(reader.readBoundedVarint(), 16_384);
    assert.equal(reader.readBoundedVarint(), 2_097_151);

    const alignedSlice = reader.readAlignedBytes(10);
    assert.equal(Buffer.from(alignedSlice).toString('utf8'), 'PLAZA-STUB');
    reader.verifyAllRemainingZeroPadding();
  });

  it('拒绝非最小冗余前导零编码与超位宽移位溢出的变长整数', () => {
    const overlongBuf = Buffer.from([0x80, 0x00]);
    assertWireError(() => new BitReader(overlongBuf).readBoundedVarint(28), 'BITSTREAM_VARINT_OVERLONG');

    const overflowChain = Buffer.from([0xff, 0xff, 0xff, 0xff, 0x7f]);
    assertWireError(() => new BitReader(overflowChain).readBoundedVarint(28), 'BITSTREAM_VARINT_OVERFLOW');

    const narrowBudgetErr = Buffer.from([0x81, 0x20]);
    assertWireError(() => new BitReader(narrowBudgetErr).readBoundedVarint(10), 'BITSTREAM_VARINT_OVERFLOW');
  });

  it('拦截非零对齐脏比特填充与越界截断读取', () => {
    const dirtyPad = Buffer.from([0b1010_0111]);
    const reader = new BitReader(dirtyPad);
    assert.equal(reader.readBits(3), 0b101);
    assertWireError(() => reader.verifyAndConsumeByteAlignment(), 'BITSTREAM_PADDING_NONZERO');

    const shortBuf = Buffer.from([0xaa]);
    const truncReader = new BitReader(shortBuf);
    assert.equal(truncReader.readBits(6), 0b101010);
    assertWireError(() => truncReader.readBits(4), 'BITSTREAM_TRUNCATED');
  });
});

describe('滑动窗口 LZ-RLE 压缩往返与对抗比特流防护', () => {
  it('对包含重复游程、周期性窗口回引与混合中文备注的载荷无损压缩还原', () => {
    const repeatedBanner = 'BOOTH-PLAZA-N1|PERK-TEA-1500|社区第二观赛现场票根|'.repeat(18);
    const rleTail = 'Z'.repeat(260);
    const mixedPlain = Buffer.from(`${repeatedBanner}${rleTail}END-MARKER`, 'utf8');

    const compressed = compressLzRle(mixedPlain);
    assert.ok(
      compressed.byteLength < mixedPlain.byteLength / 2,
      `期望显著压缩率，实际 ${compressed.byteLength} vs ${mixedPlain.byteLength}`,
    );

    const restored = decompressLzRle(compressed);
    assert.deepEqual(restored, mixedPlain);
    assert.equal(crc32c(restored), crc32c(mixedPlain));
    assert.equal(crc16Ccitt(restored), crc16Ccitt(mixedPlain));
    assert.equal(sha256Hex(restored), sha256Hex(mixedPlain));
  });

  it('正常还原空载荷与微小短字节载荷', () => {
    const emptyCompressed = compressLzRle(Buffer.alloc(0));
    assert.equal(decompressLzRle(emptyCompressed).byteLength, 0);

    const tiny = Buffer.from([0x53, 0x56, 0x41]);
    const restoredTiny = decompressLzRle(compressLzRle(tiny));
    assert.deepEqual(restoredTiny, tiny);
  });

  it('拦截滑动窗口零偏移死循环回引与窗口起点前越界回引', () => {
    const zeroOffsetWriter = new BitWriter();
    zeroOffsetWriter.writeBits(LZ_STREAM_MAGIC_BYTE, 8);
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

    assertWireError(() => decompressLzRle(zeroOffsetStream), 'BITSTREAM_ZERO_OFFSET');

    const oobWriter = new BitWriter();
    oobWriter.writeBits(LZ_STREAM_MAGIC_BYTE, 8);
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

    assertWireError(() => decompressLzRle(oobStream), 'BITSTREAM_BACKREF_OOB');
  });

  it('阻断高膨胀比解压炸弹、单帧容量超限与 EOS 后尾随脏字节', () => {
    const tightBudget = resolveDecodeBudget({
      maxFrameUncompressedBytes: 2048,
      maxExpansionRatio: 4,
      expansionGraceBytes: 32,
    });

    const bombWriter = new BitWriter();
    bombWriter.writeBits(LZ_STREAM_MAGIC_BYTE, 8);
    bombWriter.writeBoundedVarint(600);
    bombWriter.writeBits(1, 2);
    bombWriter.writeBoundedVarint(600);
    bombWriter.writeBits(0x41, 8);
    bombWriter.writeBits(3, 2);
    const ratioBomb = bombWriter.finish();

    assertWireError(() => decompressLzRle(ratioBomb, tightBudget), 'BUDGET_EXPANSION_RATIO_EXCEEDED');

    const hugeHeaderWriter = new BitWriter();
    hugeHeaderWriter.writeBits(LZ_STREAM_MAGIC_BYTE, 8);
    hugeHeaderWriter.writeBoundedVarint(DEFAULT_DECODE_BUDGET.maxFrameUncompressedBytes + 128);
    hugeHeaderWriter.writeBits(3, 2);
    assertWireError(() => decompressLzRle(hugeHeaderWriter.finish()), 'BUDGET_UNCOMPRESSED_SIZE_EXCEEDED');

    const validCompressed = compressLzRle(Buffer.from('CLEAN-PAYLOAD-DATA', 'utf8'));
    const trailingGarbage = Buffer.concat([validCompressed, Buffer.from([0x00])]);
    assertWireError(() => decompressLzRle(trailingGarbage), 'BITSTREAM_LENGTH_MISMATCH');

    assertWireError(() => decompressLzRle(Buffer.from([0x00, 0x04])), 'BITSTREAM_BAD_MAGIC');
  });
});
