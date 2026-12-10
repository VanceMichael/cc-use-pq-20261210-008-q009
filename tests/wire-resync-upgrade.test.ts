import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  buildCraftedFrameWithValidCrcs,
  crc16Ccitt,
  crc32c,
  decodeContainerHeader,
  decodeRecordFrameAt,
  encodeArchive,
  encodeContainerHeader,
  encodeRecordFrame,
  LZ_STREAM_MAGIC_BYTE,
  scanArchiveStream,
  STBF_HEADER_BYTES,
  STBF_MAGIC_BYTES,
  StubRecord,
  TLV_TAG_MERCHANT_CODE,
  TLV_TAG_OPERATOR_BADGE,
  TLV_TAG_SOURCE_OFFSET,
  TLV_TAG_UPGRADED_FROM_V1,
  upgradeArchiveToV2,
  WireCodecError,
} from '../src/index';

const SAMPLE_RECORDS: readonly StubRecord[] = [
  {
    boothId: 'BOOTH-PLAZA-A1',
    recordSeq: 1,
    operation: 'ISSUE_STUB',
    stubSerial: 'STUB-2026-9001',
    eventTimestampSec: 1_765_365_100,
    seatZone: 'PLAZA-WEST-01',
    noteText: '社区大屏夜场领票登记',
  },
  {
    boothId: 'BOOTH-PLAZA-A1',
    recordSeq: 2,
    operation: 'REDEEM_PERK',
    stubSerial: 'STUB-2026-9001',
    eventTimestampSec: 1_765_365_900,
    perkCode: 'PERK-COFFEE-1000',
    discountCents: 1000,
  },
  {
    boothId: 'BOOTH-STREET-B2',
    recordSeq: 1,
    operation: 'ISSUE_STUB',
    stubSerial: 'STUB-2026-9002',
    eventTimestampSec: 1_765_366_050,
    seatZone: 'STREET-EAST-03',
  },
  {
    boothId: 'BOOTH-PLAZA-A1',
    recordSeq: 3,
    operation: 'CHECKPOINT_SEAL',
    stubSerial: 'SEAL-A1-0001',
    eventTimestampSec: 1_765_366_400,
    sealedCount: 3,
  },
];

describe('SVAR 容器、STBF v1/v2 帧编解码与单层标量 TLV 边界校验', () => {
  it('正确编解码携带标量扩展 TLV 的 STBF v2 压缩帧并拒绝 v1 扩展标志', () => {
    const v2Record: StubRecord = {
      ...SAMPLE_RECORDS[1]!,
      extensions: [
        { tag: TLV_TAG_OPERATOR_BADGE, data: { kind: 'utf8', value: 'OP-WUHAN-17' } },
        { tag: TLV_TAG_MERCHANT_CODE, data: { kind: 'uint32', value: 202_612 } },
      ],
    };

    const frameBuf = encodeRecordFrame(v2Record, { frameVersion: 2, compress: true });
    const decoded = decodeRecordFrameAt(frameBuf, 0);
    assert.equal(decoded.frameVersion, 2);
    assert.equal(decoded.wasCompressed, true);
    assert.equal(decoded.record.perkCode, 'PERK-COFFEE-1000');
    assert.equal(decoded.record.extensions?.length, 2);

    assert.throws(
      () => encodeRecordFrame(v2Record, { frameVersion: 1, compress: false }),
      (err: unknown) => err instanceof WireCodecError && err.code === 'FRAME_INVALID_FLAGS',
    );
  });

  it('拦截重复 TLV 标签、非法 UTF-8 字节与前置头部长度炸弹', () => {
    const dupTlvRecord: StubRecord = {
      ...SAMPLE_RECORDS[0]!,
      extensions: [
        { tag: TLV_TAG_OPERATOR_BADGE, data: { kind: 'utf8', value: 'OP-1' } },
        { tag: TLV_TAG_OPERATOR_BADGE, data: { kind: 'utf8', value: 'OP-2' } },
      ],
    };
    assert.throws(
      () => encodeRecordFrame(dupTlvRecord, { frameVersion: 2 }),
      (err: unknown) => err instanceof WireCodecError && err.code === 'PAYLOAD_TLV_DUPLICATE_TAG',
    );

    const rawUncompressed = Buffer.from(encodeRecordFrame(SAMPLE_RECORDS[0]!, { frameVersion: 1, compress: false }));
    const noteStart = rawUncompressed.byteLength - 6;
    rawUncompressed[noteStart] = 0xff;
    rawUncompressed[noteStart + 1] = 0xfe;
    const bodyView = rawUncompressed.subarray(STBF_HEADER_BYTES);
    rawUncompressed.writeUInt32BE(crc32c(bodyView) >>> 0, 18);
    rawUncompressed.writeUInt16BE(crc16Ccitt(rawUncompressed, 0, 22), 22);

    assert.throws(
      () => decodeRecordFrameAt(rawUncompressed, 0),
      (err: unknown) => err instanceof WireCodecError && err.code === 'PAYLOAD_INVALID_UTF8',
    );

    const bombHeaderFrame = buildCraftedFrameWithValidCrcs(Buffer.from('short', 'utf8'), {
      declaredCompressedLength: 5,
      declaredUncompressedLength: 500_000,
    });
    assert.throws(
      () => decodeRecordFrameAt(bombHeaderFrame, 0),
      (err: unknown) => err instanceof WireCodecError && err.code === 'BUDGET_UNCOMPRESSED_SIZE_EXCEEDED',
    );

    const containerHdr = encodeContainerHeader({ containerVersion: 2, venueEpoch: 99 });
    assert.equal(decodeContainerHeader(containerHdr).venueEpoch, 99);
  });
});

describe('畸形流前瞻重同步恢复与 v1 至 v2 无损格式升级联动验证', () => {
  it('跳过损坏容器头、伪造 STBF 诱饵帧与越界内层比特流帧并完整升级合法记录', () => {
    const corruptedContainer = encodeContainerHeader({ containerVersion: 1, venueEpoch: 7 });
    corruptedContainer[0] = 0x00;

    const f0 = encodeRecordFrame(SAMPLE_RECORDS[0]!, { frameVersion: 1, compress: false });
    const f1 = encodeRecordFrame(SAMPLE_RECORDS[1]!, { frameVersion: 1, compress: true });

    const rawMagicNoise = Buffer.concat([
      Buffer.from('NOISE_PREFIX_', 'utf8'),
      STBF_MAGIC_BYTES,
      Buffer.from('_FAKE_MAGIC_WITHOUT_CRC16_', 'utf8'),
    ]);

    const decoyValidHdrBadBody = buildCraftedFrameWithValidCrcs(
      Buffer.from('0123456789abcdef', 'utf8'),
      { frameVersion: 2, compressed: false, declaredCompressedLength: 16, declaredUncompressedLength: 16 },
    );
    decoyValidHdrBadBody[STBF_HEADER_BYTES + 3] ^= 0xaa;

    const badInnerBitstream = buildCraftedFrameWithValidCrcs(
      Buffer.from([LZ_STREAM_MAGIC_BYTE, 0x80, 0x00, 0xc0]),
      { frameVersion: 2, compressed: true, declaredCompressedLength: 4, declaredUncompressedLength: 16 },
    );

    const f2 = encodeRecordFrame(SAMPLE_RECORDS[2]!, { frameVersion: 1, compress: false });
    const f3 = encodeRecordFrame(SAMPLE_RECORDS[3]!, { frameVersion: 2, compress: true });

    const adversarialArchive = Buffer.concat([
      corruptedContainer,
      f0,
      f1,
      rawMagicNoise,
      decoyValidHdrBadBody,
      badInnerBitstream,
      f2,
      f3,
    ]);

    const strictNoResync = scanArchiveStream(adversarialArchive, { resyncOnCorruption: false });
    assert.equal(strictNoResync.frames.length, 0);
    assert.equal(strictNoResync.corruptSpans[0]?.primaryErrorCode, 'CONTAINER_BAD_MAGIC');

    const recoveredScan = scanArchiveStream(adversarialArchive, { resyncOnCorruption: true });
    assert.equal(recoveredScan.isClean, false);
    assert.equal(recoveredScan.frames.length, 4);
    assert.equal(recoveredScan.resyncCount, 2);
    assert.ok(recoveredScan.decoyCandidatesRejected >= 2);
    assert.deepEqual(
      recoveredScan.frames.map((item) => item.record.stubSerial),
      ['STUB-2026-9001', 'STUB-2026-9001', 'STUB-2026-9002', 'SEAL-A1-0001'],
    );

    const upgradeRes = upgradeArchiveToV2(adversarialArchive, {
      allowBypassCorruptSpans: true,
      attachProvenanceTlv: true,
    });
    assert.equal(upgradeRes.manifest.logicalEquivalenceVerified, true);
    assert.equal(upgradeRes.manifest.v1FramesUpgraded, 3);
    assert.equal(upgradeRes.manifest.v2FramesRetained, 1);
    assert.equal(upgradeRes.manifest.bypassedSpans.length, 2);
    assert.equal(upgradeRes.verifiedOutputScan.isClean, true);

    const upgradedFirst = upgradeRes.verifiedOutputScan.frames[0]!;
    assert.equal(upgradedFirst.frameVersion, 2);
    assert.equal(upgradedFirst.logicalDigest, recoveredScan.frames[0]!.logicalDigest);
    assert.ok(upgradedFirst.record.extensions?.some((ext) => ext.tag === TLV_TAG_UPGRADED_FROM_V1));
    assert.ok(upgradedFirst.record.extensions?.some((ext) => ext.tag === TLV_TAG_SOURCE_OFFSET));
  });

  it('当损坏区超出 maxRecoveryScanBytes 预算窗口时有界终止并不误读后续偏移', () => {
    const clean = encodeArchive(SAMPLE_RECORDS.slice(0, 2), { containerVersion: 2, frameVersion: 2 });
    const hugeGarbage = Buffer.alloc(320, 0x7e);
    const tailFrame = encodeRecordFrame(SAMPLE_RECORDS[2]!, { frameVersion: 2 });
    const stream = Buffer.concat([clean, hugeGarbage, tailFrame]);

    const boundedScan = scanArchiveStream(stream, {
      resyncOnCorruption: true,
      budget: { maxRecoveryScanBytes: 128 },
    });
    assert.equal(boundedScan.frames.length, 2);
    assert.equal(boundedScan.corruptSpans.length, 1);
    assert.equal(boundedScan.corruptSpans[0]?.resynced, false);
    assert.equal(boundedScan.unrecoveredBytes, hugeGarbage.byteLength + tailFrame.byteLength);
  });
});
