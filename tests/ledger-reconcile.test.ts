import assert from 'node:assert/strict';
import { describe, it } from 'node:test';
import {
  encodeArchive,
  encodeRecordFrame,
  EvidenceLedger,
  scanArchiveStream,
  StubRecord,
  upgradeArchiveToV2,
} from '../src/index';

describe('证据台账重复收录三分类、原始字节区间留存与篡改冲突冻结', () => {
  const BASE_RECORDS: readonly StubRecord[] = [
    {
      boothId: 'BOOTH-SQUARE-S1',
      recordSeq: 1,
      operation: 'ISSUE_STUB',
      stubSerial: 'STUB-TENNIS-501',
      eventTimestampSec: 1_765_368_100,
      seatZone: 'SQUARE-MAIN-A',
    },
    {
      boothId: 'BOOTH-SQUARE-S1',
      recordSeq: 2,
      operation: 'REDEEM_PERK',
      stubSerial: 'STUB-TENNIS-501',
      eventTimestampSec: 1_765_368_500,
      perkCode: 'PERK-DINNER-2500',
      discountCents: 2500,
    },
    {
      boothId: 'BOOTH-SQUARE-S1',
      recordSeq: 3,
      operation: 'AMEND_NOTE',
      stubSerial: 'STUB-TENNIS-501',
      eventTimestampSec: 1_765_368_700,
      noteText: '商圈餐饮联动已核验纸质副券',
    },
    {
      boothId: 'BOOTH-MALL-M2',
      recordSeq: 1,
      operation: 'ISSUE_STUB',
      stubSerial: 'STUB-TENNIS-502',
      eventTimestampSec: 1_765_368_200,
      seatZone: 'MALL-ATRIUM-B',
    },
    {
      boothId: 'BOOTH-MALL-M2',
      recordSeq: 2,
      operation: 'REDEEM_PERK',
      stubSerial: 'STUB-TENNIS-502',
      eventTimestampSec: 1_765_368_900,
      perkCode: 'PERK-TEA-1400',
      discountCents: 1400,
    },
    {
      boothId: 'BOOTH-SQUARE-S1',
      recordSeq: 4,
      operation: 'CHECKPOINT_SEAL',
      stubSerial: 'SEAL-S1-BATCH01',
      eventTimestampSec: 1_765_369_000,
      sealedCount: 4,
    },
  ];

  it('在原流重放与 v1->v2 升级重汇入时幂等去重且完整保留每一帧原始偏移和哈希证据', () => {
    const v1Archive = encodeArchive(BASE_RECORDS, {
      containerVersion: 1,
      frameVersion: 1,
      compress: false,
    });
    const v1Scan = scanArchiveStream(v1Archive);
    assert.equal(v1Scan.isClean, true);

    const upgraded = upgradeArchiveToV2(v1Archive, { attachProvenanceTlv: true });

    const ledger = new EvidenceLedger();
    ledger.ingestScanResult(v1Scan, 'v1-usb-export');
    ledger.ingestScanResult(v1Scan, 'v1-duplicate-copy');
    const snap = ledger.ingestScanResult(upgraded.verifiedOutputScan, 'v2-upgraded-archive');

    assert.equal(snap.summary.totalIngestedFrames, 18);
    assert.equal(snap.summary.primaryAcceptedFrames, 6);
    assert.equal(snap.summary.exactWireDuplicates, 6);
    assert.equal(snap.summary.crossVersionEquivDuplicates, 6);
    assert.equal(snap.summary.conflictingPayloadDuplicates, 0);
    assert.equal(snap.summary.confirmedRedeemedStubs, 2);
    assert.equal(snap.summary.confirmedDiscountCents, 3900);
    assert.equal(snap.summary.frozenConflictStubs, 0);

    const stub501 = snap.stubs.find((s) => s.stubSerial === 'STUB-TENNIS-501')!;
    assert.equal(stub501.status, 'REDEEMED');
    assert.equal(stub501.redeemedDiscountCents, 2500);
    assert.deepEqual(stub501.notes, ['商圈餐饮联动已核验纸质副券']);
    assert.equal(stub501.evidenceChain.length, 9);

    const v1IssueEvidence = stub501.evidenceChain[0]!;
    const dupIssueEvidence = stub501.evidenceChain[3]!;
    const v2IssueEvidence = stub501.evidenceChain[6]!;
    assert.equal(v1IssueEvidence.classification, 'PRIMARY_ACCEPTED');
    assert.equal(dupIssueEvidence.classification, 'EXACT_WIRE_DUP');
    assert.equal(dupIssueEvidence.rawSha256, v1IssueEvidence.rawSha256);
    assert.equal(v2IssueEvidence.classification, 'CROSS_VERSION_EQUIV_DUP');
    assert.notEqual(v2IssueEvidence.rawSha256, v1IssueEvidence.rawSha256);
    assert.equal(v2IssueEvidence.logicalDigest, v1IssueEvidence.logicalDigest);
    assert.ok(v2IssueEvidence.endOffset > v2IssueEvidence.startOffset);
  });

  it('检测到同序号篡改金额或跨服务台二次核销时立即冻结冲突票根并扣回已确认金额', () => {
    const v1Archive = encodeArchive(BASE_RECORDS, { containerVersion: 1, frameVersion: 1 });
    const ledger = new EvidenceLedger();
    ledger.ingestScanResult(scanArchiveStream(v1Archive), 'initial-clean');

    const tamperedSeqFrame = encodeRecordFrame(
      {
        boothId: 'BOOTH-SQUARE-S1',
        recordSeq: 2,
        operation: 'REDEEM_PERK',
        stubSerial: 'STUB-TENNIS-501',
        eventTimestampSec: 1_765_368_500,
        perkCode: 'PERK-DINNER-9900',
        discountCents: 9900,
      },
      { frameVersion: 2, compress: true },
    );
    const doubleRedeemOtherBooth = encodeRecordFrame(
      {
        boothId: 'BOOTH-CINEMA-C3',
        recordSeq: 1,
        operation: 'REDEEM_PERK',
        stubSerial: 'STUB-TENNIS-502',
        eventTimestampSec: 1_765_369_400,
        perkCode: 'PERK-POPCORN-1800',
        discountCents: 1800,
      },
      { frameVersion: 2, compress: true },
    );
    const unissuedRedeem = encodeRecordFrame(
      {
        boothId: 'BOOTH-CINEMA-C3',
        recordSeq: 2,
        operation: 'REDEEM_PERK',
        stubSerial: 'STUB-GHOST-000',
        eventTimestampSec: 1_765_369_500,
        perkCode: 'PERK-GHOST-600',
        discountCents: 600,
      },
      { frameVersion: 2, compress: true },
    );

    const attackStream = Buffer.concat([tamperedSeqFrame, doubleRedeemOtherBooth, unissuedRedeem]);
    const attackScan = scanArchiveStream(attackStream, { resyncOnCorruption: true });
    const afterSnap = ledger.ingestScanResult(attackScan, 'adversarial-batch');

    assert.equal(afterSnap.summary.confirmedRedeemedStubs, 0);
    assert.equal(afterSnap.summary.confirmedDiscountCents, 0);
    assert.equal(afterSnap.summary.frozenConflictStubs, 2);
    assert.equal(afterSnap.summary.frozenConflictCents, 9900 + 1800);
    assert.equal(afterSnap.summary.unissuedStubAnomalies, 1);

    const frozen501 = afterSnap.stubs.find((s) => s.stubSerial === 'STUB-TENNIS-501')!;
    assert.equal(frozen501.status, 'FROZEN_CONFLICT');
    assert.equal(frozen501.redeemedDiscountCents, 0);
    assert.ok(frozen501.evidenceChain.some((e) => e.classification === 'CONFLICTING_PAYLOAD_DUP'));

    const ghost = afterSnap.stubs.find((s) => s.stubSerial === 'STUB-GHOST-000')!;
    assert.equal(ghost.status, 'UNISSUED_ANOMALY');
    assert.equal(ghost.evidenceChain[0]?.classification, 'UNISSUED_STUB_ANOMALY');
  });
});
