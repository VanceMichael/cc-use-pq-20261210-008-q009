import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, it } from 'node:test';
import { runCli } from '../src/cli/main';
import {
  buildCrashCutScene,
  CRASH_CAMPAIGN_SEED,
  CRASH_NEW_SEAL_SEQ,
  CRASH_WITNESS_SEQ,
  runCrashCutCampaign,
} from '../src/adversarial/crashCutCampaign';
import { sha256Hex } from '../src/protocol/checksum';
import {
  SVAR_HEADER_BYTES,
  StubRecord,
  TLV_TAG_SEAL_COMMITMENT_DIGEST,
  TLV_TAG_WITNESS_DISPOSED_SHA256,
  WireCodecError,
} from '../src/protocol/constants';
import { encodeArchive, encodeContainerHeader, encodeRecordFrame, decodeRecordFrameAt } from '../src/wire/frameCodec';
import { scanArchiveStream } from '../src/wire/resyncScanner';
import { upgradeArchiveToV2 } from '../src/wire/upgrader';
import { diagnoseCrashTail } from '../src/recovery/crashDiagnosis';
import { buildCommittedSealRecord, verifySealFrameCommitment } from '../src/recovery/sealCommitment';
import {
  recoverAndReconcileCrashArchive,
  recoverCrashArchive,
} from '../src/recovery/recoveryContinue';

const BOOTH = 'BOOTH-PLAZA-N1';

function continuationOptions(scene: ReturnType<typeof buildCrashCutScene>, overrides?: {
  resendQueue?: Parameters<typeof recoverCrashArchive>[1]['resendQueue'];
  witnessSerial?: string;
}): Parameters<typeof recoverAndReconcileCrashArchive>[1] {
  return {
    witness: {
      boothId: BOOTH,
      witnessSeq: CRASH_WITNESS_SEQ,
      witnessSerial: overrides?.witnessSerial ?? 'RECOVERY-WITNESS-CRASH-TEST',
      eventTimestampSec: 1_765_372_000,
    },
    newRecords: scene.newRecords,
    newSeal: {
      boothId: BOOTH,
      recordSeq: CRASH_NEW_SEAL_SEQ,
      sealSerial: 'SEAL-CRASH-RECOVERY-TEST',
      eventTimestampSec: 1_765_372_100,
    },
    resendQueue: overrides?.resendQueue ?? scene.queueFrames.map((frame) => ({ rawFrame: frame })),
    reconcileWithLedger: true,
  };
}

describe('掉电崩溃尾部诊断：中段历史坏块与最后有效封口点的严格分界', () => {
  it('canonical 崩溃现场被分类为中段坏块 + STRONG 封口 S0 + 5 个完整未封口尾帧 + Torn Seal + 脏扇区幽灵', () => {
    const scene = buildCrashCutScene({ seed: CRASH_CAMPAIGN_SEED });
    const diag = diagnoseCrashTail(scene.image);

    assert.equal(diag.lastCommittedSeal?.envelope.record.recordSeq, 126);
    assert.equal(diag.lastCommittedSeal?.commitment.strength, 'STRONG');
    assert.equal(diag.lastCommittedSeal?.commitment.valid, true);
    assert.deepEqual(diag.lastCommittedSeal?.commitment.rejectionReasons, []);

    // 中段局部位翻转坏块在最后封口点之前，且被重同步隔离。
    assert.equal(diag.counts.historicalCorruptSpans, 1);
    assert.equal(diag.historicalCorruptSpans[0]?.primaryErrorCode, 'FRAME_PAYLOAD_CRC_MISMATCH');
    assert.ok(diag.historicalCorruptSpans[0]!.endOffset <= diag.commitStartOffset);

    // S0 之后严格连续行走确认 5 个完整落盘尾帧。
    assert.equal(diag.counts.unsealedTailFrames, 5);
    assert.deepEqual(
      diag.unsealedTailFrames.map((frame) => frame.record.recordSeq),
      [127, 128, 129, 130, 131],
    );

    // 半写封口残尾（Torn Tail）。
    assert.ok(diag.tornTail !== null);
    assert.equal(diag.tornTail?.hasStbfSyncMagic, true);
    assert.equal(diag.tornTail?.faultCode, 'FRAME_PAYLOAD_CRC_MISMATCH');

    // 预分配零区中的旧封口幽灵被累积承诺核验识破。
    assert.equal(diag.counts.ghostSealsRejected, 1);
    const ghost = diag.residual.stbfFragments.find((fragment) => fragment.offset === scene.offsets.ghost.start);
    assert.ok(ghost);
    assert.equal(ghost?.kind, 'GHOST_SEAL_BROKEN_COMMITMENT');
    assert.equal(ghost?.sealCommitment?.valid, false);
    assert.ok((ghost?.sealCommitment?.rejectionReasons.length ?? 0) > 0);

    // 被处置区间 = 最后完整尾帧结束到镜像末尾（含 Torn + 零填充 + 脏碎片）。
    assert.equal(diag.disposedSpan.startOffset, scene.offsets.tail[4]!.end);
    assert.equal(diag.disposedSpan.endOffset, scene.image.byteLength);
    assert.equal(diag.disposedSpan.sha256, sha256Hex(scene.image, diag.disposedSpan.startOffset, scene.image.byteLength));

    // 封口历史帧清单截止 S0（含 S0），共 125 个可恢复合法帧。
    assert.equal(diag.sealedHistoryFrames.length, 125);
    assert.equal(diag.sealedHistoryFrames.at(-1)?.record.recordSeq, 126);
  });

  it('切点落在半写封口中途时，最后有效封口点仍是 S0 且残尾按截断错误分类', () => {
    const scene = buildCrashCutScene({ seed: CRASH_CAMPAIGN_SEED });
    const cut = scene.offsets.tornS1.start + 20;
    const diag = diagnoseCrashTail(scene.image.subarray(0, cut));
    assert.equal(diag.lastCommittedSeal?.envelope.record.recordSeq, 126);
    assert.equal(diag.lastCommittedSeal?.commitment.valid, true);
    assert.equal(diag.unsealedTailFrames.length, 5);
    assert.ok(diag.tornTail);
    assert.equal(diag.disposedSpan.endOffset, cut);
  });
});

describe('带前驱范围承诺的 CHECKPOINT_SEAL 完整性核验', () => {
  it('承诺摘要绑定范围边界、帧数与逐帧 rawSha 链；篡改承诺摘要即 BROKEN', () => {
    const scene = buildCrashCutScene({ seed: CRASH_CAMPAIGN_SEED });
    const diag = diagnoseCrashTail(scene.image);
    const s0Envelope = diag.lastCommittedSeal!.envelope;
    const verdict = verifySealFrameCommitment(scene.image, s0Envelope);
    assert.equal(verdict.strength, 'STRONG');
    assert.equal(verdict.valid, true);
    assert.equal(verdict.recomputedCount, 120);

    // 自包含最小布局：容器头 + 1 个前驱帧 + 强承诺封口；只替换摘要 TLV，
    // 其余范围/计数字段与帧 CRC 全部合法，必须精确命中“摘要不一致”拒绝理由。
    const container = encodeContainerHeader({ containerVersion: 2 });
    const batchRecord: StubRecord = {
      boothId: BOOTH, recordSeq: 1, operation: 'ISSUE_STUB',
      stubSerial: 'STUB-COMMIT-1', eventTimestampSec: 1_765_370_000, seatZone: 'COMMIT-ZONE',
    };
    const batchFrame = encodeRecordFrame(batchRecord, { frameVersion: 2, compress: false });
    const rangeStart = SVAR_HEADER_BYTES;
    const sealStart = SVAR_HEADER_BYTES + batchFrame.byteLength;
    const goodSealRecord = buildCommittedSealRecord({
      boothId: BOOTH, recordSeq: 2, sealSerial: 'SEAL-COMMIT-OK', eventTimestampSec: 1_765_370_100,
      rangeStartOffset: rangeStart, rangeEndOffset: sealStart,
      segments: [{ startOffset: rangeStart, endOffset: sealStart, rawBytes: batchFrame }],
    });
    const goodSealFrame = encodeRecordFrame(goodSealRecord, { frameVersion: 2, compress: false });
    const goodSource = Buffer.concat([container, batchFrame, goodSealFrame]);
    const goodVerdict = verifySealFrameCommitment(goodSource, decodeRecordFrameAt(goodSource, sealStart));
    assert.equal(goodVerdict.valid, true);
    assert.equal(goodVerdict.recomputedCount, 1);

    const badRecord: StubRecord = {
      ...goodSealRecord,
      extensions: goodSealRecord.extensions!.map((ext) => (ext.tag === TLV_TAG_SEAL_COMMITMENT_DIGEST
        ? { tag: ext.tag, data: { kind: 'bytes' as const, value: Buffer.alloc(32, 0x77) } }
        : ext)),
    };
    const badSealFrame = encodeRecordFrame(badRecord, { frameVersion: 2, compress: false });
    const badSource = Buffer.concat([container, batchFrame, badSealFrame]);
    const badEnvelope = decodeRecordFrameAt(badSource, sealStart);
    const badVerdict = verifySealFrameCommitment(badSource, badEnvelope);
    assert.equal(badVerdict.valid, false);
    assert.equal(badVerdict.strength, 'BROKEN');
    assert.ok(
      badVerdict.rejectionReasons.some((reason) => reason.includes('累积封口承诺摘要') && reason.includes('不一致')),
      JSON.stringify(badVerdict.rejectionReasons),
    );
  });

  it('兼容既有合法归档：无承诺 TLV 的旧式封口降级 LEGACY_COUNT_ONLY 且照常通过', () => {
    const legacyRecords: readonly StubRecord[] = [
      {
        boothId: 'BOOTH-LEGACY-L9', recordSeq: 1, operation: 'ISSUE_STUB',
        stubSerial: 'STUB-LEG-1', eventTimestampSec: 1_765_368_000, seatZone: 'OLD-ZONE',
      },
      {
        boothId: 'BOOTH-LEGACY-L9', recordSeq: 2, operation: 'REDEEM_PERK',
        stubSerial: 'STUB-LEG-1', eventTimestampSec: 1_765_368_100,
        perkCode: 'PERK-LEG-100', discountCents: 100,
      },
      {
        boothId: 'BOOTH-LEGACY-L9', recordSeq: 3, operation: 'CHECKPOINT_SEAL',
        stubSerial: 'SEAL-LEGACY-0001', eventTimestampSec: 1_765_368_200, sealedCount: 3,
      },
    ];
    const legacy = encodeArchive(legacyRecords, { containerVersion: 1, frameVersion: 1, compress: false });
    const scan = scanArchiveStream(legacy, { resyncOnCorruption: false });
    assert.equal(scan.isClean, true);
    const sealEnv = scan.frames[2]!;
    const verdict = verifySealFrameCommitment(legacy, sealEnv);
    assert.equal(verdict.strength, 'LEGACY_COUNT_ONLY');
    assert.equal(verdict.valid, true);

    const diag = diagnoseCrashTail(legacy);
    assert.equal(diag.lastCommittedSeal?.commitment.strength, 'LEGACY_COUNT_ONLY');

    // 旧式归档 + 8 字节半写 STBF 残头仍可安全恢复续写。
    const crashLegacy = Buffer.concat([legacy, Buffer.from([0x53, 0x54, 0x42, 0x46, 0x02, 0x04, 0, 0])]);
    const recovered = recoverCrashArchive(crashLegacy, {
      witness: {
        boothId: 'BOOTH-LEGACY-L9', witnessSeq: 100, witnessSerial: 'RECOVERY-WITNESS-LEG',
        eventTimestampSec: 1_765_370_000,
      },
      newSeal: {
        boothId: 'BOOTH-LEGACY-L9', recordSeq: 101, sealSerial: 'SEAL-LEGACY-RECOVERED',
        eventTimestampSec: 1_765_370_100,
      },
      reconcileWithLedger: true,
    });
    assert.equal(recovered.continuedBuffer.subarray(0, legacy.byteLength).equals(legacy), true);
    assert.equal(recovered.witness.newSeal?.commitmentValid, true);
    const strictScan = scanArchiveStream(recovered.continuedBuffer, { resyncOnCorruption: false });
    assert.equal(strictScan.isClean, true);
    assert.equal(strictScan.frames.length, 5); // 3 旧帧 + 见证 + 新封口
    const upgraded = upgradeArchiveToV2(recovered.continuedBuffer, { allowBypassCorruptSpans: true });
    assert.equal(upgraded.manifest.logicalEquivalenceVerified, true);
    assert.equal(upgraded.verifiedOutputScan.frames.length, 5);
    const snap = recovered.reconciliation!.snapshot;
    assert.equal(snap.summary.confirmedDiscountCents, 100);
    assert.equal(snap.summary.checkpointSealCount, 2);
    assert.equal(snap.summary.recoveryWitnessFrames, 1);
  });
});

describe('安全恢复续写与重启重发幂等转正', () => {
  it('153 个确定性掉电切点（≥100，覆盖四类位置）全部零违例且整套回归 < 5 秒', () => {
    const report = runCrashCutCampaign({ seed: CRASH_CAMPAIGN_SEED, minCuts: 120 });
    assert.ok(report.cutCount >= 100, `切点数量 ${report.cutCount}`);
    for (const category of [
      'TAIL_HEADER_HALF', 'BITSTREAM_ARBITRARY_OFFSET', 'SEAL_MID_WRITE', 'DIRTY_ZERO_SECTOR_BOUNDARY',
    ] as const) {
      assert.ok(report.categoryCounts[category] > 0, `缺少覆盖类别 ${category}`);
    }
    assert.equal(report.allInvariantsHeld, true, JSON.stringify(report.violations.slice(0, 8), null, 2));
    assert.ok(report.elapsedMs < 5_000, `百切点回归耗时 ${report.elapsedMs}ms 超过 5000ms`);
    assert.equal(report.upgradeChecks, report.cutCount);
    assert.equal(report.upgradePassed, report.cutCount);
    // 每个切点的台账金额都收敛到同一期望值。
    assert.ok(report.cutSummaries.every((summary) => summary.discountCents === 26_677));
    assert.ok(report.cutSummaries.every((summary) => summary.frozenStubs === 0));
  });

  it('末位尾帧帧头半截切点：前 4 个尾帧与全部历史字节原样保留，见证摘要可核查，缺失帧队列补写', () => {
    const scene = buildCrashCutScene({ seed: CRASH_CAMPAIGN_SEED });
    const cut = scene.offsets.tail[4]!.start + 12; // 最后一个尾帧 T4 帧头第 12 字节处掉电
    const image = scene.image.subarray(0, cut);
    const result = recoverAndReconcileCrashArchive(image, continuationOptions(scene));

    // 最后 S0 之前字节逐字节一致。
    assert.equal(
      result.continuedBuffer.subarray(0, scene.offsets.s0.end).equals(image.subarray(0, scene.offsets.s0.end)),
      true,
    );
    // S0 及其前各已封口帧的偏移/rawSha 在续写扫描中不变。
    const outputByOffset = new Map(result.outputScan.frames.map((frame) => [frame.startOffset, frame]));
    for (const historyFrame of result.diagnosis.sealedHistoryFrames) {
      const out = outputByOffset.get(historyFrame.startOffset);
      assert.ok(out);
      assert.equal(out!.endOffset, historyFrame.endOffset);
      assert.equal(out!.rawSha256, historyFrame.rawSha256);
    }
    // 见证 TLV 摘要 == 实际处置区间摘要。
    const digestTlv = result.witness.witnessEnvelope?.record.extensions?.find(
      (ext) => ext.tag === TLV_TAG_WITNESS_DISPOSED_SHA256 && ext.data.kind === 'bytes',
    );
    assert.ok(digestTlv && digestTlv.data.kind === 'bytes');
    assert.equal(
      Buffer.from((digestTlv as { data: { value: Uint8Array } }).data.value).toString('hex'),
      sha256Hex(image, result.diagnosis.intactTailEndOffset, image.byteLength),
    );
    // T0 被截断缺失 → 队列原字节补写；其余 4 帧精确重放。
    assert.equal(result.witness.resendSummary.missingAppended, 1);
    assert.equal(result.witness.resendSummary.exact, 4);
    assert.equal(result.outputScan.frames.length, scene.expectedOutputFrames);
    const summary = result.reconciliation!.snapshot.summary;
    assert.equal(summary.confirmedDiscountCents, scene.expectedDiscountCents);
    assert.equal(summary.exactWireDuplicates, 5);
    assert.equal(summary.frozenConflictStubs, 0);
    assert.equal(summary.confirmedRedeemedStubs, scene.expectedRedeemedStubs);
  });

  it('重发原字节与跨版本等价记录均幂等转正，不重复累加优惠分值', () => {
    const scene = buildCrashCutScene({ seed: CRASH_CAMPAIGN_SEED });
    const equivV1Tail = encodeRecordFrame(scene.queueRecords[1]!, { frameVersion: 1, compress: false });
    assert.notEqual(sha256Hex(equivV1Tail), sha256Hex(scene.queueFrames[1]!));

    const result = recoverAndReconcileCrashArchive(scene.image, continuationOptions(scene, {
      resendQueue: [
        { rawFrame: scene.queueFrames[0] },
        { rawFrame: equivV1Tail }, // 同逻辑摘要、不同线上字节（v1 未压缩重编码）
        { rawFrame: scene.queueFrames[2] },
        { rawFrame: scene.queueFrames[3] },
        { rawFrame: scene.queueFrames[4] },
      ],
    }));

    assert.deepEqual(
      result.resendDecisions.map((decision) => decision.match),
      ['EXACT_ON_DISK', 'EQUIV_ON_DISK', 'EXACT_ON_DISK', 'EXACT_ON_DISK', 'EXACT_ON_DISK'],
    );
    const summary = result.reconciliation!.snapshot.summary;
    assert.equal(summary.exactWireDuplicates, 4);
    assert.equal(summary.crossVersionEquivDuplicates, 1);
    assert.equal(summary.confirmedDiscountCents, 26_677);
    assert.equal(summary.frozenConflictStubs, 0);
    assert.equal(summary.conflictingPayloadDuplicates, 0);
  });

  it('唯独同序号尾帧逻辑摘要被篡改的重发立即置 FROZEN_CONFLICT，且不污染新封口批次', () => {
    const scene = buildCrashCutScene({ seed: CRASH_CAMPAIGN_SEED });
    const tamperedRedeem = encodeRecordFrame({
      boothId: BOOTH, recordSeq: 128, operation: 'REDEEM_PERK',
      stubSerial: 'STUB-CRASH-T0', eventTimestampSec: 1_765_371_100,
      perkCode: 'PERK-TAIL-500', discountCents: 9_999,
    }, { frameVersion: 2, compress: true });

    const result = recoverAndReconcileCrashArchive(scene.image, continuationOptions(scene, {
      resendQueue: [
        { rawFrame: scene.queueFrames[0] },
        { rawFrame: tamperedRedeem },
        { rawFrame: scene.queueFrames[2] },
        { rawFrame: scene.queueFrames[3] },
        { rawFrame: scene.queueFrames[4] },
      ],
    }));

    assert.equal(result.conflictDetected, true);
    assert.deepEqual(result.conflictSeqKeys, [`${BOOTH}#128`]);
    const conflictDecision = result.resendDecisions[1]!;
    assert.equal(conflictDecision.match, 'CONFLICT_TAMPER');
    assert.equal(conflictDecision.action, 'FREEZE_CONFLICT');
    // 篡改帧未被写入续写归档，新封口承诺仍有效。
    assert.equal(result.witness.newSeal?.commitmentValid, true);
    assert.equal(result.continuedBuffer.includes(tamperedRedeem), false);

    const snapshot = result.reconciliation!.snapshot;
    const frozenT0 = snapshot.stubs.find((stub) => stub.stubSerial === 'STUB-CRASH-T0')!;
    assert.equal(frozenT0.status, 'FROZEN_CONFLICT');
    assert.match(frozenT0.frozenConflictReason ?? '', /128/);
    assert.equal(snapshot.summary.frozenConflictStubs, 1);
    assert.equal(snapshot.summary.conflictingPayloadDuplicates, 1);
    // 被冻结票根的 500 分不再计入已确认金额，篡改的 9999 进入冻结金额。
    assert.equal(snapshot.summary.confirmedDiscountCents, 26_177);
    assert.equal(snapshot.summary.frozenConflictCents, 9_999);
  });

  it('续写产物可被标准扫描、台账核对与 upgradeArchiveToV2 无损消费', () => {
    const scene = buildCrashCutScene({ seed: CRASH_CAMPAIGN_SEED });
    const result = recoverAndReconcileCrashArchive(scene.image, continuationOptions(scene));

    const standardScan = scanArchiveStream(result.continuedBuffer, { resyncOnCorruption: true });
    assert.equal(standardScan.frames.length, scene.expectedOutputFrames);
    assert.equal(standardScan.resyncCount, 1); // 仅保留的中段历史坏块触发一次重同步

    const upgraded = upgradeArchiveToV2(result.continuedBuffer, {
      allowBypassCorruptSpans: true, attachProvenanceTlv: true,
    });
    assert.equal(upgraded.manifest.logicalEquivalenceVerified, true);
    assert.equal(upgraded.verifiedOutputScan.isClean, true);
    assert.equal(upgraded.verifiedOutputScan.frames.length, scene.expectedOutputFrames);
    for (let i = 0; i < standardScan.frames.length; i += 1) {
      assert.equal(
        upgraded.verifiedOutputScan.frames[i]!.logicalDigest,
        standardScan.frames[i]!.logicalDigest,
      );
    }
    const witnessInUpgrade = upgraded.verifiedOutputScan.frames.some(
      (frame) => frame.record.operation === 'RECOVERY_WITNESS',
    );
    assert.equal(witnessInUpgrade, true);
    const newSealInUpgrade = upgraded.verifiedOutputScan.frames.some(
      (frame) => frame.record.recordSeq === CRASH_NEW_SEAL_SEQ
        && frame.record.extensions?.some((ext) => ext.tag === 0x23),
    );
    assert.equal(newSealInUpgrade, true);
  });
});

describe('崩溃恢复终端编排入口', () => {
  it('crash-campaign CLI 以固定种子完成百切点回归并返回 0', () => {
    const code = runCli(['crash-campaign', '--seed', String(CRASH_CAMPAIGN_SEED), '--min-cuts', '100', '--no-upgrade']);
    assert.equal(code, 0);
  });

  it('crash-diagnose / crash-recover CLI 对合成崩溃文件产出可升级续写归档', () => {
    const workDir = mkdtempSync(join(tmpdir(), 'stubvault-crash-cli-'));
    try {
      const scene = buildCrashCutScene({ seed: CRASH_CAMPAIGN_SEED });
      const inputPath = join(workDir, 'crash.svar');
      const outputPath = join(workDir, 'recovered.svar');
      writeFileSync(inputPath, scene.image);

      const diagnoseCode = runCli(['crash-diagnose', '--input', inputPath]);
      assert.equal(diagnoseCode, 0);
      const recoverCode = runCli(['crash-recover', '--input', inputPath, '--output', outputPath]);
      assert.equal(recoverCode, 0);

      const recoveredBytes = readFileSync(outputPath);
      const scan = scanArchiveStream(recoveredBytes, { resyncOnCorruption: true });
      assert.ok(scan.frames.length >= scene.expectedOutputFrames - scene.queueFrames.length + 1);
      const upgraded = upgradeArchiveToV2(recoveredBytes, { allowBypassCorruptSpans: true });
      assert.equal(upgraded.manifest.logicalEquivalenceVerified, true);

      // 诊断命令对不存在的输入返回用法错误码。
      assert.equal(runCli(['crash-diagnose']), 2);
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  });

  it('封口承诺核验对畸形输入不抛出未捕获异常之外的错误（WireCodecError 可被诊断收敛）', () => {
    assert.throws(
      () => encodeRecordFrame({
        boothId: 'X', recordSeq: 1, operation: 'CHECKPOINT_SEAL',
        stubSerial: 'S', eventTimestampSec: 1, sealedCount: 0,
      } as StubRecord),
      (err: unknown) => err instanceof WireCodecError && err.code === 'PAYLOAD_DOMAIN_CONSTRAINT',
    );
  });
});
