"use strict";
var __importDefault = (this && this.__importDefault) || function (mod) {
    return (mod && mod.__esModule) ? mod : { "default": mod };
};
Object.defineProperty(exports, "__esModule", { value: true });
const strict_1 = __importDefault(require("node:assert/strict"));
const node_fs_1 = require("node:fs");
const node_os_1 = require("node:os");
const node_path_1 = require("node:path");
const node_test_1 = require("node:test");
const main_1 = require("../src/cli/main");
const crashCutCampaign_1 = require("../src/adversarial/crashCutCampaign");
const checksum_1 = require("../src/protocol/checksum");
const constants_1 = require("../src/protocol/constants");
const frameCodec_1 = require("../src/wire/frameCodec");
const resyncScanner_1 = require("../src/wire/resyncScanner");
const upgrader_1 = require("../src/wire/upgrader");
const crashDiagnosis_1 = require("../src/recovery/crashDiagnosis");
const sealCommitment_1 = require("../src/recovery/sealCommitment");
const recoveryContinue_1 = require("../src/recovery/recoveryContinue");
const BOOTH = 'BOOTH-PLAZA-N1';
function continuationOptions(scene, overrides) {
    return {
        witness: {
            boothId: BOOTH,
            witnessSeq: crashCutCampaign_1.CRASH_WITNESS_SEQ,
            witnessSerial: overrides?.witnessSerial ?? 'RECOVERY-WITNESS-CRASH-TEST',
            eventTimestampSec: 1_765_372_000,
        },
        newRecords: scene.newRecords,
        newSeal: {
            boothId: BOOTH,
            recordSeq: crashCutCampaign_1.CRASH_NEW_SEAL_SEQ,
            sealSerial: 'SEAL-CRASH-RECOVERY-TEST',
            eventTimestampSec: 1_765_372_100,
        },
        resendQueue: overrides?.resendQueue ?? scene.queueFrames.map((frame) => ({ rawFrame: frame })),
        reconcileWithLedger: true,
    };
}
(0, node_test_1.describe)('掉电崩溃尾部诊断：中段历史坏块与最后有效封口点的严格分界', () => {
    (0, node_test_1.it)('canonical 崩溃现场被分类为中段坏块 + STRONG 封口 S0 + 5 个完整未封口尾帧 + Torn Seal + 脏扇区幽灵', () => {
        const scene = (0, crashCutCampaign_1.buildCrashCutScene)({ seed: crashCutCampaign_1.CRASH_CAMPAIGN_SEED });
        const diag = (0, crashDiagnosis_1.diagnoseCrashTail)(scene.image);
        strict_1.default.equal(diag.lastCommittedSeal?.envelope.record.recordSeq, 126);
        strict_1.default.equal(diag.lastCommittedSeal?.commitment.strength, 'STRONG');
        strict_1.default.equal(diag.lastCommittedSeal?.commitment.valid, true);
        strict_1.default.deepEqual(diag.lastCommittedSeal?.commitment.rejectionReasons, []);
        // 中段局部位翻转坏块在最后封口点之前，且被重同步隔离。
        strict_1.default.equal(diag.counts.historicalCorruptSpans, 1);
        strict_1.default.equal(diag.historicalCorruptSpans[0]?.primaryErrorCode, 'FRAME_PAYLOAD_CRC_MISMATCH');
        strict_1.default.ok(diag.historicalCorruptSpans[0].endOffset <= diag.commitStartOffset);
        // S0 之后严格连续行走确认 5 个完整落盘尾帧。
        strict_1.default.equal(diag.counts.unsealedTailFrames, 5);
        strict_1.default.deepEqual(diag.unsealedTailFrames.map((frame) => frame.record.recordSeq), [127, 128, 129, 130, 131]);
        // 半写封口残尾（Torn Tail）。
        strict_1.default.ok(diag.tornTail !== null);
        strict_1.default.equal(diag.tornTail?.hasStbfSyncMagic, true);
        strict_1.default.equal(diag.tornTail?.faultCode, 'FRAME_PAYLOAD_CRC_MISMATCH');
        // 预分配零区中的旧封口幽灵被累积承诺核验识破。
        strict_1.default.equal(diag.counts.ghostSealsRejected, 1);
        const ghost = diag.residual.stbfFragments.find((fragment) => fragment.offset === scene.offsets.ghost.start);
        strict_1.default.ok(ghost);
        strict_1.default.equal(ghost?.kind, 'GHOST_SEAL_BROKEN_COMMITMENT');
        strict_1.default.equal(ghost?.sealCommitment?.valid, false);
        strict_1.default.ok((ghost?.sealCommitment?.rejectionReasons.length ?? 0) > 0);
        // 被处置区间 = 最后完整尾帧结束到镜像末尾（含 Torn + 零填充 + 脏碎片）。
        strict_1.default.equal(diag.disposedSpan.startOffset, scene.offsets.tail[4].end);
        strict_1.default.equal(diag.disposedSpan.endOffset, scene.image.byteLength);
        strict_1.default.equal(diag.disposedSpan.sha256, (0, checksum_1.sha256Hex)(scene.image, diag.disposedSpan.startOffset, scene.image.byteLength));
        // 封口历史帧清单截止 S0（含 S0），共 125 个可恢复合法帧。
        strict_1.default.equal(diag.sealedHistoryFrames.length, 125);
        strict_1.default.equal(diag.sealedHistoryFrames.at(-1)?.record.recordSeq, 126);
    });
    (0, node_test_1.it)('切点落在半写封口中途时，最后有效封口点仍是 S0 且残尾按截断错误分类', () => {
        const scene = (0, crashCutCampaign_1.buildCrashCutScene)({ seed: crashCutCampaign_1.CRASH_CAMPAIGN_SEED });
        const cut = scene.offsets.tornS1.start + 20;
        const diag = (0, crashDiagnosis_1.diagnoseCrashTail)(scene.image.subarray(0, cut));
        strict_1.default.equal(diag.lastCommittedSeal?.envelope.record.recordSeq, 126);
        strict_1.default.equal(diag.lastCommittedSeal?.commitment.valid, true);
        strict_1.default.equal(diag.unsealedTailFrames.length, 5);
        strict_1.default.ok(diag.tornTail);
        strict_1.default.equal(diag.disposedSpan.endOffset, cut);
    });
});
(0, node_test_1.describe)('带前驱范围承诺的 CHECKPOINT_SEAL 完整性核验', () => {
    (0, node_test_1.it)('承诺摘要绑定范围边界、帧数与逐帧 rawSha 链；篡改承诺摘要即 BROKEN', () => {
        const scene = (0, crashCutCampaign_1.buildCrashCutScene)({ seed: crashCutCampaign_1.CRASH_CAMPAIGN_SEED });
        const diag = (0, crashDiagnosis_1.diagnoseCrashTail)(scene.image);
        const s0Envelope = diag.lastCommittedSeal.envelope;
        const verdict = (0, sealCommitment_1.verifySealFrameCommitment)(scene.image, s0Envelope);
        strict_1.default.equal(verdict.strength, 'STRONG');
        strict_1.default.equal(verdict.valid, true);
        strict_1.default.equal(verdict.recomputedCount, 120);
        // 自包含最小布局：容器头 + 1 个前驱帧 + 强承诺封口；只替换摘要 TLV，
        // 其余范围/计数字段与帧 CRC 全部合法，必须精确命中“摘要不一致”拒绝理由。
        const container = (0, frameCodec_1.encodeContainerHeader)({ containerVersion: 2 });
        const batchRecord = {
            boothId: BOOTH, recordSeq: 1, operation: 'ISSUE_STUB',
            stubSerial: 'STUB-COMMIT-1', eventTimestampSec: 1_765_370_000, seatZone: 'COMMIT-ZONE',
        };
        const batchFrame = (0, frameCodec_1.encodeRecordFrame)(batchRecord, { frameVersion: 2, compress: false });
        const rangeStart = constants_1.SVAR_HEADER_BYTES;
        const sealStart = constants_1.SVAR_HEADER_BYTES + batchFrame.byteLength;
        const goodSealRecord = (0, sealCommitment_1.buildCommittedSealRecord)({
            boothId: BOOTH, recordSeq: 2, sealSerial: 'SEAL-COMMIT-OK', eventTimestampSec: 1_765_370_100,
            rangeStartOffset: rangeStart, rangeEndOffset: sealStart,
            segments: [{ startOffset: rangeStart, endOffset: sealStart, rawBytes: batchFrame }],
        });
        const goodSealFrame = (0, frameCodec_1.encodeRecordFrame)(goodSealRecord, { frameVersion: 2, compress: false });
        const goodSource = Buffer.concat([container, batchFrame, goodSealFrame]);
        const goodVerdict = (0, sealCommitment_1.verifySealFrameCommitment)(goodSource, (0, frameCodec_1.decodeRecordFrameAt)(goodSource, sealStart));
        strict_1.default.equal(goodVerdict.valid, true);
        strict_1.default.equal(goodVerdict.recomputedCount, 1);
        const badRecord = {
            ...goodSealRecord,
            extensions: goodSealRecord.extensions.map((ext) => (ext.tag === constants_1.TLV_TAG_SEAL_COMMITMENT_DIGEST
                ? { tag: ext.tag, data: { kind: 'bytes', value: Buffer.alloc(32, 0x77) } }
                : ext)),
        };
        const badSealFrame = (0, frameCodec_1.encodeRecordFrame)(badRecord, { frameVersion: 2, compress: false });
        const badSource = Buffer.concat([container, batchFrame, badSealFrame]);
        const badEnvelope = (0, frameCodec_1.decodeRecordFrameAt)(badSource, sealStart);
        const badVerdict = (0, sealCommitment_1.verifySealFrameCommitment)(badSource, badEnvelope);
        strict_1.default.equal(badVerdict.valid, false);
        strict_1.default.equal(badVerdict.strength, 'BROKEN');
        strict_1.default.ok(badVerdict.rejectionReasons.some((reason) => reason.includes('累积封口承诺摘要') && reason.includes('不一致')), JSON.stringify(badVerdict.rejectionReasons));
    });
    (0, node_test_1.it)('兼容既有合法归档：无承诺 TLV 的旧式封口降级 LEGACY_COUNT_ONLY 且照常通过', () => {
        const legacyRecords = [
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
        const legacy = (0, frameCodec_1.encodeArchive)(legacyRecords, { containerVersion: 1, frameVersion: 1, compress: false });
        const scan = (0, resyncScanner_1.scanArchiveStream)(legacy, { resyncOnCorruption: false });
        strict_1.default.equal(scan.isClean, true);
        const sealEnv = scan.frames[2];
        const verdict = (0, sealCommitment_1.verifySealFrameCommitment)(legacy, sealEnv);
        strict_1.default.equal(verdict.strength, 'LEGACY_COUNT_ONLY');
        strict_1.default.equal(verdict.valid, true);
        const diag = (0, crashDiagnosis_1.diagnoseCrashTail)(legacy);
        strict_1.default.equal(diag.lastCommittedSeal?.commitment.strength, 'LEGACY_COUNT_ONLY');
        // 旧式归档 + 8 字节半写 STBF 残头仍可安全恢复续写。
        const crashLegacy = Buffer.concat([legacy, Buffer.from([0x53, 0x54, 0x42, 0x46, 0x02, 0x04, 0, 0])]);
        const recovered = (0, recoveryContinue_1.recoverCrashArchive)(crashLegacy, {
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
        strict_1.default.equal(recovered.continuedBuffer.subarray(0, legacy.byteLength).equals(legacy), true);
        strict_1.default.equal(recovered.witness.newSeal?.commitmentValid, true);
        const strictScan = (0, resyncScanner_1.scanArchiveStream)(recovered.continuedBuffer, { resyncOnCorruption: false });
        strict_1.default.equal(strictScan.isClean, true);
        strict_1.default.equal(strictScan.frames.length, 5); // 3 旧帧 + 见证 + 新封口
        const upgraded = (0, upgrader_1.upgradeArchiveToV2)(recovered.continuedBuffer, { allowBypassCorruptSpans: true });
        strict_1.default.equal(upgraded.manifest.logicalEquivalenceVerified, true);
        strict_1.default.equal(upgraded.verifiedOutputScan.frames.length, 5);
        const snap = recovered.reconciliation.snapshot;
        strict_1.default.equal(snap.summary.confirmedDiscountCents, 100);
        strict_1.default.equal(snap.summary.checkpointSealCount, 2);
        strict_1.default.equal(snap.summary.recoveryWitnessFrames, 1);
    });
});
(0, node_test_1.describe)('安全恢复续写与重启重发幂等转正', () => {
    (0, node_test_1.it)('153 个确定性掉电切点（≥100，覆盖四类位置）全部零违例且整套回归 < 5 秒', () => {
        const report = (0, crashCutCampaign_1.runCrashCutCampaign)({ seed: crashCutCampaign_1.CRASH_CAMPAIGN_SEED, minCuts: 120 });
        strict_1.default.ok(report.cutCount >= 100, `切点数量 ${report.cutCount}`);
        for (const category of [
            'TAIL_HEADER_HALF', 'BITSTREAM_ARBITRARY_OFFSET', 'SEAL_MID_WRITE', 'DIRTY_ZERO_SECTOR_BOUNDARY',
        ]) {
            strict_1.default.ok(report.categoryCounts[category] > 0, `缺少覆盖类别 ${category}`);
        }
        strict_1.default.equal(report.allInvariantsHeld, true, JSON.stringify(report.violations.slice(0, 8), null, 2));
        strict_1.default.ok(report.elapsedMs < 5_000, `百切点回归耗时 ${report.elapsedMs}ms 超过 5000ms`);
        strict_1.default.equal(report.upgradeChecks, report.cutCount);
        strict_1.default.equal(report.upgradePassed, report.cutCount);
        // 每个切点的台账金额都收敛到同一期望值。
        strict_1.default.ok(report.cutSummaries.every((summary) => summary.discountCents === 26_677));
        strict_1.default.ok(report.cutSummaries.every((summary) => summary.frozenStubs === 0));
    });
    (0, node_test_1.it)('末位尾帧帧头半截切点：前 4 个尾帧与全部历史字节原样保留，见证摘要可核查，缺失帧队列补写', () => {
        const scene = (0, crashCutCampaign_1.buildCrashCutScene)({ seed: crashCutCampaign_1.CRASH_CAMPAIGN_SEED });
        const cut = scene.offsets.tail[4].start + 12; // 最后一个尾帧 T4 帧头第 12 字节处掉电
        const image = scene.image.subarray(0, cut);
        const result = (0, recoveryContinue_1.recoverAndReconcileCrashArchive)(image, continuationOptions(scene));
        // 最后 S0 之前字节逐字节一致。
        strict_1.default.equal(result.continuedBuffer.subarray(0, scene.offsets.s0.end).equals(image.subarray(0, scene.offsets.s0.end)), true);
        // S0 及其前各已封口帧的偏移/rawSha 在续写扫描中不变。
        const outputByOffset = new Map(result.outputScan.frames.map((frame) => [frame.startOffset, frame]));
        for (const historyFrame of result.diagnosis.sealedHistoryFrames) {
            const out = outputByOffset.get(historyFrame.startOffset);
            strict_1.default.ok(out);
            strict_1.default.equal(out.endOffset, historyFrame.endOffset);
            strict_1.default.equal(out.rawSha256, historyFrame.rawSha256);
        }
        // 见证 TLV 摘要 == 实际处置区间摘要。
        const digestTlv = result.witness.witnessEnvelope?.record.extensions?.find((ext) => ext.tag === constants_1.TLV_TAG_WITNESS_DISPOSED_SHA256 && ext.data.kind === 'bytes');
        strict_1.default.ok(digestTlv && digestTlv.data.kind === 'bytes');
        strict_1.default.equal(Buffer.from(digestTlv.data.value).toString('hex'), (0, checksum_1.sha256Hex)(image, result.diagnosis.intactTailEndOffset, image.byteLength));
        // T0 被截断缺失 → 队列原字节补写；其余 4 帧精确重放。
        strict_1.default.equal(result.witness.resendSummary.missingAppended, 1);
        strict_1.default.equal(result.witness.resendSummary.exact, 4);
        strict_1.default.equal(result.outputScan.frames.length, scene.expectedOutputFrames);
        const summary = result.reconciliation.snapshot.summary;
        strict_1.default.equal(summary.confirmedDiscountCents, scene.expectedDiscountCents);
        strict_1.default.equal(summary.exactWireDuplicates, 5);
        strict_1.default.equal(summary.frozenConflictStubs, 0);
        strict_1.default.equal(summary.confirmedRedeemedStubs, scene.expectedRedeemedStubs);
    });
    (0, node_test_1.it)('重发原字节与跨版本等价记录均幂等转正，不重复累加优惠分值', () => {
        const scene = (0, crashCutCampaign_1.buildCrashCutScene)({ seed: crashCutCampaign_1.CRASH_CAMPAIGN_SEED });
        const equivV1Tail = (0, frameCodec_1.encodeRecordFrame)(scene.queueRecords[1], { frameVersion: 1, compress: false });
        strict_1.default.notEqual((0, checksum_1.sha256Hex)(equivV1Tail), (0, checksum_1.sha256Hex)(scene.queueFrames[1]));
        const result = (0, recoveryContinue_1.recoverAndReconcileCrashArchive)(scene.image, continuationOptions(scene, {
            resendQueue: [
                { rawFrame: scene.queueFrames[0] },
                { rawFrame: equivV1Tail }, // 同逻辑摘要、不同线上字节（v1 未压缩重编码）
                { rawFrame: scene.queueFrames[2] },
                { rawFrame: scene.queueFrames[3] },
                { rawFrame: scene.queueFrames[4] },
            ],
        }));
        strict_1.default.deepEqual(result.resendDecisions.map((decision) => decision.match), ['EXACT_ON_DISK', 'EQUIV_ON_DISK', 'EXACT_ON_DISK', 'EXACT_ON_DISK', 'EXACT_ON_DISK']);
        const summary = result.reconciliation.snapshot.summary;
        strict_1.default.equal(summary.exactWireDuplicates, 4);
        strict_1.default.equal(summary.crossVersionEquivDuplicates, 1);
        strict_1.default.equal(summary.confirmedDiscountCents, 26_677);
        strict_1.default.equal(summary.frozenConflictStubs, 0);
        strict_1.default.equal(summary.conflictingPayloadDuplicates, 0);
    });
    (0, node_test_1.it)('唯独同序号尾帧逻辑摘要被篡改的重发立即置 FROZEN_CONFLICT，且不污染新封口批次', () => {
        const scene = (0, crashCutCampaign_1.buildCrashCutScene)({ seed: crashCutCampaign_1.CRASH_CAMPAIGN_SEED });
        const tamperedRedeem = (0, frameCodec_1.encodeRecordFrame)({
            boothId: BOOTH, recordSeq: 128, operation: 'REDEEM_PERK',
            stubSerial: 'STUB-CRASH-T0', eventTimestampSec: 1_765_371_100,
            perkCode: 'PERK-TAIL-500', discountCents: 9_999,
        }, { frameVersion: 2, compress: true });
        const result = (0, recoveryContinue_1.recoverAndReconcileCrashArchive)(scene.image, continuationOptions(scene, {
            resendQueue: [
                { rawFrame: scene.queueFrames[0] },
                { rawFrame: tamperedRedeem },
                { rawFrame: scene.queueFrames[2] },
                { rawFrame: scene.queueFrames[3] },
                { rawFrame: scene.queueFrames[4] },
            ],
        }));
        strict_1.default.equal(result.conflictDetected, true);
        strict_1.default.deepEqual(result.conflictSeqKeys, [`${BOOTH}#128`]);
        const conflictDecision = result.resendDecisions[1];
        strict_1.default.equal(conflictDecision.match, 'CONFLICT_TAMPER');
        strict_1.default.equal(conflictDecision.action, 'FREEZE_CONFLICT');
        // 篡改帧未被写入续写归档，新封口承诺仍有效。
        strict_1.default.equal(result.witness.newSeal?.commitmentValid, true);
        strict_1.default.equal(result.continuedBuffer.includes(tamperedRedeem), false);
        const snapshot = result.reconciliation.snapshot;
        const frozenT0 = snapshot.stubs.find((stub) => stub.stubSerial === 'STUB-CRASH-T0');
        strict_1.default.equal(frozenT0.status, 'FROZEN_CONFLICT');
        strict_1.default.match(frozenT0.frozenConflictReason ?? '', /128/);
        strict_1.default.equal(snapshot.summary.frozenConflictStubs, 1);
        strict_1.default.equal(snapshot.summary.conflictingPayloadDuplicates, 1);
        // 被冻结票根的 500 分不再计入已确认金额，篡改的 9999 进入冻结金额。
        strict_1.default.equal(snapshot.summary.confirmedDiscountCents, 26_177);
        strict_1.default.equal(snapshot.summary.frozenConflictCents, 9_999);
    });
    (0, node_test_1.it)('续写产物可被标准扫描、台账核对与 upgradeArchiveToV2 无损消费', () => {
        const scene = (0, crashCutCampaign_1.buildCrashCutScene)({ seed: crashCutCampaign_1.CRASH_CAMPAIGN_SEED });
        const result = (0, recoveryContinue_1.recoverAndReconcileCrashArchive)(scene.image, continuationOptions(scene));
        const standardScan = (0, resyncScanner_1.scanArchiveStream)(result.continuedBuffer, { resyncOnCorruption: true });
        strict_1.default.equal(standardScan.frames.length, scene.expectedOutputFrames);
        strict_1.default.equal(standardScan.resyncCount, 1); // 仅保留的中段历史坏块触发一次重同步
        const upgraded = (0, upgrader_1.upgradeArchiveToV2)(result.continuedBuffer, {
            allowBypassCorruptSpans: true, attachProvenanceTlv: true,
        });
        strict_1.default.equal(upgraded.manifest.logicalEquivalenceVerified, true);
        strict_1.default.equal(upgraded.verifiedOutputScan.isClean, true);
        strict_1.default.equal(upgraded.verifiedOutputScan.frames.length, scene.expectedOutputFrames);
        for (let i = 0; i < standardScan.frames.length; i += 1) {
            strict_1.default.equal(upgraded.verifiedOutputScan.frames[i].logicalDigest, standardScan.frames[i].logicalDigest);
        }
        const witnessInUpgrade = upgraded.verifiedOutputScan.frames.some((frame) => frame.record.operation === 'RECOVERY_WITNESS');
        strict_1.default.equal(witnessInUpgrade, true);
        const newSealInUpgrade = upgraded.verifiedOutputScan.frames.some((frame) => frame.record.recordSeq === crashCutCampaign_1.CRASH_NEW_SEAL_SEQ
            && frame.record.extensions?.some((ext) => ext.tag === 0x23));
        strict_1.default.equal(newSealInUpgrade, true);
    });
});
(0, node_test_1.describe)('崩溃恢复终端编排入口', () => {
    (0, node_test_1.it)('crash-campaign CLI 以固定种子完成百切点回归并返回 0', () => {
        const code = (0, main_1.runCli)(['crash-campaign', '--seed', String(crashCutCampaign_1.CRASH_CAMPAIGN_SEED), '--min-cuts', '100', '--no-upgrade']);
        strict_1.default.equal(code, 0);
    });
    (0, node_test_1.it)('crash-diagnose / crash-recover CLI 对合成崩溃文件产出可升级续写归档', () => {
        const workDir = (0, node_fs_1.mkdtempSync)((0, node_path_1.join)((0, node_os_1.tmpdir)(), 'stubvault-crash-cli-'));
        try {
            const scene = (0, crashCutCampaign_1.buildCrashCutScene)({ seed: crashCutCampaign_1.CRASH_CAMPAIGN_SEED });
            const inputPath = (0, node_path_1.join)(workDir, 'crash.svar');
            const outputPath = (0, node_path_1.join)(workDir, 'recovered.svar');
            (0, node_fs_1.writeFileSync)(inputPath, scene.image);
            const diagnoseCode = (0, main_1.runCli)(['crash-diagnose', '--input', inputPath]);
            strict_1.default.equal(diagnoseCode, 0);
            const recoverCode = (0, main_1.runCli)(['crash-recover', '--input', inputPath, '--output', outputPath]);
            strict_1.default.equal(recoverCode, 0);
            const recoveredBytes = (0, node_fs_1.readFileSync)(outputPath);
            const scan = (0, resyncScanner_1.scanArchiveStream)(recoveredBytes, { resyncOnCorruption: true });
            strict_1.default.ok(scan.frames.length >= scene.expectedOutputFrames - scene.queueFrames.length + 1);
            const upgraded = (0, upgrader_1.upgradeArchiveToV2)(recoveredBytes, { allowBypassCorruptSpans: true });
            strict_1.default.equal(upgraded.manifest.logicalEquivalenceVerified, true);
            // 诊断命令对不存在的输入返回用法错误码。
            strict_1.default.equal((0, main_1.runCli)(['crash-diagnose']), 2);
        }
        finally {
            (0, node_fs_1.rmSync)(workDir, { recursive: true, force: true });
        }
    });
    (0, node_test_1.it)('封口承诺核验对畸形输入不抛出未捕获异常之外的错误（WireCodecError 可被诊断收敛）', () => {
        strict_1.default.throws(() => (0, frameCodec_1.encodeRecordFrame)({
            boothId: 'X', recordSeq: 1, operation: 'CHECKPOINT_SEAL',
            stubSerial: 'S', eventTimestampSec: 1, sealedCount: 0,
        }), (err) => err instanceof constants_1.WireCodecError && err.code === 'PAYLOAD_DOMAIN_CONSTRAINT');
    });
});
