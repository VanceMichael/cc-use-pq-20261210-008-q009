import { readFileSync, writeFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { buildCraftedFrameWithValidCrcs, runAdversarialCampaign } from '../adversarial/fuzzCampaign';
import { runCrashCutCampaign } from '../adversarial/crashCutCampaign';
import { StubRecord } from '../protocol/constants';
import { EvidenceLedger, reconcileScannedFrames } from '../reconcile/evidenceLedger';
import { diagnoseCrashTail } from '../recovery/crashDiagnosis';
import { recoverCrashArchive } from '../recovery/recoveryContinue';
import { encodeArchive, encodeRecordFrame } from '../wire/frameCodec';
import { scanArchiveStream } from '../wire/resyncScanner';
import { upgradeArchiveToV2 } from '../wire/upgrader';

interface SpoolFixtureFile {
  readonly venueMeta: { readonly venueEpoch: number; readonly createdAtSec: number; readonly description: string };
  readonly primaryV1Records: readonly StubRecord[];
  readonly corruptSpliceScenario: { readonly injectedAsciiGarbage: string; readonly trailingV2Records: readonly StubRecord[] };
  readonly tamperConflictRecords: readonly StubRecord[];
  readonly expectedAssertions: {
    readonly recoveredFrameCountAfterSplice: number;
    readonly expectedConfirmedDiscountCentsBeforeTamper: number;
    readonly expectedConfirmedDiscountCentsAfterTamper: number;
    readonly fuzzSeed: number;
    readonly fuzzIterations: number;
  };
}

function readFlagValue(args: readonly string[], flag: string): string | undefined {
  const idx = args.indexOf(flag);
  return idx === -1 || idx + 1 >= args.length ? undefined : args[idx + 1];
}

function runFixtureVerify(args: readonly string[]): number {
  const fixtureRel = readFlagValue(args, '--fixture');
  if (!fixtureRel) {
    process.stderr.write('缺少 --fixture <path> 参数\n');
    return 2;
  }
  const fixture = JSON.parse(readFileSync(resolve(process.cwd(), fixtureRel), 'utf8')) as SpoolFixtureFile;
  const v1Archive = encodeArchive(fixture.primaryV1Records, {
    containerVersion: 1, frameVersion: 1, compress: false,
    venueEpoch: fixture.venueMeta.venueEpoch, createdAtSec: fixture.venueMeta.createdAtSec,
  });

  const garbageAscii = Buffer.from(fixture.corruptSpliceScenario.injectedAsciiGarbage, 'utf8');
  const decoyCrcHeader = buildCraftedFrameWithValidCrcs(Buffer.from('corrupt-inner-body', 'utf8'), {
    frameVersion: 2, compressed: false, declaredCompressedLength: 18, declaredUncompressedLength: 18,
  });
  decoyCrcHeader[decoyCrcHeader.byteLength - 2] ^= 0xff;

  const trailingFrames = fixture.corruptSpliceScenario.trailingV2Records.map((rec) =>
    encodeRecordFrame(rec, { frameVersion: 2, compress: true }),
  );
  const splicedStream = Buffer.concat([v1Archive, garbageAscii, decoyCrcHeader, ...trailingFrames]);
  const splicedScan = scanArchiveStream(splicedStream, { resyncOnCorruption: true });

  if (splicedScan.frames.length !== fixture.expectedAssertions.recoveredFrameCountAfterSplice || splicedScan.resyncCount < 1) {
    process.stderr.write(`重同步恢复帧数不符合预期: ${splicedScan.frames.length}\n`);
    return 1;
  }

  const upgradeOutcome = upgradeArchiveToV2(splicedStream, { allowBypassCorruptSpans: true, attachProvenanceTlv: true });
  if (!upgradeOutcome.manifest.logicalEquivalenceVerified || upgradeOutcome.manifest.bypassedSpans.length < 1) {
    process.stderr.write('v1->v2 离线格式升级逻辑等价校验未通过\n');
    return 1;
  }

  const ledger = new EvidenceLedger();
  ledger.ingestScanResult(splicedScan, 'raw-spliced-spool');
  ledger.ingestScanResult(splicedScan, 'exact-replay-spool');
  const preTamperSnap = ledger.ingestScanResult(upgradeOutcome.verifiedOutputScan, 'upgraded-v2-spool');

  const expectedExactDups =
    splicedScan.frames.length + fixture.corruptSpliceScenario.trailingV2Records.length;
  if (
    preTamperSnap.summary.confirmedDiscountCents !== fixture.expectedAssertions.expectedConfirmedDiscountCentsBeforeTamper ||
    preTamperSnap.summary.exactWireDuplicates !== expectedExactDups ||
    preTamperSnap.summary.crossVersionEquivDuplicates !== fixture.primaryV1Records.length
  ) {
    process.stderr.write('跨版本重复收录与优惠核对金额不符合预期\n');
    return 1;
  }

  const tamperArchive = encodeArchive(fixture.tamperConflictRecords, { containerVersion: 2, frameVersion: 2, compress: true });
  const tamperScan = scanArchiveStream(tamperArchive, { resyncOnCorruption: false });
  const finalSnap = ledger.ingestScanResult(tamperScan, 'tampered-late-spool');

  if (
    finalSnap.summary.confirmedDiscountCents !== fixture.expectedAssertions.expectedConfirmedDiscountCentsAfterTamper ||
    finalSnap.summary.frozenConflictStubs < 1 ||
    finalSnap.summary.unissuedStubAnomalies < 1
  ) {
    process.stderr.write('篡改载荷冲突冻结或未发放票根拦截结果不符合预期\n');
    return 1;
  }

  const fuzzReport = runAdversarialCampaign({
    seed: fixture.expectedAssertions.fuzzSeed,
    iterations: fixture.expectedAssertions.fuzzIterations,
    corpusRecords: fixture.primaryV1Records,
  });
  if (!fuzzReport.allInvariantsHeld) {
    process.stderr.write(`确定性对抗回归出现违例: ${JSON.stringify(fuzzReport.violations)}\n`);
    return 1;
  }

  process.stdout.write(`${JSON.stringify({
    status: 'verified',
    recoveredFrames: splicedScan.frames.length,
    resyncRecoveries: splicedScan.resyncCount,
    decoysRejected: splicedScan.decoyCandidatesRejected,
    upgradedV1Frames: upgradeOutcome.manifest.v1FramesUpgraded,
    bypassedCorruptBytes: upgradeOutcome.manifest.totalBypassedBytes,
    ledgerSummary: finalSnap.summary,
    fuzzCampaign: {
      seed: fuzzReport.seed,
      iterations: fuzzReport.iterations,
      sentinelChecksPassed: fuzzReport.sentinelChecksPassed,
      allInvariantsHeld: fuzzReport.allInvariantsHeld,
    },
  }, null, 2)}\n`);
  return 0;
}

function runInspect(args: readonly string[]): number {
  const inputRel = readFlagValue(args, '--input');
  if (!inputRel) {
    process.stderr.write('缺少 --input <archive.svar> 参数\n');
    return 2;
  }
  const raw = readFileSync(resolve(process.cwd(), inputRel));
  const scan = scanArchiveStream(raw, { resyncOnCorruption: !args.includes('--no-resync') });
  const ledger = reconcileScannedFrames(scan, inputRel);
  process.stdout.write(`${JSON.stringify({
    archiveSha256: scan.archiveSha256, totalBytes: scan.totalBytes, isClean: scan.isClean,
    frameCount: scan.frames.length, resyncCount: scan.resyncCount,
    corruptSpans: scan.corruptSpans, reconciliation: ledger.summary,
  }, null, 2)}\n`);
  return 0;
}

function runUpgrade(args: readonly string[]): number {
  const inputRel = readFlagValue(args, '--input');
  const outputRel = readFlagValue(args, '--output');
  if (!inputRel || !outputRel) {
    process.stderr.write('用法: upgrade --input <src.svar> --output <dst.svar>\n');
    return 2;
  }
  const raw = readFileSync(resolve(process.cwd(), inputRel));
  const outcome = upgradeArchiveToV2(raw, { allowBypassCorruptSpans: true });
  writeFileSync(resolve(process.cwd(), outputRel), outcome.upgradedBuffer);
  process.stdout.write(`${JSON.stringify(outcome.manifest, null, 2)}\n`);
  return 0;
}

function runFuzzCheck(args: readonly string[]): number {
  const seed = Number.parseInt(readFlagValue(args, '--seed') ?? '20261210', 10);
  const iterations = Number.parseInt(readFlagValue(args, '--iterations') ?? '60', 10);
  if (!Number.isInteger(seed) || !Number.isInteger(iterations) || iterations < 1) {
    process.stderr.write('种子与迭代次数必须为有效整数\n');
    return 2;
  }
  const report = runAdversarialCampaign({ seed, iterations });
  process.stdout.write(`${JSON.stringify(report, null, 2)}\n`);
  return report.allInvariantsHeld ? 0 : 1;
}

function runCrashDiagnose(args: readonly string[]): number {
  const inputRel = readFlagValue(args, '--input');
  if (!inputRel) {
    process.stderr.write('缺少 --input <archive.svar> 参数\n');
    return 2;
  }
  const raw = readFileSync(resolve(process.cwd(), inputRel));
  const diagnosis = diagnoseCrashTail(raw);
  process.stdout.write(`${JSON.stringify({
    schema: diagnosis.schema,
    archiveSha256: diagnosis.archiveSha256,
    totalBytes: diagnosis.totalBytes,
    lastCommittedSeal: diagnosis.lastCommittedSeal
      ? {
          boothId: diagnosis.lastCommittedSeal.envelope.record.boothId,
          recordSeq: diagnosis.lastCommittedSeal.envelope.record.recordSeq,
          startOffset: diagnosis.commitStartOffset,
          endOffset: diagnosis.commitEndOffset,
          strength: diagnosis.lastCommittedSeal.commitment.strength,
          valid: diagnosis.lastCommittedSeal.commitment.valid,
          rejectionReasons: diagnosis.lastCommittedSeal.commitment.rejectionReasons,
        }
      : null,
    safePrefixEndOffset: diagnosis.safePrefixEndOffset,
    counts: diagnosis.counts,
    historicalCorruptSpans: diagnosis.historicalCorruptSpans,
    unsealedTailFrames: diagnosis.unsealedTailFrames.map((frame) => ({
      boothId: frame.record.boothId, recordSeq: frame.record.recordSeq,
      operation: frame.record.operation, startOffset: frame.startOffset, endOffset: frame.endOffset,
      rawSha256: frame.rawSha256,
    })),
    tornTail: diagnosis.tornTail,
    disposedSpan: diagnosis.disposedSpan,
    residualFragments: diagnosis.residual.stbfFragments.map((fragment) => ({
      offset: fragment.offset, kind: fragment.kind, errorCode: fragment.errorCode,
      message: fragment.message, fragmentEndOffset: fragment.fragmentEndOffset,
      sealValid: fragment.sealCommitment?.valid ?? null,
      sealStrength: fragment.sealCommitment?.strength ?? null,
    })),
    zeroFillRuns: diagnosis.residual.zeroFillRuns,
  }, null, 2)}\n`);
  return diagnosis.lastCommittedSeal && diagnosis.lastCommittedSeal.commitment.valid ? 0 : 1;
}

function runCrashCampaign(args: readonly string[]): number {
  const seed = Number.parseInt(readFlagValue(args, '--seed') ?? '20261210', 10);
  const minCuts = Number.parseInt(readFlagValue(args, '--min-cuts') ?? '120', 10);
  const verifyUpgrade = !args.includes('--no-upgrade');
  if (!Number.isInteger(seed) || !Number.isInteger(minCuts) || minCuts < 100) {
    process.stderr.write('种子与切点数量（>=100）必须为有效整数\n');
    return 2;
  }
  const report = runCrashCutCampaign({ seed, minCuts, verifyUpgrade });
  process.stdout.write(`${JSON.stringify({
    seed: report.seed,
    cutCount: report.cutCount,
    categoryCounts: report.categoryCounts,
    sceneBytes: report.sceneBytes,
    elapsedMs: Number(report.elapsedMs.toFixed(2)),
    timeLimitMs: report.timeLimitMs,
    withinTimeBudget: report.withinTimeBudget,
    upgradeChecks: report.upgradeChecks,
    upgradePassed: report.upgradePassed,
    allInvariantsHeld: report.allInvariantsHeld,
    violations: report.violations.slice(0, 20),
  }, null, 2)}\n`);
  return report.allInvariantsHeld ? 0 : 1;
}

function runCrashRecover(args: readonly string[]): number {
  const inputRel = readFlagValue(args, '--input');
  const outputRel = readFlagValue(args, '--output');
  if (!inputRel || !outputRel) {
    process.stderr.write('用法: crash-recover --input <crash.svar> --output <recovered.svar>\n');
    return 2;
  }
  const raw = readFileSync(resolve(process.cwd(), inputRel));
  const diagnosis = diagnoseCrashTail(raw);
  const booth = diagnosis.lastCommittedSeal?.envelope.record.boothId
    ?? diagnosis.sealedHistoryFrames[0]?.record.boothId
    ?? 'BOOTH-CLI-RECOVER';
  const maxSeq = diagnosis.scan.frames
    .filter((frame) => frame.record.boothId === booth)
    .reduce((max, frame) => Math.max(max, frame.record.recordSeq), 0);
  const recovery = recoverCrashArchive(raw, {
    witness: {
      boothId: booth,
      witnessSeq: maxSeq + 1,
      witnessSerial: 'RECOVERY-WITNESS-CLI-0001',
      eventTimestampSec: Math.floor(Date.now() / 1000),
    },
    newSeal: {
      boothId: booth,
      recordSeq: maxSeq + 2,
      sealSerial: `SEAL-CLI-RECOVERY-${maxSeq + 2}`,
      eventTimestampSec: Math.floor(Date.now() / 1000),
    },
    reconcileWithLedger: true,
  });
  writeFileSync(resolve(process.cwd(), outputRel), recovery.continuedBuffer);
  process.stdout.write(`${JSON.stringify({
    status: recovery.conflictDetected ? 'recovered-with-conflicts' : 'recovered',
    inputBytes: raw.byteLength,
    outputBytes: recovery.continuedBuffer.byteLength,
    commitPoint: diagnosis.lastCommittedSeal
      ? { recordSeq: diagnosis.lastCommittedSeal.envelope.record.recordSeq, endOffset: diagnosis.commitEndOffset, strength: diagnosis.lastCommittedSeal.commitment.strength }
      : null,
    disposedSpan: recovery.witness.disposedSpan,
    witness: { offset: recovery.witness.frameOffset, sha256: recovery.witness.frameRawSha256, planDigest: recovery.witness.planDigest },
    resendSummary: recovery.witness.resendSummary,
    conflictDetected: recovery.conflictDetected,
    outputFrames: recovery.outputScan.frames.length,
    newSeal: recovery.witness.newSeal,
    ledgerSummary: recovery.reconciliation?.snapshot.summary ?? null,
  }, null, 2)}\n`);
  return recovery.conflictDetected ? 3 : 0;
}

export function runCli(argv: readonly string[]): number {
  const [subcommand, ...rest] = argv;
  switch (subcommand) {
    case 'fixture-verify': return runFixtureVerify(rest);
    case 'inspect': return runInspect(rest);
    case 'upgrade': return runUpgrade(rest);
    case 'fuzz-check': return runFuzzCheck(rest);
    case 'crash-diagnose': return runCrashDiagnose(rest);
    case 'crash-campaign': return runCrashCampaign(rest);
    case 'crash-recover': return runCrashRecover(rest);
    default:
      process.stderr.write('可用子命令: fixture-verify | inspect | upgrade | fuzz-check | crash-diagnose | crash-campaign | crash-recover\n');
      return 2;
  }
}

if (require.main === module) {
  process.exitCode = runCli(process.argv.slice(2));
}
