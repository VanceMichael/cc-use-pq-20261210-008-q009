import assert from 'node:assert/strict';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { describe, it } from 'node:test';
import {
  DeterministicPrng,
  encodeArchive,
  runAdversarialCampaign,
  scanArchiveStream,
  StubRecord,
} from '../src/index';
import { runCli } from '../src/cli/main';

describe('固定种子确定性对抗 Fuzz 回归与终端编排入口联合验收', () => {
  it('相同种子下伪随机序列完全可复现，不同种子产生独立对抗字节分布', () => {
    const rngA = new DeterministicPrng(20261210);
    const rngB = new DeterministicPrng(20261210);
    const rngC = new DeterministicPrng(20261211);

    const seqA = Array.from({ length: 12 }, () => rngA.nextUint32());
    const seqB = Array.from({ length: 12 }, () => rngB.nextUint32());
    const seqC = Array.from({ length: 12 }, () => rngC.nextUint32());

    assert.deepEqual(seqA, seqB);
    assert.notDeepEqual(seqA, seqC);
    assert.deepEqual(rngA.nextBytes(19), rngB.nextBytes(19));
  });

  it('在 72 轮多向量对抗变异下严守零未捕获异常、内存有界与尾随哨兵帧 100% 恢复不变量', () => {
    const report = runAdversarialCampaign({
      seed: 0x20261210,
      iterations: 72,
    });

    assert.equal(report.allInvariantsHeld, true, JSON.stringify(report.violations));
    assert.equal(report.violations.length, 0);
    assert.equal(report.vectorCounts.HEADER_LENGTH_BOMB, 12);
    assert.equal(report.vectorCounts.BITSTREAM_BACKREF_OOB, 12);
    assert.equal(report.vectorCounts.DECOY_STBF_GARBAGE_SPLICE, 12);
    assert.equal(report.vectorCounts.CONTAINER_AND_PAYLOAD_BITFLIP, 12);
    assert.equal(report.vectorCounts.MID_FRAME_TRUNCATION, 12);
    assert.equal(report.vectorCounts.DUPLICATE_AND_TAMPER_INJECTION, 12);
    assert.equal(report.sentinelChecksAttempted, 60);
    assert.equal(report.sentinelChecksPassed, 60);
    assert.ok(report.totalResyncRecoveries >= 48);
    assert.ok(report.totalDecoysRejected >= 24);
  });

  it('通过终端入口完成合成夹具全链路校验、离线文件升级与检查命令闭环', () => {
    const fixturePath = resolve(__dirname, '../../fixtures/community-evening-spool.json');
    const verifyCode = runCli(['fixture-verify', '--fixture', fixturePath]);
    assert.equal(verifyCode, 0);

    const fuzzCode = runCli(['fuzz-check', '--seed', '908070', '--iterations', '24']);
    assert.equal(fuzzCode, 0);

    const workDir = mkdtempSync(join(tmpdir(), 'stubvault-cli-'));
    try {
      const records: readonly StubRecord[] = [
        {
          boothId: 'BOOTH-CLI-01',
          recordSeq: 1,
          operation: 'ISSUE_STUB',
          stubSerial: 'STUB-CLI-701',
          eventTimestampSec: 1_765_371_000,
          seatZone: 'CLI-ZONE-A',
        },
        {
          boothId: 'BOOTH-CLI-01',
          recordSeq: 2,
          operation: 'REDEEM_PERK',
          stubSerial: 'STUB-CLI-701',
          eventTimestampSec: 1_765_371_300,
          perkCode: 'PERK-CLI-900',
          discountCents: 900,
        },
      ];
      const v1Path = join(workDir, 'legacy-v1.svar');
      const v2Path = join(workDir, 'upgraded-v2.svar');
      const v1Bytes = encodeArchive(records, { containerVersion: 1, frameVersion: 1, compress: false });
      writeFileSync(v1Path, Buffer.concat([v1Bytes, Buffer.from('TAIL_CORRUPT_NOISE', 'utf8')]));

      assert.equal(runCli(['upgrade', '--input', v1Path, '--output', v2Path]), 0);
      assert.equal(runCli(['inspect', '--input', v2Path]), 0);

      const upgradedScan = scanArchiveStream(readFileSync(v2Path), { resyncOnCorruption: false });
      assert.equal(upgradedScan.isClean, true);
      assert.equal(upgradedScan.frames.length, 2);
      assert.equal(upgradedScan.containerHeader?.containerVersion, 2);
    } finally {
      rmSync(workDir, { recursive: true, force: true });
    }
  });
});
