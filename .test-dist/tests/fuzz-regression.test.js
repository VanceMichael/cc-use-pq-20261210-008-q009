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
const index_1 = require("../src/index");
const main_1 = require("../src/cli/main");
(0, node_test_1.describe)('固定种子确定性对抗 Fuzz 回归与终端编排入口联合验收', () => {
    (0, node_test_1.it)('相同种子下伪随机序列完全可复现，不同种子产生独立对抗字节分布', () => {
        const rngA = new index_1.DeterministicPrng(20261210);
        const rngB = new index_1.DeterministicPrng(20261210);
        const rngC = new index_1.DeterministicPrng(20261211);
        const seqA = Array.from({ length: 12 }, () => rngA.nextUint32());
        const seqB = Array.from({ length: 12 }, () => rngB.nextUint32());
        const seqC = Array.from({ length: 12 }, () => rngC.nextUint32());
        strict_1.default.deepEqual(seqA, seqB);
        strict_1.default.notDeepEqual(seqA, seqC);
        strict_1.default.deepEqual(rngA.nextBytes(19), rngB.nextBytes(19));
    });
    (0, node_test_1.it)('在 72 轮多向量对抗变异下严守零未捕获异常、内存有界与尾随哨兵帧 100% 恢复不变量', () => {
        const report = (0, index_1.runAdversarialCampaign)({
            seed: 0x20261210,
            iterations: 72,
        });
        strict_1.default.equal(report.allInvariantsHeld, true, JSON.stringify(report.violations));
        strict_1.default.equal(report.violations.length, 0);
        strict_1.default.equal(report.vectorCounts.HEADER_LENGTH_BOMB, 12);
        strict_1.default.equal(report.vectorCounts.BITSTREAM_BACKREF_OOB, 12);
        strict_1.default.equal(report.vectorCounts.DECOY_STBF_GARBAGE_SPLICE, 12);
        strict_1.default.equal(report.vectorCounts.CONTAINER_AND_PAYLOAD_BITFLIP, 12);
        strict_1.default.equal(report.vectorCounts.MID_FRAME_TRUNCATION, 12);
        strict_1.default.equal(report.vectorCounts.DUPLICATE_AND_TAMPER_INJECTION, 12);
        strict_1.default.equal(report.sentinelChecksAttempted, 60);
        strict_1.default.equal(report.sentinelChecksPassed, 60);
        strict_1.default.ok(report.totalResyncRecoveries >= 48);
        strict_1.default.ok(report.totalDecoysRejected >= 24);
    });
    (0, node_test_1.it)('通过终端入口完成合成夹具全链路校验、离线文件升级与检查命令闭环', () => {
        const fixturePath = (0, node_path_1.resolve)(__dirname, '../../fixtures/community-evening-spool.json');
        const verifyCode = (0, main_1.runCli)(['fixture-verify', '--fixture', fixturePath]);
        strict_1.default.equal(verifyCode, 0);
        const fuzzCode = (0, main_1.runCli)(['fuzz-check', '--seed', '908070', '--iterations', '24']);
        strict_1.default.equal(fuzzCode, 0);
        const workDir = (0, node_fs_1.mkdtempSync)((0, node_path_1.join)((0, node_os_1.tmpdir)(), 'stubvault-cli-'));
        try {
            const records = [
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
            const v1Path = (0, node_path_1.join)(workDir, 'legacy-v1.svar');
            const v2Path = (0, node_path_1.join)(workDir, 'upgraded-v2.svar');
            const v1Bytes = (0, index_1.encodeArchive)(records, { containerVersion: 1, frameVersion: 1, compress: false });
            (0, node_fs_1.writeFileSync)(v1Path, Buffer.concat([v1Bytes, Buffer.from('TAIL_CORRUPT_NOISE', 'utf8')]));
            strict_1.default.equal((0, main_1.runCli)(['upgrade', '--input', v1Path, '--output', v2Path]), 0);
            strict_1.default.equal((0, main_1.runCli)(['inspect', '--input', v2Path]), 0);
            const upgradedScan = (0, index_1.scanArchiveStream)((0, node_fs_1.readFileSync)(v2Path), { resyncOnCorruption: false });
            strict_1.default.equal(upgradedScan.isClean, true);
            strict_1.default.equal(upgradedScan.frames.length, 2);
            strict_1.default.equal(upgradedScan.containerHeader?.containerVersion, 2);
        }
        finally {
            (0, node_fs_1.rmSync)(workDir, { recursive: true, force: true });
        }
    });
});
