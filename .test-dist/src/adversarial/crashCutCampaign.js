"use strict";
Object.defineProperty(exports, "__esModule", { value: true });
exports.CRASH_TIME_LIMIT_MS = exports.CRASH_SECTOR_BYTES = exports.CRASH_TAIL_FRAMES = exports.CRASH_BATCH_FRAMES = exports.CRASH_NEW_SEAL_SEQ = exports.CRASH_WITNESS_SEQ = exports.CRASH_S0_SEQ = exports.CRASH_BOOTH = exports.CRASH_CAMPAIGN_SEED = void 0;
exports.buildCrashCutScene = buildCrashCutScene;
exports.runCrashCutCampaign = runCrashCutCampaign;
const node_perf_hooks_1 = require("node:perf_hooks");
const constants_1 = require("../protocol/constants");
const checksum_1 = require("../protocol/checksum");
const frameCodec_1 = require("../wire/frameCodec");
const upgrader_1 = require("../wire/upgrader");
const fuzzCampaign_1 = require("./fuzzCampaign");
const sealCommitment_1 = require("../recovery/sealCommitment");
const recoveryContinue_1 = require("../recovery/recoveryContinue");
/**
 * 确定性掉电截断百切点回归场景。
 *
 *  canonical 崩溃镜像布局：
 *  [SVAR 容器头]
 *  [上半场历史帧 seq1..3] [中段局部位翻转坏帧 seq4（CRC 失效，字节原样保留）] [seq5 订正]
 *  [坏块之后 120 帧有效批次 seq6..125]
 *  [强前驱范围承诺封口 S0 seq126]                       <- 最后有效封口提交点
 *  [未封口完整尾帧 T0..T4 seq127..131]
 *  [掉电时半写的新封口 S1 残帧（Torn Seal）]
 *  [预分配零填充扇区 + 偶发 STBF 脏魔数 + 旧封口幽灵碎片 G]
 *
 * 随后以固定种子生成 ≥100 个截断切点，覆盖帧头半截、压缩比特流任意字节相位、
 * 封口帧中途与脏零扇区边界；每个切点独立执行诊断 → 安全续写 → 台账重发对账
 * → upgradeArchiveToV2 消费核验，并断言已封口历史零丢失、金额/票数精确收敛。
 */
exports.CRASH_CAMPAIGN_SEED = 20261210;
exports.CRASH_BOOTH = 'BOOTH-PLAZA-N1';
exports.CRASH_S0_SEQ = 126;
exports.CRASH_WITNESS_SEQ = 199;
exports.CRASH_NEW_SEAL_SEQ = 204;
exports.CRASH_BATCH_FRAMES = 120;
exports.CRASH_TAIL_FRAMES = 5;
exports.CRASH_SECTOR_BYTES = 512;
exports.CRASH_TIME_LIMIT_MS = 5_000;
class LayoutBuilder {
    chunks = [];
    offset;
    ranges = new Map();
    constructor(containerHeader) {
        this.chunks.push(containerHeader);
        this.offset = containerHeader.byteLength;
    }
    add(key, chunk) {
        const bytes = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
        const start = this.offset;
        const end = start + bytes.byteLength;
        this.chunks.push(bytes);
        this.offset = end;
        this.ranges.set(key, { start, end });
        return { start, end };
    }
    concat() {
        return Buffer.concat(this.chunks);
    }
}
function buildEarlyRecords() {
    return [
        {
            boothId: exports.CRASH_BOOTH, recordSeq: 1, operation: 'ISSUE_STUB',
            stubSerial: 'STUB-CRASH-A00', eventTimestampSec: 1_765_368_120,
            seatZone: 'PLAZA-NORTH-A', noteText: '夜间广场服务台首轮领票',
        },
        {
            boothId: exports.CRASH_BOOTH, recordSeq: 2, operation: 'REDEEM_PERK',
            stubSerial: 'STUB-CRASH-A00', eventTimestampSec: 1_765_368_950,
            perkCode: 'PERK-TEA-1000', discountCents: 1000,
        },
        {
            boothId: exports.CRASH_BOOTH, recordSeq: 3, operation: 'ISSUE_STUB',
            stubSerial: 'STUB-CRASH-A01', eventTimestampSec: 1_765_368_200,
            seatZone: 'PLAZA-NORTH-B',
        },
        {
            boothId: exports.CRASH_BOOTH, recordSeq: 4, operation: 'REDEEM_PERK',
            stubSerial: 'STUB-CRASH-A01', eventTimestampSec: 1_765_369_100,
            perkCode: 'PERK-NOODLE-2000', discountCents: 2000,
        },
        {
            boothId: exports.CRASH_BOOTH, recordSeq: 5, operation: 'AMEND_NOTE',
            stubSerial: 'STUB-CRASH-A01', eventTimestampSec: 1_765_369_200,
            noteText: '中段闪存位翻转前已完成登记，待恢复后核对',
        },
    ];
}
function buildBatchRecords() {
    const records = [];
    for (let k = 0; k < exports.CRASH_BATCH_FRAMES / 2; k += 1) {
        const serial = `STUB-CRASH-B${String(k).padStart(3, '0')}`;
        records.push({
            boothId: exports.CRASH_BOOTH, recordSeq: 6 + k * 2, operation: 'ISSUE_STUB',
            stubSerial: serial, eventTimestampSec: 1_765_370_000 + k * 10,
            seatZone: `BATCH-ZONE-${k % 8}`,
        });
        records.push({
            boothId: exports.CRASH_BOOTH, recordSeq: 7 + k * 2, operation: 'REDEEM_PERK',
            stubSerial: serial, eventTimestampSec: 1_765_370_060 + k * 10,
            perkCode: `PERK-BATCH-${String(k).padStart(3, '0')}`,
            discountCents: 100 + k * 10,
        });
    }
    return records;
}
function buildTailRecords() {
    return [
        {
            boothId: exports.CRASH_BOOTH, recordSeq: 127, operation: 'ISSUE_STUB',
            stubSerial: 'STUB-CRASH-T0', eventTimestampSec: 1_765_371_000,
            seatZone: 'TAIL-ZONE-A',
        },
        {
            boothId: exports.CRASH_BOOTH, recordSeq: 128, operation: 'REDEEM_PERK',
            stubSerial: 'STUB-CRASH-T0', eventTimestampSec: 1_765_371_100,
            perkCode: 'PERK-TAIL-500', discountCents: 500,
        },
        {
            boothId: exports.CRASH_BOOTH, recordSeq: 129, operation: 'ISSUE_STUB',
            stubSerial: 'STUB-CRASH-T1', eventTimestampSec: 1_765_371_200,
            seatZone: 'TAIL-ZONE-B',
        },
        {
            boothId: exports.CRASH_BOOTH, recordSeq: 130, operation: 'REDEEM_PERK',
            stubSerial: 'STUB-CRASH-T1', eventTimestampSec: 1_765_371_300,
            perkCode: 'PERK-TAIL-700', discountCents: 700,
        },
        {
            boothId: exports.CRASH_BOOTH, recordSeq: 131, operation: 'AMEND_NOTE',
            stubSerial: 'STUB-CRASH-T0', eventTimestampSec: 1_765_371_400,
            noteText: '掉电前尾批备注：联动档口核销已实体完成',
        },
    ];
}
function buildNewRecords() {
    return [
        {
            boothId: exports.CRASH_BOOTH, recordSeq: 200, operation: 'ISSUE_STUB',
            stubSerial: 'STUB-CRASH-N0', eventTimestampSec: 1_765_372_000,
            seatZone: 'RECOVERY-ZONE-A',
        },
        {
            boothId: exports.CRASH_BOOTH, recordSeq: 201, operation: 'REDEEM_PERK',
            stubSerial: 'STUB-CRASH-N0', eventTimestampSec: 1_765_372_060,
            perkCode: 'PERK-RECOVER-333', discountCents: 333,
        },
        {
            boothId: exports.CRASH_BOOTH, recordSeq: 202, operation: 'ISSUE_STUB',
            stubSerial: 'STUB-CRASH-N1', eventTimestampSec: 1_765_372_100,
            seatZone: 'RECOVERY-ZONE-B',
        },
        {
            boothId: exports.CRASH_BOOTH, recordSeq: 203, operation: 'REDEEM_PERK',
            stubSerial: 'STUB-CRASH-N1', eventTimestampSec: 1_765_372_160,
            perkCode: 'PERK-RECOVER-444', discountCents: 444,
        },
    ];
}
function buildDirtyRegion(prng, ghostFrame) {
    const length = exports.CRASH_SECTOR_BYTES * 5;
    const dirty = Buffer.alloc(length, 0x00);
    const magicOffsets = [64, 300, 900, 1600, 2300];
    for (const offset of magicOffsets) {
        constants_1.STBF_MAGIC_BYTES.copy(dirty, offset);
        // 魔数后混入少量旧扇区残留字节，但不构成合法帧头 CRC。
        dirty[offset + 4] = 0x7a;
        dirty[offset + 5] = 0x13;
        dirty[offset + 6] = prng.nextUint32() & 0xff;
    }
    // 一段非零旧数据簇。
    const residue = prng.nextBytes(24);
    residue.copy(dirty, 2048);
    const ghostDirtyOffset = 1024;
    if (ghostDirtyOffset + ghostFrame.byteLength > length) {
        throw new Error('幽灵封口碎片超出脏扇区预留区');
    }
    ghostFrame.copy(dirty, ghostDirtyOffset);
    return { dirty, ghostDirtyOffset, magicPlants: magicOffsets };
}
function generateCutPoints(scene, seed, minCuts) {
    const offsetMap = new Map();
    const add = (cutOffset, category) => {
        const cut = Math.max(0, Math.min(scene.image.byteLength, Math.trunc(cutOffset)));
        if (cut < scene.offsets.s0.end)
            return; // 所有切点都必须在最后有效封口之后
        let categories = offsetMap.get(cut);
        if (!categories) {
            categories = new Set();
            offsetMap.set(cut, categories);
        }
        categories.add(category);
    };
    const { offsets } = scene;
    add(offsets.s0.end, 'COMMIT_BOUNDARY');
    // 帧头半截：每个未封口尾帧的帧头 24 字节内多个截断相位。
    for (const tail of offsets.tail) {
        for (const delta of [1, 5, 10, 15, 20, 23])
            add(tail.start + delta, 'TAIL_HEADER_HALF');
        add(tail.start, 'TAIL_HEADER_HALF');
    }
    // 内层压缩比特流任意字节相位（相对压缩体起点的多个偏移）。
    for (const tailIndex of [0, 2]) {
        const tail = offsets.tail[tailIndex];
        const bodyStart = tail.start + constants_1.STBF_HEADER_BYTES;
        const relPositions = [0, 1, 2, 4, 7, 11, 17, 29, Math.max(0, tail.bodyLength - 1), Math.max(0, tail.bodyLength - 3)];
        for (const rel of relPositions)
            add(bodyStart + rel, 'BITSTREAM_ARBITRARY_OFFSET');
    }
    // 掉电时正在写的新封口残帧中途。
    const torn = offsets.tornS1;
    for (const delta of [1, 3, 8, 12, 23, 24, 25, 30, Math.floor(torn.partialLength / 2), torn.partialLength - 1]) {
        add(torn.start + delta, 'SEAL_MID_WRITE');
    }
    // 脏零扇区边界：相对预分配区的 512B 网格、幽灵封口与伪魔数邻域。
    for (let k = 0; k <= 5; k += 1)
        add(offsets.dirtyRegion.start + k * exports.CRASH_SECTOR_BYTES, 'DIRTY_ZERO_SECTOR_BOUNDARY');
    add(offsets.ghost.start - 1, 'DIRTY_ZERO_SECTOR_BOUNDARY');
    add(offsets.ghost.start, 'DIRTY_ZERO_SECTOR_BOUNDARY');
    add(offsets.ghost.start + 4, 'DIRTY_ZERO_SECTOR_BOUNDARY');
    add(offsets.ghost.end, 'DIRTY_ZERO_SECTOR_BOUNDARY');
    for (const plant of offsets.magicPlants) {
        add(plant.absoluteOffset, 'DIRTY_ZERO_SECTOR_BOUNDARY');
        add(plant.absoluteOffset + 1, 'DIRTY_ZERO_SECTOR_BOUNDARY');
    }
    // 固定种子均匀切点，补足并分散覆盖整个尾部区间。
    const prng = new fuzzCampaign_1.DeterministicPrng(seed ^ 0x5151_c0de);
    const span = scene.image.byteLength - offsets.s0.end + 1;
    for (let i = 0; i < 72; i += 1) {
        add(offsets.s0.end + prng.nextInt(span), 'PRNG_UNIFORM_CUT');
    }
    const sorted = [...offsetMap.entries()].sort((a, b) => a[0] - b[0]);
    let extra = 0;
    while (sorted.length < minCuts) {
        const cut = offsets.s0.end + prng.nextInt(span);
        add(cut, 'PRNG_UNIFORM_CUT');
        extra += 1;
        if (extra > minCuts * 4)
            break;
    }
    return [...offsetMap.entries()]
        .sort((a, b) => a[0] - b[0])
        .map(([cutOffset, categories]) => ({ cutOffset, categories: [...categories].sort() }));
}
function buildCrashCutScene(config) {
    const seed = config?.seed ?? exports.CRASH_CAMPAIGN_SEED;
    const minCuts = config?.minCuts ?? 120;
    const budget = config?.budget;
    const prng = new fuzzCampaign_1.DeterministicPrng(seed);
    const containerHeader = (0, frameCodec_1.encodeContainerHeader)({ containerVersion: 2, venueEpoch: 2026, createdAtSec: 1_765_368_000 });
    const lb = new LayoutBuilder(containerHeader);
    // 上半场历史，其中 seq4 为中段局部位翻转坏帧。
    const earlyRecords = buildEarlyRecords();
    let corruptRange = null;
    earlyRecords.forEach((record, index) => {
        let frame = (0, frameCodec_1.encodeRecordFrame)(record, { frameVersion: 2, compress: true, budget });
        if (record.recordSeq === 4) {
            const flipped = Buffer.from(frame);
            const flippedBodyOffset = constants_1.STBF_HEADER_BYTES + 7;
            flipped[flippedBodyOffset] = (flipped[flippedBodyOffset] ^ 0x5a) & 0xff;
            frame = flipped;
            const range = lb.add(`early-${index}`, frame);
            corruptRange = { start: range.start, end: range.end, flippedBodyOffset: range.start + flippedBodyOffset };
        }
        else {
            lb.add(`early-${index}`, frame);
        }
    });
    if (!corruptRange)
        throw new Error('场景构建失败：缺少中段坏帧');
    // 坏块之后的有效封口批次（120 帧）。
    const batchRecords = buildBatchRecords();
    const batchFrames = [];
    const batchRanges = [];
    batchRecords.forEach((record, index) => {
        const frame = (0, frameCodec_1.encodeRecordFrame)(record, { frameVersion: 2, compress: true, budget });
        batchFrames.push(frame);
        const range = lb.add(`batch-${index}`, frame);
        batchRanges.push({ seq: record.recordSeq, start: range.start, end: range.end });
    });
    // 最后有效强承诺封口 S0，承诺范围 = 整个坏块后批次；承诺链使用实际入档帧字节。
    const s0Start = lb.offset;
    const s0Segments = batchFrames.map((frame, index) => ({
        startOffset: batchRanges[index].start,
        endOffset: batchRanges[index].end,
        rawBytes: frame,
    }));
    const s0Record = (0, sealCommitment_1.buildCommittedSealRecord)({
        boothId: exports.CRASH_BOOTH, recordSeq: exports.CRASH_S0_SEQ, sealSerial: 'SEAL-CRASH-S0-BATCH',
        eventTimestampSec: 1_765_369_600,
        rangeStartOffset: batchRanges[0].start,
        rangeEndOffset: s0Start,
        segments: s0Segments,
    });
    const s0Frame = (0, frameCodec_1.encodeRecordFrame)(s0Record, { frameVersion: 2, compress: true, budget });
    const s0Range = lb.add('s0', s0Frame);
    // 未封口完整尾帧 T0..T4（队列重发原字节与入档字节为同一 Buffer）。
    const tailRecords = buildTailRecords();
    const queueFrames = tailRecords.map((record) => (0, frameCodec_1.encodeRecordFrame)(record, { frameVersion: 2, compress: true, budget }));
    const tailOffsets = [];
    queueFrames.forEach((frame, index) => {
        const range = lb.add(`tail-${index}`, frame);
        tailOffsets.push({
            seq: tailRecords[index].recordSeq, start: range.start, end: range.end,
            bodyLength: frame.byteLength - constants_1.STBF_HEADER_BYTES,
        });
    });
    // 掉电时半写的新封口 S1：先构造完整强承诺封口，再只保留前半残帧。
    const s1Start = lb.offset;
    const s1Record = (0, sealCommitment_1.buildCommittedSealRecord)({
        boothId: exports.CRASH_BOOTH, recordSeq: 132, sealSerial: 'SEAL-CRASH-S1-INFLIGHT',
        eventTimestampSec: 1_765_371_500,
        rangeStartOffset: s0Range.end,
        rangeEndOffset: s1Start,
        segments: tailOffsets.map((tail, index) => ({
            startOffset: tail.start, endOffset: tail.end,
            rawBytes: queueFrames[index],
        })),
    });
    const s1Full = (0, frameCodec_1.encodeRecordFrame)(s1Record, { frameVersion: 2, compress: true, budget });
    const tornPartialLength = Math.max(constants_1.STBF_HEADER_BYTES + 8, Math.floor(s1Full.byteLength / 2));
    const tornPartial = s1Full.subarray(0, tornPartialLength);
    const tornRange = lb.add('torn-s1', tornPartial);
    // 旧扇区残留的旧封口幽灵（承诺绑定的是上一轮文件布局偏移，当前镜像下必然核验失败）。
    const oldGhostIssue = {
        boothId: exports.CRASH_BOOTH, recordSeq: 1, operation: 'ISSUE_STUB',
        stubSerial: 'STUB-OLD-RESIDUE-1', eventTimestampSec: 1_765_300_000,
        seatZone: 'OLD-SECTOR-ZONE',
    };
    const oldGhostRedeem = {
        boothId: exports.CRASH_BOOTH, recordSeq: 2, operation: 'REDEEM_PERK',
        stubSerial: 'STUB-OLD-RESIDUE-1', eventTimestampSec: 1_765_300_100,
        perkCode: 'PERK-OLD-RESIDUE', discountCents: 42,
    };
    const oldGhostA = (0, frameCodec_1.encodeRecordFrame)(oldGhostIssue, { frameVersion: 1, compress: false, budget });
    const oldGhostB = (0, frameCodec_1.encodeRecordFrame)(oldGhostRedeem, { frameVersion: 1, compress: false, budget });
    const ghostRecord = (0, sealCommitment_1.buildCommittedSealRecord)({
        boothId: exports.CRASH_BOOTH, recordSeq: 900, sealSerial: 'SEAL-OLD-RESIDUE-GHOST',
        eventTimestampSec: 1_765_300_200,
        rangeStartOffset: constants_1.SVAR_HEADER_BYTES,
        rangeEndOffset: 4096,
        segments: [
            { startOffset: constants_1.SVAR_HEADER_BYTES, endOffset: constants_1.SVAR_HEADER_BYTES + oldGhostA.byteLength, rawBytes: oldGhostA },
            {
                startOffset: constants_1.SVAR_HEADER_BYTES + oldGhostA.byteLength,
                endOffset: constants_1.SVAR_HEADER_BYTES + oldGhostA.byteLength + oldGhostB.byteLength,
                rawBytes: oldGhostB,
            },
        ],
    });
    const ghostFrame = (0, frameCodec_1.encodeRecordFrame)(ghostRecord, { frameVersion: 2, compress: true, budget });
    const dirtyBuilt = buildDirtyRegion(prng, ghostFrame);
    const dirtyRange = lb.add('dirty', dirtyBuilt.dirty);
    const ghostAbsoluteStart = dirtyRange.start + dirtyBuilt.ghostDirtyOffset;
    const ghostAbsoluteEnd = ghostAbsoluteStart + ghostFrame.byteLength;
    const image = lb.concat();
    const magicPlants = dirtyBuilt.magicPlants.map((dirtyOffset) => ({
        dirtyOffset, absoluteOffset: dirtyRange.start + dirtyOffset,
    }));
    const offsets = {
        containerHeaderEnd: constants_1.SVAR_HEADER_BYTES,
        corruptFrame: corruptRange,
        batch: batchRanges,
        s0: { seq: exports.CRASH_S0_SEQ, start: s0Range.start, end: s0Range.end },
        tail: tailOffsets,
        tornS1: {
            seq: 132, start: tornRange.start, partialLength: tornPartialLength, fullLength: s1Full.byteLength,
        },
        dirtyRegion: { start: dirtyRange.start, end: dirtyRange.end, length: dirtyBuilt.dirty.byteLength },
        ghost: { start: ghostAbsoluteStart, end: ghostAbsoluteEnd, plantedAtDirtyOffset: dirtyBuilt.ghostDirtyOffset },
        magicPlants,
    };
    const newRecords = buildNewRecords();
    const expectedDiscountCents = 1000
        + Array.from({ length: exports.CRASH_BATCH_FRAMES / 2 }, (_, k) => 100 + k * 10).reduce((a, b) => a + b, 0)
        + 500 + 700 + 333 + 444;
    const sceneWithoutCuts = {
        seed, image, offsets,
        queueRecords: tailRecords,
        queueFrames,
        newRecords,
        expectedDiscountCents,
        expectedRedeemedStubs: 1 + exports.CRASH_BATCH_FRAMES / 2 + 2 + 2,
        // 125 封口前历史（4 个上半场合法帧 + 120 批次 + S0）+ 5 个尾帧（盘上保留与缺失补写合计）
        // + 1 见证 + 4 新业务帧 + 1 新封口 = 136，与切点位置无关。
        expectedOutputFrames: 125 + exports.CRASH_TAIL_FRAMES + 1 + newRecords.length + 1,
        expectedLedgerTotals: {
            totalIngestedFrames: 136 + exports.CRASH_TAIL_FRAMES,
            primaryAcceptedFrames: 135,
            exactWireDuplicates: exports.CRASH_TAIL_FRAMES,
            recoveryWitnessFrames: 1,
            checkpointSealCount: 2,
            confirmedRedeemedStubs: 1 + exports.CRASH_BATCH_FRAMES / 2 + 2 + 2,
            confirmedDiscountCents: expectedDiscountCents,
            frozenConflictStubs: 0,
            conflictingPayloadDuplicates: 0,
            unissuedStubAnomalies: 0,
        },
    };
    const cutPoints = generateCutPoints(sceneWithoutCuts, seed, minCuts);
    return { ...sceneWithoutCuts, cutPoints };
}
const EMPTY_CATEGORY_COUNTS = {
    COMMIT_BOUNDARY: 0,
    TAIL_HEADER_HALF: 0,
    BITSTREAM_ARBITRARY_OFFSET: 0,
    SEAL_MID_WRITE: 0,
    DIRTY_ZERO_SECTOR_BOUNDARY: 0,
    PRNG_UNIFORM_CUT: 0,
};
function runCrashCutCampaign(config) {
    const seed = config?.seed ?? exports.CRASH_CAMPAIGN_SEED;
    const minCuts = config?.minCuts ?? 120;
    const verifyUpgrade = config?.verifyUpgrade ?? true;
    const timeLimitMs = config?.timeLimitMs ?? exports.CRASH_TIME_LIMIT_MS;
    const budget = config?.budget;
    const startedAt = node_perf_hooks_1.performance.now();
    const scene = buildCrashCutScene({ seed, minCuts, budget });
    const categoryCounts = { ...EMPTY_CATEGORY_COUNTS };
    for (const cut of scene.cutPoints) {
        for (const category of cut.categories)
            categoryCounts[category] += 1;
    }
    const violations = [];
    const cutSummaries = [];
    let upgradeChecks = 0;
    let upgradePassed = 0;
    scene.cutPoints.forEach((cutPoint, cutIndex) => {
        const cutStarted = node_perf_hooks_1.performance.now();
        const categories = [...cutPoint.categories];
        const image = scene.image.subarray(0, cutPoint.cutOffset);
        const addViolation = (reason) => {
            violations.push({ cutIndex, cutOffset: cutPoint.cutOffset, categories, reason });
        };
        try {
            const recovery = (0, recoveryContinue_1.recoverAndReconcileCrashArchive)(image, {
                budget,
                witness: {
                    boothId: exports.CRASH_BOOTH,
                    witnessSeq: exports.CRASH_WITNESS_SEQ,
                    witnessSerial: 'RECOVERY-WITNESS-CRASH-V1',
                    eventTimestampSec: 1_765_372_000 + cutIndex,
                },
                newRecords: scene.newRecords,
                newSeal: {
                    boothId: exports.CRASH_BOOTH,
                    recordSeq: exports.CRASH_NEW_SEAL_SEQ,
                    sealSerial: 'SEAL-CRASH-RECOVERY-V2',
                    eventTimestampSec: 1_765_372_100 + cutIndex,
                },
                resendQueue: scene.queueFrames.map((frame) => ({ rawFrame: frame, sourceLabel: 'restart-pending-tail-queue' })),
                continuedSourceLabel: `cut-${cutIndex}-continued`,
                queueSourceLabel: `cut-${cutIndex}-restart-queue`,
            });
            const diag = recovery.diagnosis;
            const totals = scene.expectedLedgerTotals;
            // 1) 最后有效封口点必须始终是 S0（强承诺），切点全部位于其后。
            const commit = diag.lastCommittedSeal;
            if (!commit || commit.envelope.record.recordSeq !== exports.CRASH_S0_SEQ || !commit.commitment.valid
                || commit.commitment.strength !== 'STRONG') {
                addViolation(`最后有效封口点错误: ${commit?.envelope.record.recordSeq} strength=${commit?.commitment.strength} valid=${commit?.commitment.valid}`);
            }
            if (diag.commitEndOffset !== scene.offsets.s0.end) {
                addViolation(`提交点结束偏移 ${diag.commitEndOffset} != S0 实际结束 ${scene.offsets.s0.end}`);
            }
            // 2) S0 之前的历史字节逐字节原样保留。
            const prefixBeforeS0 = recovery.continuedBuffer.subarray(0, scene.offsets.s0.end);
            const imageBeforeS0 = image.subarray(0, scene.offsets.s0.end);
            if (!prefixBeforeS0.equals(imageBeforeS0)) {
                addViolation('续写产物中最后封口点之前的历史字节与崩溃镜像不一致（发生截断/重写）');
            }
            // 3) 各已封口合法帧的起止偏移与 rawSha256 在续写扫描中保持不变。
            const outputByOffset = new Map(recovery.outputScan.frames.map((frame) => [frame.startOffset, frame]));
            for (const historyFrame of diag.sealedHistoryFrames) {
                const out = outputByOffset.get(historyFrame.startOffset);
                if (!out || out.endOffset !== historyFrame.endOffset || out.rawSha256 !== historyFrame.rawSha256) {
                    addViolation(`已封口历史帧 seq=${historyFrame.record.recordSeq}@${historyFrame.startOffset} 偏移/rawSha 未原样保留`);
                    break;
                }
            }
            if (diag.counts.historicalCorruptSpans < 1) {
                addViolation('中段历史局部坏块未被诊断隔离');
            }
            // 4) 恢复见证绑定的被处置残尾区间摘要必须与实际丢弃区间一致，且 TLV 可核查。
            const disposedDigest = (0, checksum_1.sha256Hex)(image, diag.intactTailEndOffset, image.byteLength);
            if (recovery.witness.disposedSpan.sha256 !== disposedDigest
                || recovery.witness.disposedSpan.startOffset !== diag.intactTailEndOffset
                || recovery.witness.disposedSpan.endOffset !== image.byteLength) {
                addViolation('恢复见证的被处置残尾区间摘要/边界与实际区间不符');
            }
            const witnessExt = recovery.witness.witnessEnvelope?.record.extensions ?? [];
            const digestTlv = witnessExt.find((ext) => ext.tag === 0x27 && ext.data.kind === 'bytes');
            if (!digestTlv || digestTlv.data.kind !== 'bytes' || Buffer.from(digestTlv.data.value).toString('hex') !== disposedDigest) {
                addViolation('恢复见证帧 TLV 中缺少与残尾区间一致的 SHA-256 摘要');
            }
            if (!recovery.witness.newSeal?.commitmentValid) {
                addViolation('恢复后新封口的前驱范围承诺核验失败');
            }
            if (recovery.conflictDetected) {
                addViolation(`诚实重发路径出现意外冲突: ${recovery.conflictSeqKeys.join(',')}`);
            }
            // 5) 标准扫描帧数恒定收敛（中段坏块仍在前缀中，由重同步跨越）。
            if (recovery.outputScan.frames.length !== scene.expectedOutputFrames) {
                addViolation(`续写产物扫描帧数 ${recovery.outputScan.frames.length} != 期望 ${scene.expectedOutputFrames}`);
            }
            // 6) 台账幂等对账：金额/票数/重复分类精确收敛。
            const snap = recovery.reconciliation?.snapshot;
            if (!snap) {
                addViolation('缺少台账核对快照');
            }
            else {
                const s = snap.summary;
                const checks = [
                    [s.confirmedDiscountCents === totals.confirmedDiscountCents,
                        `优惠分值 ${s.confirmedDiscountCents} != ${totals.confirmedDiscountCents}`],
                    [s.confirmedRedeemedStubs === totals.confirmedRedeemedStubs,
                        `核销票数 ${s.confirmedRedeemedStubs} != ${totals.confirmedRedeemedStubs}`],
                    [s.frozenConflictStubs === totals.frozenConflictStubs,
                        `冻结票数 ${s.frozenConflictStubs} != ${totals.frozenConflictStubs}`],
                    [s.conflictingPayloadDuplicates === totals.conflictingPayloadDuplicates,
                        `篡改冲突数 ${s.conflictingPayloadDuplicates} != ${totals.conflictingPayloadDuplicates}`],
                    [s.unissuedStubAnomalies === totals.unissuedStubAnomalies,
                        `未发放异常 ${s.unissuedStubAnomalies} != ${totals.unissuedStubAnomalies}`],
                    [s.exactWireDuplicates === totals.exactWireDuplicates,
                        `精确重放数 ${s.exactWireDuplicates} != ${totals.exactWireDuplicates}`],
                    [s.recoveryWitnessFrames === totals.recoveryWitnessFrames,
                        `恢复见证帧数 ${s.recoveryWitnessFrames} != ${totals.recoveryWitnessFrames}`],
                    [s.checkpointSealCount === totals.checkpointSealCount,
                        `封口数 ${s.checkpointSealCount} != ${totals.checkpointSealCount}`],
                    [s.totalIngestedFrames === totals.totalIngestedFrames,
                        `总摄入帧数 ${s.totalIngestedFrames} != ${totals.totalIngestedFrames}`],
                    [s.primaryAcceptedFrames === totals.primaryAcceptedFrames,
                        `主接受帧数 ${s.primaryAcceptedFrames} != ${totals.primaryAcceptedFrames}`],
                ];
                for (const [ok, reason] of checks)
                    if (!ok)
                        addViolation(reason);
            }
            // 7) upgradeArchiveToV2 必须无损消费续写产物。
            let upgradeVerified = false;
            if (verifyUpgrade) {
                upgradeChecks += 1;
                try {
                    const upgraded = (0, upgrader_1.upgradeArchiveToV2)(recovery.continuedBuffer, {
                        allowBypassCorruptSpans: true, attachProvenanceTlv: true, budget,
                    });
                    upgradeVerified = upgraded.manifest.logicalEquivalenceVerified
                        && upgraded.verifiedOutputScan.frames.length === recovery.outputScan.frames.length
                        && upgraded.manifest.bypassedSpans.length >= 1;
                    if (!upgradeVerified)
                        addViolation('upgradeArchiveToV2 未能无损消费续写产物');
                    else
                        upgradePassed += 1;
                }
                catch (err) {
                    addViolation(`upgradeArchiveToV2 抛异常: ${err instanceof Error ? err.message : String(err)}`);
                }
            }
            cutSummaries.push({
                cutIndex, cutOffset: cutPoint.cutOffset, categories,
                intactTailFrames: diag.unsealedTailFrames.length,
                disposedBytes: diag.disposedSpan.byteLength,
                resendExact: recovery.witness.resendSummary.exact,
                resendEquiv: recovery.witness.resendSummary.equiv,
                missingAppended: recovery.witness.resendSummary.missingAppended,
                conflict: recovery.witness.resendSummary.conflict,
                outputFrames: recovery.outputScan.frames.length,
                discountCents: snap?.summary.confirmedDiscountCents ?? -1,
                frozenStubs: snap?.summary.frozenConflictStubs ?? -1,
                upgradeVerified,
                elapsedMs: node_perf_hooks_1.performance.now() - cutStarted,
            });
        }
        catch (err) {
            addViolation(`未捕获异常: ${err instanceof Error ? err.stack ?? err.message : String(err)}`);
            cutSummaries.push({
                cutIndex, cutOffset: cutPoint.cutOffset, categories,
                intactTailFrames: -1, disposedBytes: -1, resendExact: -1, resendEquiv: -1,
                missingAppended: -1, conflict: -1, outputFrames: -1, discountCents: -1, frozenStubs: -1,
                upgradeVerified: false, elapsedMs: node_perf_hooks_1.performance.now() - cutStarted,
            });
        }
    });
    const elapsedMs = node_perf_hooks_1.performance.now() - startedAt;
    return {
        seed,
        cutCount: scene.cutPoints.length,
        categoryCounts,
        sceneBytes: scene.image.byteLength,
        elapsedMs,
        timeLimitMs,
        withinTimeBudget: elapsedMs <= timeLimitMs,
        upgradeChecks,
        upgradePassed,
        allInvariantsHeld: violations.length === 0 && scene.cutPoints.length >= 100 && elapsedMs <= timeLimitMs,
        violations,
        cutSummaries,
    };
}
